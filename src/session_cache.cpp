// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "session_cache.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cstdio>
#include <map>
#include <ostream>

#include "token_cache.hpp"
#include "util.hpp"

namespace iya {

const char *const kSealedSessionType = "iya-token-cache/v1";

namespace {

const char *const kSessionNs = "oidc-session";
const char *const kIndexNs = "oidc-session-index";
const char *const kIndexType = "iya-token-cache-index/v1";
// lastUsedAt is written back at most once in this many seconds.
constexpr double kTouchEverySec = 60;
// Compare-and-set retries for an index entry several writers update.
constexpr int kIndexTries = 16;
// The sessions one index entry keeps. Past it the oldest session is signed
// out (its entry removed), so a signal for the subject still reaches every
// session that exists.
constexpr size_t kIndexMax = 256;
// An indexed slot with no session is pruned only once it is this old (a
// sign-in indexes before it writes the session).
constexpr double kPruneAfterSec = 300;

std::once_flag g_plain_warning;

void WarnPlaintext() {
  std::call_once(g_plain_warning, [] {
    std::fprintf(stderr,
                 "oidc: warning: the session store the application supplied has no cache key provider, so its "
                 "entries are not encrypted; set tokenCache.keys in the configuration or call "
                 "RelyingParty::SetCacheKeyProvider (docs/token-cache.md)\n");
  });
}

// A random key and index key, made when a memory store is built, held only
// in memory and never handed to anything outside the library.
class EphemeralKeys : public CacheKeyProvider {
 public:
  EphemeralKeys() : key_(tokencache::SecretKey::Random()), index_(tokencache::SecretKey::Random()) {}
  void Current(std::string &kid, std::string &key) override {
    kid = "memory";
    key.assign(reinterpret_cast<const char *>(key_.data()), key_.size());
  }
  bool ById(const std::string &kid, std::string &key) override {
    if (kid != "memory") return false;
    key.assign(reinterpret_cast<const char *>(key_.data()), key_.size());
    return true;
  }
  std::string IndexKey() override { return std::string(reinterpret_cast<const char *>(index_.data()), index_.size()); }

 private:
  tokencache::SecretKey key_;
  tokencache::SecretKey index_;
};

// The bytes a provider handed back, used for one operation in place (no
// further copy) and wiped when the scope ends, however it ends.
struct WipedOnExit {
  std::string &bytes;
  ~WipedOnExit() { tokencache::Wipe(bytes); }
};

bool SameTokens(const SessionTokens &a, const SessionTokens &b) { return a == b; }

std::vector<std::string> ListOf(const J &doc) {
  std::vector<std::string> out;
  const J *list = doc.find("sessions");
  if (list && list->type == JType::Array)
    for (const auto &item : list->a)
      if (item.type == JType::String) out.push_back(item.s);
  return out;
}

// When each slot joined the index (seconds); a slot a sign-in has indexed
// but not written yet is not pruned as gone until kPruneAfterSec has passed.
std::map<std::string, double> AddedOf(const J &doc) {
  std::map<std::string, double> out;
  const J *added = doc.find("added");
  if (added && added->type == JType::Object)
    for (const auto &kv : added->o) {
      double at = 0;
      if (AsFloat(&kv.second, at)) out[kv.first] = at;
    }
  return out;
}

J DocOf(const std::vector<std::string> &slots, const std::map<std::string, double> *added = nullptr) {
  J list = J::arr();
  J when = J::obj();
  for (const auto &slot : slots) {
    list.a.push_back(J::str(slot));
    if (added) {
      auto it = added->find(slot);
      if (it != added->end()) when.set(slot, J::floating(it->second));
    }
  }
  J doc = J::obj();
  doc.set("sessions", list);
  if (added) doc.set("added", when);
  return doc;
}

std::string ClaimOf(const std::string &claims_json, const char *name) {
  if (claims_json.empty()) return {};
  try {
    J claims = Parse(claims_json);
    if (claims.type != JType::Object) return {};
    const J *v = claims.find(name);
    return v && v->type == JType::String ? v->s : std::string();
  } catch (const std::exception &) {
    return {};
  }
}

// email_verified is exactly true (the JSON boolean, or the string "true"
// some providers send).
bool EmailVerified(const std::string &claims_json) {
  if (claims_json.empty()) return false;
  try {
    J claims = Parse(claims_json);
    if (claims.type != JType::Object) return false;
    const J *v = claims.find("email_verified");
    return v && ((v->type == JType::Bool && v->b) || (v->type == JType::String && v->s == "true"));
  } catch (const std::exception &) {
    return false;
  }
}

}  // namespace

bool operator==(const SessionTokens &a, const SessionTokens &b) {
  return a.access_token == b.access_token && a.token_type == b.token_type && a.refresh_token == b.refresh_token &&
         a.id_token == b.id_token && a.scope == b.scope && a.subject == b.subject && a.claims_json == b.claims_json &&
         a.has_expires == b.has_expires && (!a.has_expires || a.expires_at == b.expires_at) &&
         a.created_at == b.created_at && a.last_used_at == b.last_used_at && a.generation == b.generation &&
         a.first_seen_at == b.first_seen_at;
}

bool operator!=(const SessionTokens &a, const SessionTokens &b) { return !(a == b); }

int SessionStore::CompareAndSet(const std::string &, const SessionTokens *, const SessionTokens *) { return -1; }

CacheKeyProvider::~CacheKeyProvider() = default;

namespace {

class StaticKeys : public CacheKeyProvider {
 public:
  StaticKeys(const std::vector<std::pair<std::string, std::string>> &keys, const std::string &index_key)
      : index_(index_key) {
    for (const auto &kv : keys) {
      kids_.push_back(kv.first);
      keys_.emplace(kv.first, tokencache::SecretKey(kv.second));
    }
  }
  void Current(std::string &kid, std::string &key) override {
    kid = kids_.front();
    const auto &held = keys_.at(kid);
    key.assign(reinterpret_cast<const char *>(held.data()), held.size());
  }
  bool ById(const std::string &kid, std::string &key) override {
    auto it = keys_.find(kid);
    if (it == keys_.end()) return false;
    key.assign(reinterpret_cast<const char *>(it->second.data()), it->second.size());
    return true;
  }
  std::string IndexKey() override { return std::string(reinterpret_cast<const char *>(index_.data()), index_.size()); }

 private:
  std::vector<std::string> kids_;
  std::map<std::string, tokencache::SecretKey> keys_;
  tokencache::SecretKey index_;
};

}  // namespace

std::shared_ptr<CacheKeyProvider> StaticCacheKeyProvider(const std::vector<std::pair<std::string, std::string>> &keys,
                                                         const std::string &index_key) {
  if (keys.empty()) throw OidcError("config", "a cache key provider needs at least one key");
  for (const auto &kv : keys) {
    if (!tokencache::ValidKid(kv.first))
      throw OidcError("config", "a cache key id must be 1 to 64 of A-Z a-z 0-9 . _ -");
    if (kv.second.size() != tokencache::kKeyBytes)
      throw OidcError("config", "cache key " + kv.first + " is not 32 bytes");
  }
  if (index_key.size() != tokencache::kKeyBytes) throw OidcError("config", "the cache index key is not 32 bytes");
  return std::make_shared<StaticKeys>(keys, index_key);
}

void HardenProcess(unsigned flags) {
  std::string failed = tokencache::Harden(flags);
  if (!failed.empty()) throw OidcError("config", "process hardening failed: " + failed);
}

J SessionTokensToJSON(const SessionTokens &tokens) {
  J doc = J::obj();
  doc.set("access_token", J::str(tokens.access_token));
  doc.set("token_type", J::str(tokens.token_type));
  doc.set("refresh_token", J::str(tokens.refresh_token));
  doc.set("id_token", J::str(tokens.id_token));
  doc.set("scope", J::str(tokens.scope));
  doc.set("subject", J::str(tokens.subject));
  doc.set("claims_json", J::str(tokens.claims_json));
  if (tokens.has_expires) doc.set("expires_at", J::floating(tokens.expires_at));
  if (tokens.created_at > 0) doc.set("created_at", J::floating(tokens.created_at));
  if (tokens.last_used_at > 0) doc.set("last_used_at", J::floating(tokens.last_used_at));
  if (tokens.first_seen_at > 0) doc.set("first_seen_at", J::floating(tokens.first_seen_at));
  if (!tokens.generation.empty()) doc.set("generation", J::str(tokens.generation));
  return doc;
}

bool SessionTokensFromJSON(const J &doc, SessionTokens &out) {
  if (doc.type != JType::Object) return false;
  out = SessionTokens();
  out.access_token = Sprint(doc.find("access_token"));
  out.token_type = Sprint(doc.find("token_type"));
  out.refresh_token = Sprint(doc.find("refresh_token"));
  out.id_token = Sprint(doc.find("id_token"));
  out.scope = Sprint(doc.find("scope"));
  out.subject = Sprint(doc.find("subject"));
  out.claims_json = Sprint(doc.find("claims_json"));
  out.has_expires = AsFloat(doc.find("expires_at"), out.expires_at);
  if (!out.has_expires) out.expires_at = 0;
  if (!AsFloat(doc.find("created_at"), out.created_at)) out.created_at = 0;
  if (!AsFloat(doc.find("last_used_at"), out.last_used_at)) out.last_used_at = 0;
  if (!AsFloat(doc.find("first_seen_at"), out.first_seen_at)) out.first_seen_at = 0;
  out.generation = Sprint(doc.find("generation"));
  return true;
}

struct MemorySessionStore::Impl {
  std::mutex mu;
  std::map<std::string, SessionTokens> entries;
  std::shared_ptr<CacheKeyProvider> keys = std::make_shared<EphemeralKeys>();
};

MemorySessionStore::MemorySessionStore() : impl_(std::make_unique<Impl>()) {}
MemorySessionStore::~MemorySessionStore() = default;

bool MemorySessionStore::Get(const std::string &session_id, SessionTokens &out) {
  std::lock_guard<std::mutex> lock(impl_->mu);
  auto it = impl_->entries.find(session_id);
  if (it == impl_->entries.end()) return false;
  out = it->second;
  return true;
}

void MemorySessionStore::Put(const std::string &session_id, const SessionTokens &tokens) {
  std::lock_guard<std::mutex> lock(impl_->mu);
  impl_->entries[session_id] = tokens;
}

void MemorySessionStore::Remove(const std::string &session_id) {
  std::lock_guard<std::mutex> lock(impl_->mu);
  impl_->entries.erase(session_id);
}

int MemorySessionStore::CompareAndSet(const std::string &session_id, const SessionTokens *expected,
                                      const SessionTokens *next) {
  std::lock_guard<std::mutex> lock(impl_->mu);
  auto it = impl_->entries.find(session_id);
  bool present = it != impl_->entries.end();
  if (expected ? (!present || !SameTokens(it->second, *expected)) : present) return 0;
  if (next) impl_->entries[session_id] = *next;
  else impl_->entries.erase(session_id);
  return 1;
}

std::shared_ptr<CacheKeyProvider> detail::StoreKeys::Of(MemorySessionStore &store) { return store.impl_->keys; }

SessionCache::SessionCache() : store_(std::make_shared<MemorySessionStore>()) {}

void SessionCache::SetStore(std::shared_ptr<SessionStore> store) {
  std::lock_guard<std::mutex> lock(mu_);
  store_ = store ? std::move(store) : std::make_shared<MemorySessionStore>();
}

void SessionCache::SetKeys(std::shared_ptr<CacheKeyProvider> keys) {
  std::lock_guard<std::mutex> lock(mu_);
  app_keys_ = std::move(keys);
}

double SessionCache::AbsoluteLifetimeSec() const {
  std::lock_guard<std::mutex> lock(mu_);
  return settings_.absolute_lifetime_sec;
}

void SessionCache::Configure(const Settings &settings) {
  std::lock_guard<std::mutex> lock(mu_);
  settings_ = settings;
}

void SessionCache::SetIndex(bool on) {
  std::lock_guard<std::mutex> lock(mu_);
  settings_.index = on;
}

SessionCache::View SessionCache::Snapshot() const {
  View v;
  {
    std::lock_guard<std::mutex> lock(mu_);
    v.store = store_;
    v.keys = app_keys_;
    v.settings = settings_;
  }
  if (!v.keys) {
    // The library's own memory store encrypts under its own key; any other
    // store without a provider keeps entries as it always did.
    if (auto *memory = dynamic_cast<MemorySessionStore *>(v.store.get())) {
      v.keys = detail::StoreKeys::Of(*memory);
      v.own_keys = true;
    }
  }
  return v;
}

std::string SessionCache::SlotFor(const View &v, const std::string &ns, const std::string &id) const {
  if (!v.keys) return tokencache::SlotKey(nullptr, ns, id);
  std::string bytes = v.keys->IndexKey();
  WipedOnExit wiped{bytes};
  if (bytes.size() != tokencache::kKeyBytes) throw OidcError("config", "the cache index key is not 32 bytes");
  {
    std::lock_guard<std::mutex> lock(last_index_mu_);
    if (last_index_of_ != v.keys.get() || last_index_.size() != bytes.size() ||
        CRYPTO_memcmp(last_index_.data(), bytes.data(), bytes.size()) != 0) {
      last_index_ = tokencache::SecretKey(bytes);
      last_index_of_ = v.keys.get();
    }
    // The provider answers again: the next outage is said again.
    fallback_warned_ = false;
  }
  return tokencache::SlotKey(tokencache::KeyRef(bytes), ns, id);
}

std::string SessionCache::Slot(const std::string &session_id) const {
  return "s." + SlotFor(Snapshot(), kSessionNs, session_id);
}

std::string SessionCache::SlotForRemoval(const std::string &session_id) const {
  View v = Snapshot();
  try {
    return "s." + SlotFor(v, kSessionNs, session_id);
  } catch (const std::exception &) {
    std::lock_guard<std::mutex> lock(last_index_mu_);
    if (!v.keys || last_index_of_ != v.keys.get() || last_index_.empty()) throw;
    // Once per outage, not once per sign-out.
    if (!fallback_warned_) {
      fallback_warned_ = true;
      std::fprintf(stderr,
                   "oidc: warning: the cache key provider did not give the index key; sign-outs use the last one it "
                   "gave until it answers again\n");
    }
    return "s." + tokencache::SlotKey(tokencache::KeyRef(last_index_), kSessionNs, session_id);
  }
}

bool SessionCache::Encode(const View &v, const std::string &ns, const std::string &slot,
                          const std::string &plain_type, const J &plain, SessionTokens &out) const {
  out = SessionTokens();
  if (v.keys) {
    std::string kid;
    std::string bytes;
    v.keys->Current(kid, bytes);
    WipedOnExit wiped{bytes};
    const std::string &key = bytes;
    std::string text = Stringify(plain);
    try {
      out.access_token = tokencache::Seal(key, kid, ns, slot, text);
    } catch (const std::exception &e) {
      tokencache::Wipe(text);
      throw OidcError("config", std::string("the session token cache could not encrypt an entry: ") + e.what());
    }
    tokencache::Wipe(text);
    out.token_type = kSealedSessionType;
    // A session's sign-in marker (random, kept across refreshes and
    // re-seals) outside the envelope, so a removal retried past the bound
    // can tell the sign-in it captured from a later one without the key.
    if (plain_type.empty()) out.generation = Sprint(plain.find("generation"));
    return true;
  }
  if (plain_type.empty()) return SessionTokensFromJSON(plain, out);
  out.token_type = plain_type;
  out.claims_json = Stringify(plain);
  return true;
}

// kOpened, or kBad (tampered, malformed, plaintext where a key is configured:
// the caller removes it), or kKept (sealed under a key id the provider does
// not know, or with no provider now: a miss that leaves the entry, so a key
// that is still rolling out, or a provider set again, reads it later). An
// exception from the provider (a key service that cannot answer) propagates
// and removes nothing.
SessionCache::Decoded SessionCache::Decode(const View &v, const std::string &ns, const std::string &slot,
                                           const SessionTokens &stored, const std::string &plain_type,
                                           J &plain) const {
  if (stored.token_type == kSealedSessionType) {
    if (!v.keys) return kKept;
    std::string kid;
    if (!tokencache::EnvelopeKid(stored.access_token, kid)) return kBad;
    std::string bytes;
    WipedOnExit wiped{bytes};
    if (!v.keys->ById(kid, bytes)) return kKept;
    const std::string &key = bytes;
    std::string text;
    if (!tokencache::Open(key, ns, slot, stored.access_token, text)) return kBad;
    try {
      plain = Parse(text);
    } catch (const std::exception &) {
      tokencache::Wipe(text);
      return kBad;
    }
    tokencache::Wipe(text);
    return plain.type == JType::Object ? kOpened : kBad;
  }
  // An unencrypted entry is accepted only where no key is configured.
  if (v.keys) return kBad;
  if (plain_type.empty()) {
    if (stored.token_type == kIndexType) return kBad;
    plain = SessionTokensToJSON(stored);
    return kOpened;
  }
  if (stored.token_type != plain_type) return kBad;
  try {
    plain = Parse(stored.claims_json);
  } catch (const std::exception &) {
    return kBad;
  }
  return plain.type == JType::Object ? kOpened : kBad;
}

bool SessionCache::Cas(const View &v, const std::string &slot, const SessionTokens *expected,
                       const SessionTokens *next) const {
  int done = v.store->CompareAndSet(slot, expected, next);
  if (done >= 0) return done == 1;
  // The store has no compare-and-set: read, compare and write. Between
  // processes this is not atomic (docs/token-cache.md).
  SessionTokens now;
  bool present = v.store->Get(slot, now);
  if (expected ? (!present || now != *expected) : present) return false;
  if (next) v.store->Put(slot, *next);
  else v.store->Remove(slot);
  return true;
}

bool SessionCache::Load(const std::string &slot, SessionTokens &entry, SessionTokens &stored, bool touch,
                        bool *kept) {
  if (kept) *kept = false;
  View v = Snapshot();
  if (!v.store->Get(slot, stored)) return false;
  J plain;
  Decoded decoded = Decode(v, kSessionNs, slot, stored, "", plain);
  if (decoded == kKept) {
    if (kept) *kept = true;
    return false;
  }
  // The sign-in marker outside the envelope must be the sealed one: one
  // that is set and differs was changed in the store.
  bool marker_differs = false;
  if (decoded == kOpened && stored.token_type == kSealedSessionType && !stored.generation.empty())
    marker_differs = Sprint(plain.find("generation")) != stored.generation;
  if (decoded == kBad || marker_differs || !SessionTokensFromJSON(plain, entry)) {
    // Tampered, malformed, or plaintext where a key is configured: no
    // session, and the entry goes.
    Cas(v, slot, &stored, nullptr);
    return false;
  }
  double now = NowSec();
  bool write = false;
  // An entry from an earlier version has no sign-in time. It stays unknown
  // (a signal retried later treats it as covered); the absolute lifetime
  // counts from when this version first read it.
  if (entry.created_at <= 0 && entry.first_seen_at <= 0) {
    entry.first_seen_at = now;
    write = true;
  }
  double born = entry.created_at > 0 ? entry.created_at : entry.first_seen_at;
  if (entry.last_used_at <= 0) entry.last_used_at = born;
  if (entry.generation.empty()) {
    entry.generation = tokencache::B64Url(tokencache::Random(16));
    write = true;
  }
  const Settings &s = v.settings;
  if ((s.absolute_lifetime_sec > 0 && now - born >= s.absolute_lifetime_sec) ||
      (s.idle_timeout_sec > 0 && now - entry.last_used_at >= s.idle_timeout_sec)) {
    Cas(v, slot, &stored, nullptr);
    return false;
  }
  if (touch && (write || now - entry.last_used_at >= kTouchEverySec)) {
    SessionTokens touched = entry;
    touched.last_used_at = now;
    // A lost race only means another reader touched it first.
    if (Replace(slot, stored, touched)) entry = touched;
  }
  return true;
}

void SessionCache::Insert(const std::string &slot, SessionTokens entry) {
  View v = Snapshot();
  double now = NowSec();
  entry.created_at = now;
  entry.last_used_at = now;
  entry.generation = tokencache::B64Url(tokencache::Random(16));
  SessionTokens out;
  Encode(v, kSessionNs, slot, "", SessionTokensToJSON(entry), out);
  if (!v.keys) WarnPlaintext();
  // Indexed first: a session a signal could not find is never written. A
  // failure here fails the sign-in.
  if (v.settings.index) {
    AddToIndex(v, "sub", entry.subject, slot);
    AddToIndex(v, "sid", ClaimOf(entry.claims_json, "sid"), slot);
    // An address the provider has not verified names nobody for certain, so
    // a signal naming it does not reach this session.
    if (EmailVerified(entry.claims_json))
      AddToIndex(v, "email", ToLower(ClaimOf(entry.claims_json, "email")), slot);
  }
  v.store->Put(slot, out);
}

bool SessionCache::Replace(const std::string &slot, SessionTokens &stored, const SessionTokens &entry) {
  View v = Snapshot();
  SessionTokens next;
  Encode(v, kSessionNs, slot, "", SessionTokensToJSON(entry), next);
  if (!Cas(v, slot, &stored, &next)) return false;
  stored = next;
  return true;
}

bool SessionCache::RemoveIf(const std::string &slot, const SessionTokens &stored) {
  return Cas(Snapshot(), slot, &stored, nullptr);
}

void SessionCache::Remove(const std::string &slot) { Snapshot().store->Remove(slot); }

void SessionCache::AddToIndex(const View &v, const std::string &kind, const std::string &value,
                              const std::string &slot) {
  if (value.empty()) return;
  std::string index_slot = "i." + SlotFor(v, kIndexNs, kind + "\n" + value);
  for (int attempt = 0; attempt < kIndexTries; attempt++) {
    SessionTokens stored;
    bool present = v.store->Get(index_slot, stored);
    std::vector<std::string> slots;
    J plain;
    if (present) {
      Decoded decoded = Decode(v, kIndexNs, index_slot, stored, kIndexType, plain);
      // Under a key this process cannot read: a sign-in it could not index
      // would be out of reach of a signal, so it is refused.
      if (decoded == kKept)
        throw OidcError("config", "the session index entry is under a cache key this process does not have");
      if (decoded == kOpened) slots = ListOf(plain);
    }
    std::map<std::string, double> added = plain.type == JType::Object ? AddedOf(plain) : std::map<std::string, double>();
    double now = NowSec();
    // Sessions that are gone (signed out, expired, removed) leave the index
    // in the same write.
    std::vector<std::string> live;
    for (const auto &one : slots) {
      SessionTokens there;
      auto at = added.find(one);
      bool young = at != added.end() && now - at->second < kPruneAfterSec;
      if (one == slot || young || v.store->Get(one, there)) live.push_back(one);
    }
    if (std::find(live.begin(), live.end(), slot) == live.end()) {
      live.push_back(slot);
      added[slot] = now;
    }
    // Past the cap the oldest leaves the index. Only within one subject is
    // it signed out, and before the index forgets it, so a session is never
    // out of a signal's reach. A sid or email index just drops the key: the
    // session stays reachable through its subject.
    std::vector<std::string> evicted;
    while (live.size() > kIndexMax) {
      evicted.push_back(live.front());
      added.erase(live.front());
      live.erase(live.begin());
    }
    SessionTokens next;
    if (present && live == slots) return;
    if (kind == "sub")
      for (const auto &gone : evicted) v.store->Remove(gone);
    Encode(v, kIndexNs, index_slot, kIndexType, DocOf(live, &added), next);
    if (Cas(v, index_slot, present ? &stored : nullptr, &next)) return;
  }
  throw OidcError("config", "the session could not be indexed for Shared Signals (the index entry kept changing)");
}

std::vector<std::string> SessionCache::Indexed(const std::string &kind, const std::string &value,
                                               std::string &index_slot, SessionTokens &index_stored) {
  View v = Snapshot();
  index_slot = "i." + SlotFor(v, kIndexNs, kind + "\n" + value);
  if (!v.store->Get(index_slot, index_stored)) return {};
  J plain;
  // An index entry this process cannot read (a key it does not have, or one
  // that does not authenticate) is a failed removal, never "no sessions".
  if (Decode(v, kIndexNs, index_slot, index_stored, kIndexType, plain) != kOpened)
    throw OidcError("config", "the session index entry could not be read");
  return ListOf(plain);
}

void SessionCache::Unindex(const std::string &index_slot, const std::vector<std::string> &gone) {
  View v = Snapshot();
  for (int attempt = 0; attempt < kIndexTries; attempt++) {
    SessionTokens stored;
    if (!v.store->Get(index_slot, stored)) return;
    std::vector<std::string> slots;
    J plain;
    Decoded decoded = Decode(v, kIndexNs, index_slot, stored, kIndexType, plain);
    if (decoded == kKept) return;
    if (decoded == kOpened) slots = ListOf(plain);
    std::vector<std::string> kept;
    for (const auto &slot : slots)
      if (std::find(gone.begin(), gone.end(), slot) == gone.end()) kept.push_back(slot);
    if (kept.empty()) {
      if (Cas(v, index_slot, &stored, nullptr)) return;
      continue;
    }
    SessionTokens next;
    std::map<std::string, double> added = AddedOf(plain);
    Encode(v, kIndexNs, index_slot, kIndexType, DocOf(kept, &added), next);
    if (Cas(v, index_slot, &stored, &next)) return;
  }
}

namespace {

const char *Hidden(const std::string &value) { return value.empty() ? "<none>" : "<redacted>"; }

}  // namespace

std::ostream &operator<<(std::ostream &out, const SessionTokens &t) {
  return out << "SessionTokens{token_type=" << (t.token_type == kSealedSessionType ? "<sealed>" : t.token_type)
             << ", access_token=" << Hidden(t.access_token) << ", refresh_token=" << Hidden(t.refresh_token)
             << ", id_token=" << Hidden(t.id_token) << ", scope=" << t.scope << ", subject=" << t.subject
             << ", expires_at=" << t.expires_at << "}";
}

std::ostream &operator<<(std::ostream &out, const Login &l) {
  return out << "Login{subject=" << l.subject << ", issuer=" << l.issuer << ", sid=" << l.sid
             << ", token_type=" << l.token_type << ", access_token=" << Hidden(l.access_token)
             << ", refresh_token=" << Hidden(l.refresh_token) << ", id_token=" << Hidden(l.id_token)
             << ", session_id=" << Hidden(l.session_id) << ", scope=" << l.scope << ", acr=" << l.acr << "}";
}

std::ostream &operator<<(std::ostream &out, const Access &a) {
  return out << "Access{token_type=" << a.token_type << ", access_token=" << Hidden(a.access_token)
             << ", scope=" << a.scope << ", expires_at=" << a.expires_at << "}";
}

std::ostream &operator<<(std::ostream &out, const Transaction &t) {
  return out << "Transaction{state=" << Hidden(t.state) << ", nonce=" << Hidden(t.nonce)
             << ", code_verifier=" << Hidden(t.code_verifier) << ", redirect_uri=" << t.redirect_uri << "}";
}

}  // namespace iya

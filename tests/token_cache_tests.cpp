// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The session token cache's security (docs/token-cache.md): the envelope,
// encrypted entries in the memory store, hashed store keys, key providers and
// rotation, lifetimes, removal on Shared Signals across two relying parties
// over one backing store, compare-and-set refreshes racing sign-outs and
// revocations, redaction and the opt-in hardening. ctest runs each case by
// name (tc_*); the Docker test stage also runs them under ThreadSanitizer.

#include "iya/oidc.hpp"
#include "iya_oidc.h"
#include "stub.h"

#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "retry_deadline.hpp"
#include "token_cache.hpp"

namespace {

namespace tc = iya::tokencache;

int Fail(const std::string &why) {
  std::fprintf(stderr, "FAIL: %s\n", why.c_str());
  return 1;
}

// Releases every waiting thread at once.
class Barrier {
 public:
  explicit Barrier(int n) : n_(n) {}
  void Wait() {
    std::unique_lock<std::mutex> lock(mu_);
    int round = round_;
    if (++waiting_ == n_) {
      waiting_ = 0;
      round_++;
      cv_.notify_all();
      return;
    }
    cv_.wait(lock, [&] { return round_ != round; });
  }

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  int n_;
  int waiting_ = 0;
  int round_ = 0;
};

void Together(int n, const std::function<void(int)> &fn) {
  Barrier start(n);
  std::vector<std::thread> threads;
  for (int i = 0; i < n; i++)
    threads.emplace_back([&, i] {
      start.Wait();
      fn(i);
    });
  for (auto &t : threads) t.join();
}

std::string Dec(const std::string &in) {
  std::string out;
  for (size_t n = 0; n < in.size(); n++) {
    if (in[n] == '+') {
      out.push_back(' ');
    } else if (in[n] == '%' && n + 2 < in.size()) {
      out.push_back(static_cast<char>(std::stoi(in.substr(n + 1, 2), nullptr, 16)));
      n += 2;
    } else {
      out.push_back(in[n]);
    }
  }
  return out;
}

std::map<std::string, std::string> QueryOf(const std::string &url) {
  std::map<std::string, std::string> out;
  auto q = url.find('?');
  if (q == std::string::npos) return out;
  std::string s = url.substr(q + 1);
  size_t i = 0;
  while (i < s.size()) {
    auto amp = s.find('&', i);
    std::string part = s.substr(i, amp == std::string::npos ? std::string::npos : amp - i);
    auto eq = part.find('=');
    out[Dec(part.substr(0, eq))] = eq == std::string::npos ? "" : Dec(part.substr(eq + 1));
    if (amp == std::string::npos) break;
    i = amp + 1;
  }
  return out;
}

iya::Login SignIn(iya::RelyingParty &rp, const std::string &who, const std::string &session_id) {
  iya::AuthorizeOptions opts;
  opts.login_hint = who;
  iya::Transaction txn = rp.Authorize(opts);
  int status = 0;
  char location[8192] = {0};
  if (iya_test_manual(txn.url.c_str(), &status, location, sizeof location) != 0 || !location[0])
    throw std::runtime_error("the provider did not redirect");
  return rp.Complete(QueryOf(location), txn, session_id);
}

struct Provider {
  iya_test_provider *stub = iya_test_provider_start();
  ~Provider() { iya_test_provider_free(stub); }
  std::string Config(const std::string &overrides = "") {
    char *raw = iya_test_provider_config(stub, overrides.empty() ? nullptr : overrides.c_str());
    std::string config = raw;
    iya_oidc_string_free(raw);
    return config;
  }
  int Note(const char *name) { return std::atoi(iya_test_provider_note(stub, name)); }
};

std::string Key(char fill) { return std::string(32, fill); }

// tokenCache with fixed keys, every relying party of one "deployment".
std::string KeysConfig(const std::string &extra = "") {
  std::string k1 = tc::B64Url(Key('1'));
  std::string ix = tc::B64Url(Key('x'));
  return "{\"tokenCache\":{\"keys\":[{\"kid\":\"k1\",\"key\":\"" + k1 + "\"}],\"indexKey\":\"" + ix + "\"" + extra +
         "}}";
}

// One backing map that several SessionStore objects (one per "process")
// share, with or without compare-and-set.
struct Backing {
  std::mutex mu;
  std::map<std::string, iya::SessionTokens> entries;
  std::set<std::string> keys_seen;
};

class SharedStore : public iya::SessionStore {
 public:
  SharedStore(std::shared_ptr<Backing> b, bool cas) : b_(std::move(b)), cas_(cas) {}
  bool Get(const std::string &id, iya::SessionTokens &out) override {
    std::lock_guard<std::mutex> lock(b_->mu);
    b_->keys_seen.insert(id);
    auto it = b_->entries.find(id);
    if (it == b_->entries.end()) return false;
    out = it->second;
    return true;
  }
  void Put(const std::string &id, const iya::SessionTokens &tokens) override {
    std::lock_guard<std::mutex> lock(b_->mu);
    b_->keys_seen.insert(id);
    b_->entries[id] = tokens;
  }
  void Remove(const std::string &id) override {
    std::lock_guard<std::mutex> lock(b_->mu);
    b_->entries.erase(id);
  }
  int CompareAndSet(const std::string &id, const iya::SessionTokens *expected,
                    const iya::SessionTokens *next) override {
    if (!cas_) return -1;
    std::lock_guard<std::mutex> lock(b_->mu);
    auto it = b_->entries.find(id);
    bool present = it != b_->entries.end();
    if (expected ? (!present || it->second != *expected) : present) return 0;
    if (next) b_->entries[id] = *next;
    else b_->entries.erase(id);
    return 1;
  }

 private:
  std::shared_ptr<Backing> b_;
  bool cas_;
};

bool Has(const std::shared_ptr<Backing> &b, const std::string &key) {
  std::lock_guard<std::mutex> lock(b->mu);
  return b->entries.count(key) != 0;
}

bool Signed(iya::RelyingParty &rp, const std::string &id) {
  try {
    rp.SessionAccessToken(id);
    return true;
  } catch (const iya::OidcError &) {
    return false;
  }
}

// ---------------------------------------------------------------------------

// Seal and Open: a fresh nonce every time; any change to the ciphertext, the
// slot, the namespace or the key id, or a different key, fails.
int EnvelopeRoundTrip() {
  tc::SecretKey key(Key('a'));
  std::string one = tc::Seal(key, "k1", "ns", "slot", "plain text");
  std::string two = tc::Seal(key, "k1", "ns", "slot", "plain text");
  if (one == two) return Fail("two writes used the same nonce");
  if (one.find("plain") != std::string::npos) return Fail("the plaintext shows");
  std::string out;
  if (!tc::Open(key, "ns", "slot", one, out) || out != "plain text") return Fail("round trip");
  if (tc::Open(key, "ns", "other", one, out)) return Fail("opened under another slot");
  if (tc::Open(key, "other", "slot", one, out)) return Fail("opened under another namespace");
  if (tc::Open(tc::SecretKey(Key('b')), "ns", "slot", one, out)) return Fail("opened under another key");
  std::string renamed = one;
  renamed.replace(renamed.find("\"k1\""), 4, "\"k2\"");
  if (tc::Open(key, "ns", "slot", renamed, out)) return Fail("opened with another kid");
  std::string flipped = one;
  size_t ct = flipped.find("\"ct\":\"") + 7;
  flipped[ct] = flipped[ct] == 'A' ? 'B' : 'A';
  if (tc::Open(key, "ns", "slot", flipped, out)) return Fail("opened a changed ciphertext");
  if (tc::Open(key, "ns", "slot", "{\"access_token\":\"x\"}", out)) return Fail("opened plaintext");
  std::string kid;
  if (!tc::EnvelopeKid(one, kid) || kid != "k1") return Fail("kid");
  if (tc::SlotKey(nullptr, "ns", "a") == tc::SlotKey(&key, "ns", "a")) return Fail("hmac equals sha-256");
  if (tc::SlotKey(&key, "ns", "a") != tc::SlotKey(&key, "ns", "a")) return Fail("slot key not stable");
  if (tc::SlotKey(&key, "ns", "a") == tc::SlotKey(&key, "ns2", "a")) return Fail("namespace not in the slot key");
  if (tc::SlotKey(&key, "ns", "a") != tc::SlotKey(tc::KeyRef(Key('a')), "ns", "a")) return Fail("borrowed key differs");
  // Strict base64url: one encoding per byte string.
  std::string bytes;
  if (!tc::UnB64Url("QQ", bytes) || bytes != "A") return Fail("canonical base64url refused");
  if (tc::UnB64Url("QR", bytes)) return Fail("non-canonical last character accepted");
  if (tc::UnB64Url("QQ==", bytes) || tc::UnB64Url("Q", bytes) || tc::UnB64Url("Q+", bytes)) return Fail("bad base64url");
  // A failure of OpenSSL itself (here a key of the wrong size) is an error,
  // never "this entry is bad".
  bool threw = false;
  try {
    tc::Open(tc::KeyRef(std::string(16, 'a')), "ns", "slot", one, out);
  } catch (const std::runtime_error &) {
    threw = true;
  }
  if (!threw) return Fail("Open took a key of the wrong size as a bad entry");
  return 0;
}

// The default: the memory store holds the entry encrypted, under a hashed
// key; nothing about the session id or the tokens is in it.
int MemoryStoreEncrypts() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.Config());
  auto store = std::make_shared<iya::MemorySessionStore>();
  rp->SetSessionStore(store);
  iya::Login login = SignIn(*rp, "user-1", "S-handle-1");
  std::string key = rp->SessionStoreKey("S-handle-1");
  if (key.find("S-handle-1") != std::string::npos) return Fail("the store key holds the id");
  iya::SessionTokens raw;
  if (store->Get("S-handle-1", raw)) return Fail("the store is keyed by the raw id");
  if (!store->Get(key, raw)) return Fail("no entry under the store key");
  if (raw.token_type != iya::kSealedSessionType) return Fail("the entry is not encrypted");
  for (const auto &secret : {login.access_token, login.refresh_token, login.id_token, std::string("user-1@example")})
    if (!secret.empty() && raw.access_token.find(secret) != std::string::npos) return Fail("a token shows in the entry");
  if (!raw.refresh_token.empty() || !raw.id_token.empty() || !raw.claims_json.empty()) return Fail("plaintext members");
  if (rp->SessionAccessToken("S-handle-1").access_token != login.access_token) return Fail("read back");
  // Two relying parties over one memory store share its key.
  auto rp2 = iya::RelyingParty::Create(provider.Config());
  rp2->SetSessionStore(store);
  if (rp2->SessionAccessToken("S-handle-1").access_token != login.access_token) return Fail("shared memory store");
  return 0;
}

// An application store without a provider: entries as before (plaintext),
// under hashed keys, and everything works (the opt-in stays off).
int AppStoreWithoutKeys() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.Config());
  auto backing = std::make_shared<Backing>();
  rp->SetSessionStore(std::make_shared<SharedStore>(backing, false));
  iya::Login login = SignIn(*rp, "user-1", "P1");
  std::string key = rp->SessionStoreKey("P1");
  if (key != "s." + tc::SlotKey(nullptr, "oidc-session", "P1")) return Fail("not the SHA-256 store key");
  {
    std::lock_guard<std::mutex> lock(backing->mu);
    if (backing->keys_seen.count("P1")) return Fail("the store saw the raw id");
    auto it = backing->entries.find(key);
    if (it == backing->entries.end() || it->second.refresh_token != login.refresh_token)
      return Fail("not the plaintext entry");
    if (it->second.created_at <= 0 || it->second.last_used_at <= 0) return Fail("no lifetimes recorded");
  }
  if (!Signed(*rp, "P1")) return Fail("read");
  rp->RemoveSession("P1");
  if (Has(backing, key) || Signed(*rp, "P1")) return Fail("remove");
  return 0;
}

// A provider: encrypted entries; rotation keeps old entries readable; an
// entry whose key is gone, a tampered one and a legacy plaintext one are no
// session and are removed.
int ProviderAndRotation() {
  Provider provider;
  std::string base = provider.Config();
  auto rp = iya::RelyingParty::Create(base);
  auto backing = std::make_shared<Backing>();
  rp->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  rp->SetCacheKeyProvider(iya::StaticCacheKeyProvider({{"k1", Key('1')}}, Key('x')));
  iya::Login login = SignIn(*rp, "user-1", "R1");
  std::string key = rp->SessionStoreKey("R1");
  if (key == "s." + tc::SlotKey(nullptr, "oidc-session", "R1")) return Fail("not an HMAC store key");
  {
    std::lock_guard<std::mutex> lock(backing->mu);
    auto &entry = backing->entries[key];
    if (entry.token_type != iya::kSealedSessionType || entry.access_token.find("\"kid\":\"k1\"") == std::string::npos)
      return Fail("not sealed under k1");
  }
  rp->SetCacheKeyProvider(iya::StaticCacheKeyProvider({{"k2", Key('2')}, {"k1", Key('1')}}, Key('x')));
  if (rp->SessionAccessToken("R1").access_token != login.access_token) return Fail("k1 entry unreadable after rotation");
  SignIn(*rp, "user-2", "R2");
  {
    std::lock_guard<std::mutex> lock(backing->mu);
    if (backing->entries[rp->SessionStoreKey("R2")].access_token.find("\"kid\":\"k2\"") == std::string::npos)
      return Fail("new entry not under k2");
  }
  // k1 not known here (retired, or not yet rolled out to this process): no
  // session, and the entry stays, readable again once k1 is.
  rp->SetCacheKeyProvider(iya::StaticCacheKeyProvider({{"k2", Key('2')}}, Key('x')));
  if (Signed(*rp, "R1")) return Fail("an entry under an unknown key was read");
  if (!Has(backing, key)) return Fail("an entry under an unknown key was removed");
  if (!Signed(*rp, "R2")) return Fail("k2 entry");
  rp->SetCacheKeyProvider(iya::StaticCacheKeyProvider({{"k2", Key('2')}, {"k1", Key('1')}}, Key('x')));
  if (!Signed(*rp, "R1")) return Fail("the k1 entry did not read once k1 was back");
  rp->SetCacheKeyProvider(iya::StaticCacheKeyProvider({{"k2", Key('2')}}, Key('x')));
  // Tampered.
  std::string key2 = rp->SessionStoreKey("R2");
  {
    std::lock_guard<std::mutex> lock(backing->mu);
    std::string &env = backing->entries[key2].access_token;
    size_t ct = env.find("\"ct\":\"") + 8;
    env[ct] = env[ct] == 'A' ? 'B' : 'A';
  }
  if (Signed(*rp, "R2") || Has(backing, key2)) return Fail("a tampered entry was accepted or kept");
  // A legacy plaintext entry where a key is configured.
  std::string key3 = rp->SessionStoreKey("R3");
  {
    std::lock_guard<std::mutex> lock(backing->mu);
    iya::SessionTokens legacy;
    legacy.access_token = "legacy-at";
    legacy.token_type = "Bearer";
    legacy.subject = "user-3";
    backing->entries[key3] = legacy;
  }
  if (Signed(*rp, "R3") || Has(backing, key3)) return Fail("a plaintext entry was accepted under a key");
  // Configuration form of the same.
  auto rp_conf = iya::RelyingParty::Create(provider.Config(KeysConfig()));
  rp_conf->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  SignIn(*rp_conf, "user-4", "R4");
  {
    std::lock_guard<std::mutex> lock(backing->mu);
    if (backing->entries[rp_conf->SessionStoreKey("R4")].token_type != iya::kSealedSessionType)
      return Fail("tokenCache.keys did not encrypt");
  }
  bool refused = false;
  try {
    iya::RelyingParty::Create(provider.Config("{\"tokenCache\":{\"keys\":[{\"kid\":\"k1\",\"key\":\"c2hvcnQ\"}],"
                                              "\"indexKey\":\"c2hvcnQ\"}}"));
  } catch (const iya::OidcError &e) {
    refused = std::string(e.code) == "config" && std::string(e.what()).find("c2hvcnQ") == std::string::npos;
  }
  if (!refused) return Fail("a short key was accepted, or the refusal printed it");
  return 0;
}

// A key provider that cannot answer (a key service outage): the read fails
// and the entry stays; once the provider answers again it reads.
class FlakyKeys : public iya::CacheKeyProvider {
 public:
  std::atomic<bool> down{false};
  void Current(std::string &kid, std::string &key) override {
    if (down) throw std::runtime_error("key service unavailable");
    kid = "k1";
    key = Key('1');
  }
  bool ById(const std::string &kid, std::string &key) override {
    if (down) throw std::runtime_error("key service unavailable");
    if (kid != "k1") return false;
    key = Key('1');
    return true;
  }
  std::string IndexKey() override { return Key('x'); }
};

int ProviderUnavailable() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.Config());
  auto backing = std::make_shared<Backing>();
  rp->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  auto keys = std::make_shared<FlakyKeys>();
  rp->SetCacheKeyProvider(keys);
  iya::Login login = SignIn(*rp, "user-1", "U1");
  std::string key = rp->SessionStoreKey("U1");
  keys->down = true;
  bool failed = false;
  try {
    rp->SessionAccessToken("U1");
  } catch (const std::exception &) {
    failed = true;
  }
  if (!failed) return Fail("a read succeeded with the key service down");
  if (!Has(backing, key)) return Fail("the entry went while the key service was down");
  keys->down = false;
  if (rp->SessionAccessToken("U1").access_token != login.access_token) return Fail("not readable once the service was back");
  return 0;
}

// A store whose next compare-and-set first lets another process sign the
// session out and sign it in again: the refresh that read the first sign-in
// must not overwrite the second.
class InterleavingStore : public SharedStore {
 public:
  InterleavingStore(std::shared_ptr<Backing> b, std::function<void()> hook) : SharedStore(std::move(b), true), hook_(std::move(hook)) {}
  int CompareAndSet(const std::string &id, const iya::SessionTokens *expected, const iya::SessionTokens *next) override {
    if (expected && next && hook_) {
      auto hook = std::move(hook_);
      hook_ = nullptr;
      hook();
    }
    return SharedStore::CompareAndSet(id, expected, next);
  }

 private:
  std::function<void()> hook_;
};

int ReSignInDuringRefresh() {
  for (bool sealed : {true, false}) {
    Provider provider;
    std::string config = sealed ? provider.Config(KeysConfig()) : provider.Config();
    auto one = iya::RelyingParty::Create(config);
    auto two = iya::RelyingParty::Create(config);
    auto backing = std::make_shared<Backing>();
    iya::Login second;
    one->SetSessionStore(std::make_shared<InterleavingStore>(backing, [&] {
      two->RemoveSession("G1");
      second = SignIn(*two, "user-1", "G1");
    }));
    two->SetSessionStore(std::make_shared<SharedStore>(backing, true));
    iya_test_provider_set_expires_in(provider.stub, 20);
    SignIn(*one, "user-1", "G1");
    iya_test_provider_set_expires_in(provider.stub, 300);
    try {
      one->SessionAccessToken("G1");
    } catch (const std::exception &) {
    }
    std::string mode = sealed ? "sealed" : "plaintext";
    if (second.refresh_token.empty()) return Fail(mode + ": the interleaving did not run");
    if (two->SessionAccessToken("G1").access_token != second.access_token)
      return Fail(mode + ": the refresh overwrote the new sign-in");
  }
  return 0;
}

// The index keeps at most 256 sessions of one subject: the 257th sign-in
// signs the oldest out, so a signal for the subject still reaches every
// session there is.
int IndexCapSignsOutOldest() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.Config(KeysConfig()));
  auto backing = std::make_shared<Backing>();
  rp->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  rp->IndexSessionsForSignals(true);
  iya::SessionTokens tokens;
  tokens.access_token = "at";
  tokens.token_type = "Bearer";
  tokens.subject = "user-cap";
  tokens.has_expires = true;
  tokens.expires_at = 4102444800;
  for (int i = 0; i < 257; i++) rp->PutSession("C-" + std::to_string(i), tokens);
  if (Has(backing, rp->SessionStoreKey("C-0"))) return Fail("the session past the index cap stayed");
  if (!Has(backing, rp->SessionStoreKey("C-256"))) return Fail("the newest session went");
  if (rp->RemoveSessionsOf("sub", "user-cap") != 256) return Fail("not every indexed session was removed");
  for (int i = 0; i < 257; i++)
    if (Has(backing, rp->SessionStoreKey("C-" + std::to_string(i)))) return Fail("a session of the subject stayed");
  return 0;
}

// A store whose index entries never take a write: the sign-in fails, and no
// session is written that a signal could not find.
class IndexRefusingStore : public SharedStore {
 public:
  using SharedStore::SharedStore;
  int CompareAndSet(const std::string &id, const iya::SessionTokens *expected, const iya::SessionTokens *next) override {
    if (id.compare(0, 2, "i.") == 0) return 0;
    return SharedStore::CompareAndSet(id, expected, next);
  }
};

int IndexFailureFailsSignIn() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.Config(KeysConfig()));
  auto backing = std::make_shared<Backing>();
  rp->SetSessionStore(std::make_shared<IndexRefusingStore>(backing, true));
  rp->IndexSessionsForSignals(true);
  bool failed = false;
  try {
    SignIn(*rp, "user-1", "F1");
  } catch (const iya::OidcError &) {
    failed = true;
  }
  if (!failed) return Fail("a sign-in that could not be indexed succeeded");
  if (Has(backing, rp->SessionStoreKey("F1"))) return Fail("a session that could not be indexed was written");
  return 0;
}

// A removal that fails (the store cannot answer): the event carries the
// error, the SET is not acknowledged, and the redelivered SET removes the
// entries once the store answers again.
class FailingStore : public SharedStore {
 public:
  using SharedStore::SharedStore;
  std::atomic<bool> down{false};
  bool Get(const std::string &id, iya::SessionTokens &out) override {
    if (down) throw std::runtime_error("store unavailable");
    return SharedStore::Get(id, out);
  }
};

int SignalNotAckedOnFailure() {
  Provider provider;
  iya_test_tx *tx = iya_test_tx_start();
  std::string config = provider.Config(KeysConfig());
  auto signer = iya::RelyingParty::Create(config);
  auto watcher = iya::RelyingParty::Create(config);
  auto backing = std::make_shared<Backing>();
  signer->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  auto failing = std::make_shared<FailingStore>(backing, true);
  watcher->SetSessionStore(failing);
  signer->IndexSessionsForSignals(true);
  iya::SignalsReceiver::Options opts;
  opts.headers = [] { return std::map<std::string, std::string>{{"Authorization", "Bearer app-token"}}; };
  opts.poll_interval_ms = 60000;
  opts.relying_party = watcher.get();
  std::mutex mu;
  std::vector<std::string> errors;
  auto rx = iya::SignalsReceiver::New(
      iya_test_tx_url(tx), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, opts);
  rx->On("*", [&](const iya::SignalEvent &e) {
    std::lock_guard<std::mutex> lock(mu);
    errors.push_back(e.cached_sessions_error);
  });
  rx->Start();
  for (int i = 0; i < 300 && iya_test_tx_polls(tx) < 1; i++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  SignIn(*signer, "user-a", "N1");
  std::string subject = "{\"format\":\"iss_sub\",\"iss\":\"" + std::string(iya_test_tx_url(tx)) + "\",\"sub\":\"user-a\"}";
  char *jti = iya_test_tx_deliver(tx, iya::EventURI("accountDisabled"), subject.c_str(), nullptr, 0);
  std::string sent = jti;
  iya_oidc_string_free(jti);
  int acks = iya_test_tx_ack_count(tx);
  failing->down = true;
  rx->PollOnce();
  failing->down = false;
  {
    std::lock_guard<std::mutex> lock(mu);
    if (errors.empty() || errors.back().empty()) return Fail("the event did not carry the removal error");
  }
  if (!Has(backing, signer->SessionStoreKey("N1"))) return Fail("the entry went although the store failed");
  rx->PollOnce();
  rx->PollOnce();
  bool acked = false;
  for (int i = acks; i < iya_test_tx_ack_count(tx); i++)
    if (sent == iya_test_tx_ack_at(tx, i)) acked = true;
  if (!acked) return Fail("the redelivered SET was not acknowledged");
  if (Has(backing, signer->SessionStoreKey("N1"))) return Fail("the redelivered SET did not remove the entry");
  rx->Stop();
  rx.reset();
  iya_test_tx_free(tx);
  return 0;
}

// The receiver's own tracked sessions: an account-wide event with a complex
// {user, session} subject ends every session of the user; only CAEP
// session-revoked narrows to the session; an account event naming only a
// session ends every session of that session's person.
int AccountEventEndsEveryTrackedSession() {
  iya_test_tx *tx = iya_test_tx_start();
  iya::SignalsReceiver::Options opts;
  opts.headers = [] { return std::map<std::string, std::string>{{"Authorization", "Bearer app-token"}}; };
  opts.poll_interval_ms = 60000;
  std::mutex mu;
  std::vector<std::string> ended;
  auto rx = iya::SignalsReceiver::New(
      iya_test_tx_url(tx),
      [&](const std::vector<std::string> &ids, const iya::SignalEvent &) {
        std::lock_guard<std::mutex> lock(mu);
        ended.insert(ended.end(), ids.begin(), ids.end());
      },
      opts);
  rx->Start();
  for (int i = 0; i < 300 && iya_test_tx_polls(tx) < 1; i++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  std::string iss = iya_test_tx_url(tx);
  auto user_a = "{\"format\":\"iss_sub\",\"iss\":\"" + iss + "\",\"sub\":\"user-a\"}";
  auto complex = "{\"format\":\"complex\",\"user\":" + user_a + ",\"session\":{\"format\":\"opaque\",\"id\":\"IDP-1\"}}";
  auto only_session = std::string("{\"format\":\"complex\",\"session\":{\"format\":\"opaque\",\"id\":\"IDP-1\"}}");
  auto run = [&](const char *event, const std::string &subject) {
    rx->Track("T-a1", "user-a", "", "IDP-1");
    rx->Track("T-a2", "user-a", "", "IDP-2");
    rx->Track("T-b1", "user-b", "", "IDP-3");
    {
      std::lock_guard<std::mutex> lock(mu);
      ended.clear();
    }
    iya_oidc_string_free(iya_test_tx_deliver(tx, iya::EventURI(event), subject.c_str(), nullptr, 0));
    rx->PollOnce();
    std::lock_guard<std::mutex> lock(mu);
    std::vector<std::string> out = ended;
    std::sort(out.begin(), out.end());
    rx->Untrack("T-a1");
    rx->Untrack("T-a2");
    rx->Untrack("T-b1");
    return out;
  };
  std::vector<std::string> both = {"T-a1", "T-a2"};
  for (const char *event : {"accountDisabled", "credentialCompromise", "sessionsRevoked", "accountPurged"}) {
    if (run(event, complex) != both) return Fail(std::string(event) + " with a complex subject did not end every session");
    if (run(event, only_session) != both) return Fail(std::string(event) + " naming a session did not end its person's");
  }
  if (run("sessionRevoked", complex) != std::vector<std::string>{"T-a1"}) return Fail("session-revoked did not narrow");
  rx->Stop();
  rx.reset();
  iya_test_tx_free(tx);
  return 0;
}

// A removal that misses because the index entry is under a key this process
// does not have is a failed removal: the SET is not acknowledged, and once
// the key is there the redelivered SET removes the entries.
int UnknownKidNotAcked() {
  Provider provider;
  iya_test_tx *tx = iya_test_tx_start();
  auto signer = iya::RelyingParty::Create(provider.Config(KeysConfig()));
  auto watcher = iya::RelyingParty::Create(provider.Config());
  auto backing = std::make_shared<Backing>();
  signer->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  watcher->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  watcher->SetCacheKeyProvider(iya::StaticCacheKeyProvider({{"k2", Key('2')}}, Key('x')));
  signer->IndexSessionsForSignals(true);
  iya::SignalsReceiver::Options opts;
  opts.headers = [] { return std::map<std::string, std::string>{{"Authorization", "Bearer app-token"}}; };
  opts.poll_interval_ms = 60000;
  opts.relying_party = watcher.get();
  auto rx = iya::SignalsReceiver::New(
      iya_test_tx_url(tx), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, opts);
  rx->Start();
  for (int i = 0; i < 300 && iya_test_tx_polls(tx) < 1; i++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  SignIn(*signer, "user-a", "K1");
  std::string subject = "{\"format\":\"iss_sub\",\"iss\":\"" + std::string(iya_test_tx_url(tx)) + "\",\"sub\":\"user-a\"}";
  char *jti = iya_test_tx_deliver(tx, iya::EventURI("accountDisabled"), subject.c_str(), nullptr, 0);
  std::string sent = jti;
  iya_oidc_string_free(jti);
  int acks = iya_test_tx_ack_count(tx);
  rx->PollOnce();
  rx->PollOnce();
  for (int i = acks; i < iya_test_tx_ack_count(tx); i++)
    if (sent == iya_test_tx_ack_at(tx, i)) return Fail("a SET whose removal missed under an unknown key was acknowledged");
  if (!Has(backing, signer->SessionStoreKey("K1"))) return Fail("the entry went without its key");
  watcher->SetCacheKeyProvider(iya::StaticCacheKeyProvider({{"k2", Key('2')}, {"k1", Key('1')}}, Key('x')));
  rx->PollOnce();
  rx->PollOnce();
  bool acked = false;
  for (int i = acks; i < iya_test_tx_ack_count(tx); i++)
    if (sent == iya_test_tx_ack_at(tx, i)) acked = true;
  if (!acked) return Fail("the redelivered SET was not acknowledged");
  if (Has(backing, signer->SessionStoreKey("K1"))) return Fail("the redelivered SET did not remove the entry");
  rx->Stop();
  rx.reset();
  iya_test_tx_free(tx);
  return 0;
}

// Past the cap, only a subject's index signs its oldest session out; a sid
// or email index just forgets it. An email the provider has not verified is
// not indexed at all.
int IndexKinds() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.Config(KeysConfig()));
  auto backing = std::make_shared<Backing>();
  rp->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  rp->IndexSessionsForSignals(true);
  iya::SessionTokens tokens;
  tokens.access_token = "at";
  tokens.token_type = "Bearer";
  tokens.has_expires = true;
  tokens.expires_at = 4102444800;
  for (int i = 0; i < 257; i++) {
    tokens.subject = "user-k" + std::to_string(i);
    tokens.claims_json = "{\"sid\":\"S-shared\",\"email\":\"shared@example.com\",\"email_verified\":true}";
    rp->PutSession("K-" + std::to_string(i), tokens);
  }
  for (int i = 0; i < 257; i++)
    if (!Has(backing, rp->SessionStoreKey("K-" + std::to_string(i))))
      return Fail("a sid or email index cap signed a session out");
  if (rp->RemoveSessionsOf("sub", "user-k0") != 1) return Fail("the subject index lost a session");
  tokens.subject = "user-u";
  tokens.claims_json = "{\"email\":\"unverified@example.com\",\"email_verified\":false}";
  rp->PutSession("U-1", tokens);
  tokens.subject = "user-v";
  tokens.claims_json = "{\"email\":\"verified@example.com\",\"email_verified\":true}";
  rp->PutSession("V-1", tokens);
  tokens.subject = "user-s";
  tokens.claims_json = "{\"email\":\"stringly@example.com\",\"email_verified\":\"true\"}";
  rp->PutSession("S-1", tokens);
  if (rp->RemoveSessionsOf("email", "stringly@example.com") != 0)
    return Fail("an email verified only by the string \"true\" was indexed");
  if (!Has(backing, rp->SessionStoreKey("S-1"))) return Fail("a string-verified email's session was removed");
  if (rp->RemoveSessionsOf("email", "unverified@example.com") != 0) return Fail("an unverified email was indexed");
  if (!Has(backing, rp->SessionStoreKey("U-1"))) return Fail("an unverified email's session was removed");
  if (rp->RemoveSessionsOf("email", "verified@example.com") != 1) return Fail("a verified email was not indexed");
  return 0;
}

// An index write drops the sessions that are gone (here: removed from the
// store behind the index's back, and older than the grace period).
int IndexPrunesGone() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.Config());
  auto backing = std::make_shared<Backing>();
  rp->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  rp->IndexSessionsForSignals(true);
  iya::SessionTokens tokens;
  tokens.access_token = "at";
  tokens.token_type = "Bearer";
  tokens.subject = "user-p";
  tokens.has_expires = true;
  tokens.expires_at = 4102444800;
  rp->PutSession("P-1", tokens);
  rp->PutSession("P-2", tokens);
  std::string p1 = rp->SessionStoreKey("P-1");
  std::string p2 = rp->SessionStoreKey("P-2");
  std::string index_key;
  {
    std::lock_guard<std::mutex> lock(backing->mu);
    backing->entries.erase(p1);
    for (auto &kv : backing->entries) {
      if (kv.first.compare(0, 2, "i.") != 0) continue;
      index_key = kv.first;
      // Both added long ago, so neither is inside the grace period.
      kv.second.claims_json = "{\"sessions\":[\"" + p1 + "\",\"" + p2 + "\"],\"added\":{\"" + p1 + "\":1,\"" + p2 +
                              "\":1}}";
    }
  }
  if (index_key.empty()) return Fail("no plaintext index entry");
  rp->PutSession("P-3", tokens);
  std::string doc;
  {
    std::lock_guard<std::mutex> lock(backing->mu);
    doc = backing->entries[index_key].claims_json;
  }
  if (doc.find(p1) != std::string::npos) return Fail("the gone session stayed in the index: " + doc);
  if (doc.find(p2) == std::string::npos || doc.find(rp->SessionStoreKey("P-3")) == std::string::npos)
    return Fail("a live session left the index: " + doc);
  return 0;
}

// The third Get of one key after it is armed runs a hook first: the re-read
// after a refresh answered invalid_grant (the first two are the read and the
// re-check under the refresh lock).
class ThirdGetStore : public SharedStore {
 public:
  using SharedStore::SharedStore;
  std::string key;
  std::function<void()> hook;
  int seen = 0;
  bool Get(const std::string &id, iya::SessionTokens &out) override {
    if (hook && id == key && ++seen == 3) {
      auto run = std::move(hook);
      hook = nullptr;
      run();
    }
    return SharedStore::Get(id, out);
  }
};

// A refresh answered invalid_grant, and meanwhile another process signed
// the session id in afresh (a new generation): the re-read does not take
// that sign-in's tokens as this refresh's, and leaves it in place.
int InvalidGrantNewGeneration() {
  Provider provider;
  std::string config = provider.Config(KeysConfig());
  auto one = iya::RelyingParty::Create(config);
  auto two = iya::RelyingParty::Create(config);
  auto backing = std::make_shared<Backing>();
  auto store = std::make_shared<ThirdGetStore>(backing, true);
  one->SetSessionStore(store);
  two->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  iya_test_provider_set_expires_in(provider.stub, 20);
  SignIn(*one, "user-1", "G2");
  iya_test_provider_set_expires_in(provider.stub, 300);
  iya_test_provider_revoke_refresh(provider.stub);
  iya::Login second;
  store->key = one->SessionStoreKey("G2");
  store->hook = [&] {
    two->RemoveSession("G2");
    second = SignIn(*two, "user-2", "G2");
  };
  bool refused = false;
  try {
    one->SessionAccessToken("G2");
  } catch (const iya::OidcError &) {
    refused = true;
  }
  if (second.access_token.empty()) return Fail("the interleaving did not run");
  if (!refused) return Fail("a refresh that failed took another sign-in's tokens");
  if (two->SessionAccessToken("G2").access_token != second.access_token) return Fail("the new sign-in was removed");
  return 0;
}

// A removal that keeps failing is redelivered only until removal_retry_sec
// (0 here): then the SET is refused, and every poll retries the removal
// locally until it succeeds.
int RemovalRetriedLocally() {
  Provider provider;
  iya_test_tx *tx = iya_test_tx_start();
  std::string config = provider.Config(KeysConfig());
  auto signer = iya::RelyingParty::Create(config);
  auto watcher = iya::RelyingParty::Create(config);
  auto backing = std::make_shared<Backing>();
  signer->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  auto failing = std::make_shared<FailingStore>(backing, true);
  watcher->SetSessionStore(failing);
  signer->IndexSessionsForSignals(true);
  iya::SignalsReceiver::Options opts;
  opts.headers = [] { return std::map<std::string, std::string>{{"Authorization", "Bearer app-token"}}; };
  opts.poll_interval_ms = 60000;
  opts.relying_party = watcher.get();
  opts.removal_retry_sec = 0;
  std::atomic<int> local{0};
  auto rx = iya::SignalsReceiver::New(
      iya_test_tx_url(tx), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, opts);
  rx->On("*", [&](const iya::SignalEvent &e) {
    if (e.cached_sessions_retried_locally) local++;
  });
  rx->Start();
  for (int i = 0; i < 300 && iya_test_tx_polls(tx) < 1; i++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  SignIn(*signer, "user-a", "L1");
  std::string subject = "{\"format\":\"iss_sub\",\"iss\":\"" + std::string(iya_test_tx_url(tx)) + "\",\"sub\":\"user-a\"}";
  char *jti = iya_test_tx_deliver(tx, iya::EventURI("accountDisabled"), subject.c_str(), nullptr, 0);
  std::string sent = jti;
  iya_oidc_string_free(jti);
  int acks = iya_test_tx_ack_count(tx);
  failing->down = true;
  rx->PollOnce();
  rx->PollOnce();
  if (local != 1) return Fail("the event was not marked as retried locally");
  if (std::string(iya_test_tx_err(tx, sent.c_str())).empty()) return Fail("the SET was not refused");
  for (int i = acks; i < iya_test_tx_ack_count(tx); i++)
    if (sent == iya_test_tx_ack_at(tx, i)) return Fail("a SET whose removal failed was acknowledged");
  if (!Has(backing, signer->SessionStoreKey("L1"))) return Fail("the entry went although the store failed");
  failing->down = false;
  rx->PollOnce();
  if (Has(backing, signer->SessionStoreKey("L1"))) return Fail("the local retry did not remove the entry");
  if (local != 1) return Fail("the SET was handled again");
  rx->Stop();
  rx.reset();
  iya_test_tx_free(tx);
  return 0;
}

// An account-wide event naming only a session, over two sessions: one this
// process can read, one under a key it does not have. The pass removes the
// readable one, leaves the other, tells on_end about both tracked rows it
// removed, and fails at the end (the SET is not acknowledged). Once the key
// is here, the redelivery removes the other and is acknowledged.
int SessionOnlyUnknownKidNotAcked() {
  Provider provider;
  iya_test_tx *tx = iya_test_tx_start();
  auto old_signer = iya::RelyingParty::Create(provider.Config());
  auto new_signer = iya::RelyingParty::Create(provider.Config());
  auto watcher = iya::RelyingParty::Create(provider.Config());
  auto backing = std::make_shared<Backing>();
  old_signer->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  new_signer->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  watcher->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  old_signer->SetCacheKeyProvider(iya::StaticCacheKeyProvider({{"k1", Key('1')}}, Key('x')));
  new_signer->SetCacheKeyProvider(iya::StaticCacheKeyProvider({{"k2", Key('2')}, {"k1", Key('1')}}, Key('x')));
  watcher->SetCacheKeyProvider(iya::StaticCacheKeyProvider({{"k2", Key('2')}}, Key('x')));
  old_signer->IndexSessionsForSignals(true);
  new_signer->IndexSessionsForSignals(true);
  iya::SessionTokens tokens;
  tokens.access_token = "at";
  tokens.token_type = "Bearer";
  tokens.has_expires = true;
  tokens.expires_at = 4102444800;
  tokens.subject = "user-old";
  tokens.claims_json = "{\"sid\":\"S-1\"}";
  old_signer->PutSession("O-1", tokens);
  tokens.subject = "user-new";
  new_signer->PutSession("N-1", tokens);
  iya::SignalsReceiver::Options opts;
  opts.headers = [] { return std::map<std::string, std::string>{{"Authorization", "Bearer app-token"}}; };
  opts.poll_interval_ms = 60000;
  opts.relying_party = watcher.get();
  std::mutex mu;
  std::vector<std::string> told;
  auto rx = iya::SignalsReceiver::New(
      iya_test_tx_url(tx),
      [&](const std::vector<std::string> &ids, const iya::SignalEvent &) {
        std::lock_guard<std::mutex> lock(mu);
        told.insert(told.end(), ids.begin(), ids.end());
      },
      opts);
  rx->Start();
  for (int i = 0; i < 300 && iya_test_tx_polls(tx) < 1; i++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  rx->Track("T-old", "user-old", "", "S-1");
  rx->Track("T-new", "user-new", "", "S-1");
  std::string subject = "{\"format\":\"complex\",\"session\":{\"format\":\"opaque\",\"id\":\"S-1\"}}";
  char *jti = iya_test_tx_deliver(tx, iya::EventURI("credentialCompromise"), subject.c_str(), nullptr, 0);
  std::string sent = jti;
  iya_oidc_string_free(jti);
  int acks = iya_test_tx_ack_count(tx);
  rx->PollOnce();
  rx->PollOnce();
  for (int i = acks; i < iya_test_tx_ack_count(tx); i++)
    if (sent == iya_test_tx_ack_at(tx, i)) return Fail("a SET naming an unreadable session was acknowledged");
  if (!Has(backing, old_signer->SessionStoreKey("O-1"))) return Fail("the unreadable entry went");
  if (Has(backing, new_signer->SessionStoreKey("N-1"))) return Fail("the readable entry stayed");
  {
    std::lock_guard<std::mutex> lock(mu);
    std::vector<std::string> got = told;
    std::sort(got.begin(), got.end());
    if (got != std::vector<std::string>{"T-new", "T-old"}) return Fail("on_end was not told about the removed rows");
  }
  watcher->SetCacheKeyProvider(iya::StaticCacheKeyProvider({{"k2", Key('2')}, {"k1", Key('1')}}, Key('x')));
  rx->PollOnce();
  rx->PollOnce();
  bool acked = false;
  for (int i = acks; i < iya_test_tx_ack_count(tx); i++)
    if (sent == iya_test_tx_ack_at(tx, i)) acked = true;
  if (!acked) return Fail("the redelivered SET was not acknowledged");
  if (Has(backing, old_signer->SessionStoreKey("O-1"))) return Fail("the redelivery did not remove the other entry");
  {
    std::lock_guard<std::mutex> lock(mu);
    if (told.size() != 2) return Fail("on_end was told twice about a row");
  }
  rx->Stop();
  rx.reset();
  iya_test_tx_free(tx);
  return 0;
}

// A removal retried from the local list ends only sessions signed in at or
// before the SET's iat plus the tolerance (60 s): one signed in 30 s after
// the event goes, one 120 s after stays, and one whose sign-in time is not
// known (stored by an earlier version) goes. Reading that one never makes
// up a sign-in time.
int RetryEndsOnlyEarlierSignIns() {
  Provider provider;
  iya_test_tx *tx = iya_test_tx_start();
  auto signer = iya::RelyingParty::Create(provider.Config());
  auto watcher = iya::RelyingParty::Create(provider.Config());
  auto backing = std::make_shared<Backing>();
  signer->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  auto failing = std::make_shared<FailingStore>(backing, true);
  watcher->SetSessionStore(failing);
  signer->IndexSessionsForSignals(true);
  iya::SessionTokens tokens;
  tokens.access_token = "at";
  tokens.token_type = "Bearer";
  tokens.subject = "user-t";
  tokens.has_expires = true;
  tokens.expires_at = 4102444800;
  for (const char *id : {"T-30", "T-120", "T-unknown"}) signer->PutSession(id, tokens);
  double now = static_cast<double>(std::time(nullptr));
  auto set_created = [&](const char *id, double at) {
    std::lock_guard<std::mutex> lock(backing->mu);
    auto &entry = backing->entries[signer->SessionStoreKey(id)];
    entry.created_at = at;
    entry.first_seen_at = 0;
  };
  set_created("T-30", now + 30);
  set_created("T-120", now + 120);
  set_created("T-unknown", 0);
  signer->SessionAccessToken("T-unknown");
  {
    std::lock_guard<std::mutex> lock(backing->mu);
    auto &entry = backing->entries[signer->SessionStoreKey("T-unknown")];
    if (entry.created_at != 0) return Fail("a read made up a sign-in time");
    if (entry.first_seen_at <= 0) return Fail("a read did not record when it first saw the entry");
  }
  iya::SignalsReceiver::Options opts;
  opts.headers = [] { return std::map<std::string, std::string>{{"Authorization", "Bearer app-token"}}; };
  opts.poll_interval_ms = 60000;
  opts.relying_party = watcher.get();
  opts.removal_retry_sec = 0;
  auto rx = iya::SignalsReceiver::New(
      iya_test_tx_url(tx), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, opts);
  rx->Start();
  for (int i = 0; i < 300 && iya_test_tx_polls(tx) < 1; i++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  std::string subject = "{\"format\":\"iss_sub\",\"iss\":\"" + std::string(iya_test_tx_url(tx)) + "\",\"sub\":\"user-t\"}";
  iya_oidc_string_free(iya_test_tx_deliver(tx, iya::EventURI("accountDisabled"), subject.c_str(), nullptr, 0));
  failing->down = true;
  rx->PollOnce();
  failing->down = false;
  rx->PollOnce();
  if (Has(backing, signer->SessionStoreKey("T-30"))) return Fail("a sign-in 30 s after the event stayed");
  if (!Has(backing, signer->SessionStoreKey("T-120"))) return Fail("a sign-in 120 s after the event went");
  if (Has(backing, signer->SessionStoreKey("T-unknown"))) return Fail("a session of unknown sign-in time stayed");
  if (signer->RemoveSessionsOf("sub", "user-t") != 1) return Fail("the kept session left the index");
  rx->Stop();
  rx.reset();
  iya_test_tx_free(tx);
  return 0;
}

// The receiver's own removals run before on_end: a callback that throws is
// logged, the tracked rows are gone, and the SET is acknowledged.
int OnEndThrowsAfterRemovals() {
  iya_test_tx *tx = iya_test_tx_start();
  iya::SignalsReceiver::Options opts;
  opts.headers = [] { return std::map<std::string, std::string>{{"Authorization", "Bearer app-token"}}; };
  opts.poll_interval_ms = 60000;
  std::atomic<int> calls{0};
  auto rx = iya::SignalsReceiver::New(
      iya_test_tx_url(tx),
      [&](const std::vector<std::string> &, const iya::SignalEvent &) {
        calls++;
        throw std::runtime_error("the application failed");
      },
      opts);
  rx->Start();
  for (int i = 0; i < 300 && iya_test_tx_polls(tx) < 1; i++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  rx->Track("T-1", "user-o", "", "");
  std::string subject = "{\"format\":\"iss_sub\",\"iss\":\"" + std::string(iya_test_tx_url(tx)) + "\",\"sub\":\"user-o\"}";
  char *jti = iya_test_tx_deliver(tx, iya::EventURI("accountDisabled"), subject.c_str(), nullptr, 0);
  std::string sent = jti;
  iya_oidc_string_free(jti);
  int acks = iya_test_tx_ack_count(tx);
  rx->PollOnce();
  rx->PollOnce();
  bool acked = false;
  for (int i = acks; i < iya_test_tx_ack_count(tx); i++)
    if (sent == iya_test_tx_ack_at(tx, i)) acked = true;
  if (!acked) return Fail("the SET was not acknowledged after on_end threw");
  if (calls != 1) return Fail("on_end ran " + std::to_string(calls.load()) + " times");
  // The row is gone: the same event again ends nothing.
  iya_oidc_string_free(iya_test_tx_deliver(tx, iya::EventURI("accountDisabled"), subject.c_str(), nullptr, 0));
  rx->PollOnce();
  rx->PollOnce();
  if (calls != 1) return Fail("the tracked row stayed after on_end threw");
  rx->Stop();
  rx.reset();
  iya_test_tx_free(tx);
  return 0;
}

// A receiver over a store that can be taken down, for the retry tests.
struct DownRig {
  Provider provider;
  iya_test_tx *tx = iya_test_tx_start();
  std::shared_ptr<Backing> backing = std::make_shared<Backing>();
  std::unique_ptr<iya::RelyingParty> signer;
  std::unique_ptr<iya::RelyingParty> watcher;
  std::shared_ptr<FailingStore> failing;
  std::unique_ptr<iya::SignalsReceiver> rx;
  explicit DownRig(const std::function<void(iya::SignalsReceiver::Options &)> &tune) {
    std::string config = provider.Config(KeysConfig());
    signer = iya::RelyingParty::Create(config);
    watcher = iya::RelyingParty::Create(config);
    signer->SetSessionStore(std::make_shared<SharedStore>(backing, true));
    failing = std::make_shared<FailingStore>(backing, true);
    watcher->SetSessionStore(failing);
    signer->IndexSessionsForSignals(true);
    iya::SignalsReceiver::Options opts;
    opts.headers = [] { return std::map<std::string, std::string>{{"Authorization", "Bearer app-token"}}; };
    opts.poll_interval_ms = 60000;
    opts.relying_party = watcher.get();
    tune(opts);
    rx = iya::SignalsReceiver::New(
        iya_test_tx_url(tx), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, opts);
    rx->Start();
    for (int i = 0; i < 300 && iya_test_tx_polls(tx) < 1; i++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  ~DownRig() {
    rx->Stop();
    rx.reset();
    iya_test_tx_free(tx);
  }
  std::string Deliver(const std::string &sub) {
    std::string subject = "{\"format\":\"iss_sub\",\"iss\":\"" + std::string(iya_test_tx_url(tx)) + "\",\"sub\":\"" + sub + "\"}";
    char *jti = iya_test_tx_deliver(tx, iya::EventURI("accountDisabled"), subject.c_str(), nullptr, 0);
    std::string out = jti;
    iya_oidc_string_free(jti);
    return out;
  }
  void Session(const std::string &id, const std::string &sub) {
    iya::SessionTokens tokens;
    tokens.access_token = "at";
    tokens.token_type = "Bearer";
    tokens.subject = sub;
    tokens.has_expires = true;
    tokens.expires_at = 4102444800;
    signer->PutSession(id, tokens);
  }
};

// With room for one first failure, a SET pushed out by another is past its
// window when it comes back (refused and retried locally), never given a
// fresh one; the SET that pushed it out is still redelivered.
int EvictedFailureIsPastWindow() {
  DownRig rig([](iya::SignalsReceiver::Options &o) { o.removal_retry_max = 1; });
  rig.Session("E-a", "user-ea");
  rig.Session("E-b", "user-eb");
  rig.failing->down = true;
  std::string a = rig.Deliver("user-ea");
  rig.rx->PollOnce();
  std::string b = rig.Deliver("user-eb");
  rig.rx->PollOnce();
  rig.rx->PollOnce();
  rig.rx->PollOnce();  // carries the refusal to the transmitter
  if (std::string(iya_test_tx_err(rig.tx, a.c_str())).empty()) return Fail("the pushed-out SET got a fresh window");
  if (!std::string(iya_test_tx_err(rig.tx, b.c_str())).empty()) return Fail("the SET in its window was refused");
  rig.failing->down = false;
  rig.rx->PollOnce();
  if (Has(rig.backing, rig.signer->SessionStoreKey("E-a"))) return Fail("the local retry did not remove E-a");
  return 0;
}

// A SET whose iat is more than removal_retry_sec ago is past its window on
// its first failure, whatever is remembered: refused at once and retried
// locally. A fresh SET failing the same way is redelivered.
int OldIatIsPastWindow() {
  DownRig rig([](iya::SignalsReceiver::Options &) {});
  rig.Session("I-old", "user-io");
  rig.Session("I-new", "user-in");
  rig.failing->down = true;
  iya_test_tx_set_iat_offset(rig.tx, -16 * 60);
  std::string old_set = rig.Deliver("user-io");
  iya_test_tx_set_iat_offset(rig.tx, 0);
  std::string new_set = rig.Deliver("user-in");
  rig.rx->PollOnce();
  rig.rx->PollOnce();
  if (std::string(iya_test_tx_err(rig.tx, old_set.c_str())).empty()) return Fail("a SET 16 minutes old got a window");
  if (!std::string(iya_test_tx_err(rig.tx, new_set.c_str())).empty()) return Fail("a fresh SET was refused");
  rig.failing->down = false;
  rig.rx->PollOnce();
  rig.rx->PollOnce();
  // I-old was signed in after that SET's iat (plus the tolerance), so its
  // local retry keeps it; the fresh SET's redelivery removes I-new.
  if (!Has(rig.backing, rig.signer->SessionStoreKey("I-old"))) return Fail("a sign-in after the old SET went");
  if (Has(rig.backing, rig.signer->SessionStoreKey("I-new"))) return Fail("the redelivered SET did not remove I-new");
  return 0;
}

// A key service that answers ById a set number of times, then fails
// (allowed < 0: always answers).
class CountedKeys : public iya::CacheKeyProvider {
 public:
  std::atomic<int> allowed{-1};
  void Current(std::string &kid, std::string &key) override {
    kid = "k1";
    key = Key('1');
  }
  bool ById(const std::string &kid, std::string &key) override {
    int left = allowed.load();
    if (left == 0) throw std::runtime_error("key service unavailable");
    if (left > 0) allowed--;
    if (kid != "k1") return false;
    key = Key('1');
    return true;
  }
  std::string IndexKey() override { return Key('x'); }
};

// A retried removal past the bound, while the key service cannot read the
// sessions: nothing is removed whose sign-in time is unknown at that moment,
// so a sign-in made after the event survives; once the service answers, the
// retry removes the earlier sign-in only.
int RetryWithKeysDownKeepsLaterSignIn() {
  Provider provider;
  iya_test_tx *tx = iya_test_tx_start();
  auto keys = std::make_shared<CountedKeys>();
  auto signer = iya::RelyingParty::Create(provider.Config());
  auto watcher = iya::RelyingParty::Create(provider.Config());
  auto backing = std::make_shared<Backing>();
  signer->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  watcher->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  signer->SetCacheKeyProvider(keys);
  watcher->SetCacheKeyProvider(keys);
  signer->IndexSessionsForSignals(true);
  iya::SessionTokens tokens;
  tokens.access_token = "at";
  tokens.token_type = "Bearer";
  tokens.subject = "user-kd";
  tokens.has_expires = true;
  tokens.expires_at = 4102444800;
  signer->PutSession("K-before", tokens);
  iya::SignalsReceiver::Options opts;
  opts.headers = [] { return std::map<std::string, std::string>{{"Authorization", "Bearer app-token"}}; };
  opts.poll_interval_ms = 60000;
  opts.relying_party = watcher.get();
  opts.removal_retry_sec = 0;
  opts.retry_clock_tolerance_sec = 0;
  auto rx = iya::SignalsReceiver::New(
      iya_test_tx_url(tx), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, opts);
  rx->Start();
  for (int i = 0; i < 300 && iya_test_tx_polls(tx) < 1; i++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  std::string subject = "{\"format\":\"iss_sub\",\"iss\":\"" + std::string(iya_test_tx_url(tx)) + "\",\"sub\":\"user-kd\"}";
  // The SET's iat (whole seconds) is after K-before's sign-in and before
  // K-after's; the tolerance is 0.
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));
  iya_oidc_string_free(iya_test_tx_deliver(tx, iya::EventURI("accountDisabled"), subject.c_str(), nullptr, 0));
  keys->allowed = 0;
  rx->PollOnce();  // fails, refused, on the local list
  keys->allowed = -1;
  signer->PutSession("K-after", tokens);
  if (!Has(backing, signer->SessionStoreKey("K-before"))) return Fail("K-before went with the keys down");
  keys->allowed = 1;  // the index entry reads; the sessions do not
  rx->PollOnce();
  keys->allowed = -1;
  if (!Has(backing, signer->SessionStoreKey("K-after"))) return Fail("a sign-in after the event went on a retry");
  if (!Has(backing, signer->SessionStoreKey("K-before"))) return Fail("an unreadable entry was removed on a retry");
  rx->PollOnce();
  if (Has(backing, signer->SessionStoreKey("K-before"))) return Fail("the retry did not remove K-before");
  if (!Has(backing, signer->SessionStoreKey("K-after"))) return Fail("the retry removed K-after");
  rx->Stop();
  rx.reset();
  iya_test_tx_free(tx);
  return 0;
}

// Keys whose current id can change, and which know only some ids.
class SwitchKeys : public iya::CacheKeyProvider {
 public:
  std::mutex mu;
  std::string current = "k1";
  std::set<std::string> known = {"k1", "k2"};
  void Current(std::string &kid, std::string &key) override {
    std::lock_guard<std::mutex> lock(mu);
    kid = current;
    key = Key(current == "k1" ? '1' : '2');
  }
  bool ById(const std::string &kid, std::string &key) override {
    std::lock_guard<std::mutex> lock(mu);
    if (!known.count(kid)) return false;
    key = Key(kid == "k1" ? '1' : '2');
    return true;
  }
  std::string IndexKey() override { return Key('x'); }
};

// Past the bound, a retry removes an entry this process cannot read only
// when it was left at the first failure and still carries the same sign-in
// marker; a sign-in made since (a new entry, or the same session id signed
// in again) is kept.
int RetryRemovesOnlyCapturedSignIns() {
  Provider provider;
  iya_test_tx *tx = iya_test_tx_start();
  auto signer_keys = std::make_shared<SwitchKeys>();
  auto watcher_keys = std::make_shared<SwitchKeys>();
  watcher_keys->known = {"k1"};
  auto signer = iya::RelyingParty::Create(provider.Config());
  auto watcher = iya::RelyingParty::Create(provider.Config());
  auto backing = std::make_shared<Backing>();
  signer->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  watcher->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  signer->SetCacheKeyProvider(signer_keys);
  watcher->SetCacheKeyProvider(watcher_keys);
  signer->IndexSessionsForSignals(true);
  iya::SessionTokens tokens;
  tokens.access_token = "at";
  tokens.token_type = "Bearer";
  tokens.has_expires = true;
  tokens.expires_at = 4102444800;
  auto put = [&](const char *id, const char *who, const char *kid) {
    {
      std::lock_guard<std::mutex> lock(signer_keys->mu);
      signer_keys->current = kid;
    }
    tokens.subject = who;
    signer->PutSession(id, tokens);
  };
  // Under k2 (unknown to the watcher), then one under k1, which reseals the
  // index under k1 so the watcher can read the list.
  put("C-gone", "user-ca", "k2");
  put("C-again", "user-cb", "k2");
  put("C-read-a", "user-ca", "k1");
  put("C-read-b", "user-cb", "k1");
  iya::SignalsReceiver::Options opts;
  opts.headers = [] { return std::map<std::string, std::string>{{"Authorization", "Bearer app-token"}}; };
  opts.poll_interval_ms = 60000;
  opts.relying_party = watcher.get();
  opts.removal_retry_sec = 0;
  auto rx = iya::SignalsReceiver::New(
      iya_test_tx_url(tx), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, opts);
  rx->Start();
  for (int i = 0; i < 300 && iya_test_tx_polls(tx) < 1; i++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  for (const char *who : {"user-ca", "user-cb"}) {
    std::string subject = "{\"format\":\"iss_sub\",\"iss\":\"" + std::string(iya_test_tx_url(tx)) + "\",\"sub\":\"" + who + "\"}";
    iya_oidc_string_free(iya_test_tx_deliver(tx, iya::EventURI("accountDisabled"), subject.c_str(), nullptr, 0));
  }
  rx->PollOnce();  // fails on the k2 entries: refused, on the local list
  if (Has(backing, signer->SessionStoreKey("C-read-a")) || Has(backing, signer->SessionStoreKey("C-read-b")))
    return Fail("a readable entry the event covers was not removed");
  if (!Has(backing, signer->SessionStoreKey("C-gone"))) return Fail("an unreadable entry went at the first failure");
  // Since then: C-again signed in afresh, and a new sign-in, both under k2.
  put("C-again", "user-cb", "k2");
  put("C-new", "user-ca", "k2");
  put("C-index", "user-ca", "k1");  // keeps user-ca's index readable
  put("C-index-b", "user-cb", "k1");
  rx->PollOnce();
  if (Has(backing, signer->SessionStoreKey("C-gone"))) return Fail("the captured entry was not removed past the bound");
  if (!Has(backing, signer->SessionStoreKey("C-again"))) return Fail("a session signed in again was removed");
  if (!Has(backing, signer->SessionStoreKey("C-new"))) return Fail("a later sign-in was removed");
  rx->Stop();
  rx.reset();
  iya_test_tx_free(tx);
  return 0;
}

// A removal on the local list past its deadline is dropped: once the store
// answers again, nothing more is removed.
int LocalRetryDeadlineDrops() {
  DownRig rig([](iya::SignalsReceiver::Options &o) {
    o.removal_retry_sec = 0;
    o.local_retry_deadline_sec = 1;
  });
  rig.Session("D-1", "user-dl");
  rig.failing->down = true;
  rig.Deliver("user-dl");
  rig.rx->PollOnce();  // fails: refused, on the local list
  std::this_thread::sleep_for(std::chrono::milliseconds(1200));
  rig.failing->down = false;
  rig.rx->PollOnce();  // past the deadline: dropped
  rig.rx->PollOnce();
  if (!Has(rig.backing, rig.signer->SessionStoreKey("D-1"))) return Fail("a removal past its deadline still ran");
  return 0;
}

// An email is matched only when verified: Login::email is empty for an
// unverified address, so the demo and Track never see it.
int UnverifiedEmailIsNotTaken() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.Config());
  iya::Login verified = SignIn(*rp, "user-ve", "V-1");
  if (verified.email != "user-ve@example.com") return Fail("a verified email was not taken");
  iya::Login unverified = SignIn(*rp, "unverified-ve", "V-2");
  if (!unverified.email.empty()) return Fail("an unverified email was taken");
  iya::Login as_string = SignIn(*rp, "strverified-ve", "V-3");
  if (!as_string.email.empty()) return Fail("email_verified as the string \"true\" was taken");
  return 0;
}

// The deadline: configured, or the bound plus the absolute lifetime (30
// days when off) plus 60 s, from the first failure. Just before it the
// removal is still retried.
int LocalRetryDeadlineBoundary() {
  using iya::detail::LocalRetryDeadlineSec;
  if (LocalRetryDeadlineSec(0, 900, 2592000) != 900 + 2592000 + 60) return Fail("derived deadline");
  if (LocalRetryDeadlineSec(0, 900, 3600) != 900 + 3600 + 60) return Fail("derived from the lifetime");
  if (LocalRetryDeadlineSec(0, 900, 0) != 900 + 2592000 + 60) return Fail("lifetime off is 30 days");
  if (LocalRetryDeadlineSec(5, 900, 3600) != 5) return Fail("a configured deadline");
  iya::SignalsReceiver::Options defaults;
  if (defaults.local_retry_deadline_sec != 0) return Fail("the default is not derived");
  DownRig rig([](iya::SignalsReceiver::Options &o) {
    o.removal_retry_sec = 0;
    o.local_retry_deadline_sec = 3;
  });
  rig.Session("B-1", "user-bd");
  rig.failing->down = true;
  rig.Deliver("user-bd");
  rig.rx->PollOnce();  // fails: refused, on the local list
  std::this_thread::sleep_for(std::chrono::milliseconds(1500));
  rig.failing->down = false;
  rig.rx->PollOnce();  // before the deadline: retried, and removed
  if (Has(rig.backing, rig.signer->SessionStoreKey("B-1"))) return Fail("a removal before its deadline did not run");
  return 0;
}

// The sign-in marker outside the envelope is checked against the sealed
// one: an entry whose marker was changed in the store is no session.
int ChangedMarkerIsBad() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.Config());
  auto backing = std::make_shared<Backing>();
  rp->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  rp->SetCacheKeyProvider(std::make_shared<CountedKeys>());
  iya::SessionTokens tokens;
  tokens.access_token = "at";
  tokens.token_type = "Bearer";
  tokens.subject = "user-mk";
  tokens.has_expires = true;
  tokens.expires_at = 4102444800;
  rp->PutSession("M-1", tokens);
  std::string key = rp->SessionStoreKey("M-1");
  {
    std::lock_guard<std::mutex> lock(backing->mu);
    auto &entry = backing->entries[key];
    if (entry.generation.empty()) return Fail("a sealed entry carries no marker");
  }
  if (rp->SessionAccessToken("M-1").access_token != "at") return Fail("the entry did not read back");
  {
    std::lock_guard<std::mutex> lock(backing->mu);
    backing->entries[key].generation = "changed";
  }
  try {
    rp->SessionAccessToken("M-1");
    return Fail("an entry with a changed marker was a session");
  } catch (const iya::OidcError &) {
    // No session: expected.
  }
  if (Has(backing, key)) return Fail("an entry with a changed marker was kept");
  return 0;
}

// A redelivery inside the window uses the same cut-off as a retry: a
// sign-in made after the event (and its first failed delivery) survives it.
int RedeliveryKeepsLaterSignIn() {
  DownRig rig([](iya::SignalsReceiver::Options &o) { o.retry_clock_tolerance_sec = 0; });
  rig.Session("R-before", "user-rd");
  rig.failing->down = true;
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));
  std::string sent = rig.Deliver("user-rd");
  rig.rx->PollOnce();
  rig.failing->down = false;
  rig.Session("R-after", "user-rd");
  rig.rx->PollOnce();
  rig.rx->PollOnce();
  if (!std::string(iya_test_tx_err(rig.tx, sent.c_str())).empty()) return Fail("a SET in its window was refused");
  if (Has(rig.backing, rig.signer->SessionStoreKey("R-before"))) return Fail("the redelivery did not remove R-before");
  if (!Has(rig.backing, rig.signer->SessionStoreKey("R-after"))) return Fail("the redelivery removed a later sign-in");
  return 0;
}

// Each poll retries at most 100 removals from the local list, starting
// with the ones not tried yet.
int RetryBudgetPerPoll() {
  DownRig rig([](iya::SignalsReceiver::Options &o) { o.removal_retry_sec = 0; });
  const int kMany = 150;
  for (int i = 0; i < kMany; i++) rig.Session("B-" + std::to_string(i), "user-b" + std::to_string(i));
  rig.failing->down = true;
  for (int i = 0; i < kMany; i++) rig.Deliver("user-b" + std::to_string(i));
  for (int i = 0; i < 8; i++) rig.rx->PollOnce();
  auto left = [&] {
    int n = 0;
    for (int i = 0; i < kMany; i++) n += Has(rig.backing, rig.signer->SessionStoreKey("B-" + std::to_string(i)));
    return n;
  };
  if (left() != kMany) return Fail("entries went while the store was down");
  rig.failing->down = false;
  rig.rx->PollOnce();
  if (left() != kMany - 100) return Fail("one poll retried " + std::to_string(kMany - left()) + " removals, not 100");
  rig.rx->PollOnce();
  if (left() != 0) return Fail("the second poll did not retry the rest");
  return 0;
}

// The application's own sign-out never fails on a key problem: with the key
// service down it still deletes the entry, without decrypting it.
int SignOutWithKeysDown() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.Config());
  auto backing = std::make_shared<Backing>();
  rp->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  auto keys = std::make_shared<FlakyKeys>();
  rp->SetCacheKeyProvider(keys);
  SignIn(*rp, "user-1", "D1");
  std::string key = rp->SessionStoreKey("D1");
  keys->down = true;
  try {
    rp->RemoveSession("D1");
  } catch (const std::exception &e) {
    return Fail(std::string("the sign-out failed: ") + e.what());
  }
  if (Has(backing, key)) return Fail("the entry stayed after the sign-out");
  return 0;
}

// idleTimeoutSec and absoluteLifetimeSec at the read; 0 turns one off; the
// read writes lastUsedAt back.
int Lifetimes() {
  Provider provider;
  auto backing = std::make_shared<Backing>();
  auto rp = iya::RelyingParty::Create(
      provider.Config("{\"tokenCache\":{\"idleTimeoutSec\":100,\"absoluteLifetimeSec\":1000}}"));
  rp->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  auto edit = [&](const std::string &id, const std::function<void(iya::SessionTokens &)> &fn) {
    std::lock_guard<std::mutex> lock(backing->mu);
    fn(backing->entries[rp->SessionStoreKey(id)]);
  };
  double now = static_cast<double>(std::time(nullptr));
  SignIn(*rp, "user-1", "L1");
  edit("L1", [&](iya::SessionTokens &t) { t.last_used_at = now - 200; });
  if (Signed(*rp, "L1") || Has(backing, rp->SessionStoreKey("L1"))) return Fail("idle entry kept");
  SignIn(*rp, "user-1", "L2");
  edit("L2", [&](iya::SessionTokens &t) { t.created_at = now - 2000; });
  if (Signed(*rp, "L2")) return Fail("entry past its absolute lifetime kept");
  SignIn(*rp, "user-1", "L3");
  edit("L3", [&](iya::SessionTokens &t) { t.last_used_at = now - 90; });
  if (!Signed(*rp, "L3")) return Fail("entry within the idle timeout refused");
  double touched = 0;
  edit("L3", [&](iya::SessionTokens &t) { touched = t.last_used_at; });
  if (touched < now - 5) return Fail("lastUsedAt not written back");
  auto off = iya::RelyingParty::Create(
      provider.Config("{\"tokenCache\":{\"idleTimeoutSec\":0,\"absoluteLifetimeSec\":0}}"));
  auto backing2 = std::make_shared<Backing>();
  off->SetSessionStore(std::make_shared<SharedStore>(backing2, true));
  SignIn(*off, "user-1", "L4");
  {
    std::lock_guard<std::mutex> lock(backing2->mu);
    auto &t = backing2->entries[off->SessionStoreKey("L4")];
    t.created_at = now - 1e8;
    t.last_used_at = now - 1e8;
  }
  if (!Signed(*off, "L4")) return Fail("0 did not turn the lifetimes off");
  bool refused = false;
  try {
    iya::RelyingParty::Create(provider.Config("{\"tokenCache\":{\"idleTimeoutSec\":-1}}"));
  } catch (const iya::OidcError &) {
    refused = true;
  }
  if (!refused) return Fail("a negative idle timeout was accepted");
  return 0;
}

// Two relying parties ("processes") over one backing store; the second runs
// the receiver. Each event removes exactly the sessions it names, in the
// store, and nothing else.
int SignalsRemoveExactly() {
  Provider provider;
  iya_test_tx *tx = iya_test_tx_start();
  std::string config = provider.Config(KeysConfig());
  auto signer = iya::RelyingParty::Create(config);
  auto watcher = iya::RelyingParty::Create(config);
  auto backing = std::make_shared<Backing>();
  signer->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  watcher->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  signer->IndexSessionsForSignals(true);
  iya::SignalsReceiver::Options opts;
  opts.headers = [] { return std::map<std::string, std::string>{{"Authorization", "Bearer app-token"}}; };
  opts.poll_interval_ms = 60000;
  opts.relying_party = watcher.get();
  std::atomic<size_t> removed{0};
  auto rx = iya::SignalsReceiver::New(
      iya_test_tx_url(tx), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, opts);
  rx->On("*", [&](const iya::SignalEvent &e) { removed += e.cached_sessions_removed; });
  rx->Start();
  for (int i = 0; i < 300 && iya_test_tx_polls(tx) < 1; i++) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  std::string iss = iya_test_tx_url(tx);
  auto iss_sub = [&](const std::string &sub) {
    return "{\"format\":\"iss_sub\",\"iss\":\"" + iss + "\",\"sub\":\"" + sub + "\"}";
  };
  struct Case {
    const char *event;
    std::string subject;
    bool removes_a;
  };
  std::vector<Case> cases = {
      {"sessionRevoked", "{\"format\":\"complex\",\"session\":{\"format\":\"opaque\",\"id\":\"sid-user-a\"}}", true},
      {"sessionRevoked", iss_sub("user-a"), true},
      {"accountDisabled",
       "{\"format\":\"complex\",\"user\":" + iss_sub("user-a") +
           ",\"session\":{\"format\":\"opaque\",\"id\":\"sid-user-a\"}}",
       true},
      {"credentialCompromise", "{\"format\":\"complex\",\"session\":{\"format\":\"opaque\",\"id\":\"sid-user-a\"}}",
       true},
      {"credentialChange", iss_sub("user-a"), true},
      {"tokenClaimsChange", iss_sub("user-a"), true},
      {"sessionsRevoked", iss_sub("user-a"), true},
      {"accountDisabled", iss_sub("user-a"), true},
      {"accountPurged", iss_sub("user-a"), true},
      {"credentialCompromise", iss_sub("user-a"), true},
      {"identifierChanged", iss_sub("user-a"), true},
      {"credentialChange", "{\"format\":\"email\",\"email\":\"User-A@example.com\"}", true},
      {"assuranceLevelChange", iss_sub("user-a"), false},
      {"sessionRevoked", iss_sub("user-nobody"), false},
  };
  int round = 0;
  for (const auto &c : cases) {
    round++;
    std::string r = std::to_string(round);
    SignIn(*signer, "user-a", "A1-" + r);
    SignIn(*signer, "user-a", "A2-" + r);
    SignIn(*signer, "user-b", "B1-" + r);
    removed = 0;
    iya_oidc_string_free(iya_test_tx_deliver(tx, iya::EventURI(c.event), c.subject.c_str(), nullptr, 0));
    rx->PollOnce();
    std::string what = std::string(c.event) + " " + c.subject;
    bool a1 = Has(backing, signer->SessionStoreKey("A1-" + r));
    bool a2 = Has(backing, signer->SessionStoreKey("A2-" + r));
    if (c.removes_a && (a1 || a2)) return Fail(what + ": user-a's entries stayed");
    if (c.removes_a && removed != 2) return Fail(what + ": reported " + std::to_string(removed.load()) + " removed");
    if (!c.removes_a && (!a1 || !a2)) return Fail(what + ": removed entries it does not name");
    if (!c.removes_a && removed != 0) return Fail(what + ": reported a removal");
    if (!Has(backing, signer->SessionStoreKey("B1-" + r))) return Fail(what + ": removed user-b's entry");
    if (c.removes_a && Signed(*signer, "A1-" + r)) return Fail(what + ": the signing-in process still has A1");
    if (!Signed(*signer, "B1-" + r)) return Fail(what + ": B1 signed out");
    signer->RemoveSession("A1-" + r);
    signer->RemoveSession("A2-" + r);
    signer->RemoveSession("B1-" + r);
  }
  // Without a receiver nothing is indexed, and the default is unchanged.
  auto plain = iya::RelyingParty::Create(provider.Config());
  auto backing2 = std::make_shared<Backing>();
  plain->SetSessionStore(std::make_shared<SharedStore>(backing2, true));
  SignIn(*plain, "user-a", "N1");
  {
    std::lock_guard<std::mutex> lock(backing2->mu);
    if (backing2->entries.size() != 1) return Fail("index entries written with no receiver");
  }
  rx->Stop();
  rx.reset();
  iya_test_tx_free(tx);
  return 0;
}

// Nothing printable carries a token, a refresh token, the session handle, a
// code verifier or a nonce, and no error names the session handle.
int Redaction() {
  Provider provider;
  auto rp = iya::RelyingParty::Create(provider.Config());
  iya::Transaction txn = rp->Authorize();
  iya::Login login = SignIn(*rp, "user-1", "handle-secret-123");
  iya::Access access = rp->SessionAccessToken("handle-secret-123");
  iya::SessionTokens tokens;
  tokens.access_token = login.access_token;
  tokens.refresh_token = login.refresh_token;
  tokens.id_token = login.id_token;
  std::ostringstream out;
  out << login << access << tokens << txn;
  std::string text = out.str();
  for (const auto &secret : {login.access_token, login.refresh_token, login.id_token, std::string("handle-secret-123"),
                             txn.code_verifier, txn.nonce, txn.state})
    if (!secret.empty() && text.find(secret) != std::string::npos) return Fail("printed a secret: " + text);
  if (text.find("<redacted>") == std::string::npos) return Fail("nothing marked redacted");
  try {
    rp->SessionAccessToken("another-secret-handle");
    return Fail("an unknown session was accepted");
  } catch (const iya::OidcError &e) {
    if (std::string(e.what()).find("another-secret-handle") != std::string::npos) return Fail("the error names the handle");
  }
  return 0;
}

// The opt-in hardening: core files off, not dumpable, keys locked; the
// library never does it by itself (the other cases run without it).
int Hardening() {
  if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 1) return Fail("the process was not dumpable before (did the library harden it?)");
  iya::HardenProcess(iya::kHardenAll);
  struct rlimit core;
  if (getrlimit(RLIMIT_CORE, &core) != 0 || core.rlim_cur != 0) return Fail("core files still allowed");
  if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0) return Fail("still dumpable");
  if (!tc::LockingKeys()) return Fail("keys not locked");
  tc::SecretKey key = tc::SecretKey::Random();
  if (key.size() != 32) return Fail("key");
  iya_oidc_error err;
  if (iya_oidc_harden_process(IYA_OIDC_HARDEN_NO_CORE_FILES, &err) != IYA_OIDC_OK) return Fail("C API");
  return 0;
}

// ---------------------------------------------------------------------------
// Concurrency: barrier-started callers, many rounds, two relying parties
// ("processes") over one backing store.

// Sixteen callers, half in each process, ask for an expiring session's token
// at once: every one gets a token, and the entry stays one readable session.
int ConcurrentRefreshAcrossProcesses() {
  for (int cas = 1; cas >= 0; cas--) {
    Provider provider;
    std::string config = provider.Config(KeysConfig());
    auto one = iya::RelyingParty::Create(config);
    auto two = iya::RelyingParty::Create(config);
    auto backing = std::make_shared<Backing>();
    one->SetSessionStore(std::make_shared<SharedStore>(backing, cas != 0));
    two->SetSessionStore(std::make_shared<SharedStore>(backing, cas != 0));
    for (int round = 0; round < 8; round++) {
      std::string id = "C-" + std::to_string(cas) + "-" + std::to_string(round);
      iya_test_provider_set_expires_in(provider.stub, 20);
      SignIn(*one, "user-" + std::to_string(round), id);
      iya_test_provider_set_expires_in(provider.stub, 300);
      std::atomic<int> errors{0};
      Together(16, [&](int i) {
        try {
          (i % 2 ? *one : *two).SessionAccessToken(id);
        } catch (const std::exception &) {
          errors++;
        }
      });
      if (errors) return Fail("round " + std::to_string(round) + ": " + std::to_string(errors.load()) + " callers failed");
      if (!Signed(*one, id) || !Signed(*two, id)) return Fail("the session was lost");
    }
  }
  return 0;
}

// A sign-out in one process and a refresh in the other, released together:
// the entry never comes back.
int SignOutRacesRefresh() {
  Provider provider;
  std::string config = provider.Config(KeysConfig());
  auto one = iya::RelyingParty::Create(config);
  auto two = iya::RelyingParty::Create(config);
  auto backing = std::make_shared<Backing>();
  one->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  two->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  two->IndexSessionsForSignals(true);
  one->IndexSessionsForSignals(true);
  for (int round = 0; round < 30; round++) {
    std::string id = "X-" + std::to_string(round);
    std::string who = "racer-" + std::to_string(round);
    iya_test_provider_set_expires_in(provider.stub, 20);
    SignIn(*one, who, id);
    iya_test_provider_set_expires_in(provider.stub, 300);
    Together(4, [&](int i) {
      try {
        if (i == 0) two->RemoveSession(id);
        else if (i == 1) two->RemoveSessionsOf("sub", who);
        else one->SessionAccessToken(id);
      } catch (const std::exception &) {
      }
    });
    if (Has(backing, one->SessionStoreKey(id))) return Fail("round " + std::to_string(round) + ": the refresh brought the entry back");
    if (Signed(*one, id)) return Fail("round " + std::to_string(round) + ": still signed in");
  }
  return 0;
}

// Sign-ins, reads and revocations of many people at once in two processes:
// a revocation removes that person's entries only.
int RevocationUnderLoad() {
  Provider provider;
  std::string config = provider.Config(KeysConfig());
  auto one = iya::RelyingParty::Create(config);
  auto two = iya::RelyingParty::Create(config);
  auto backing = std::make_shared<Backing>();
  one->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  two->SetSessionStore(std::make_shared<SharedStore>(backing, true));
  one->IndexSessionsForSignals(true);
  two->IndexSessionsForSignals(true);
  for (int round = 0; round < 5; round++) {
    std::string r = std::to_string(round);
    Together(8, [&](int i) { SignIn(i % 2 ? *one : *two, "p" + std::to_string(i % 4) + "-" + r, "V" + r + "-" + std::to_string(i)); });
    Together(8, [&](int i) {
      if (i == 0) two->RemoveSessionsOf("sub", "p0-" + r);
      else Signed(i % 2 ? *one : *two, "V" + r + "-" + std::to_string(i));
    });
    for (int i = 0; i < 8; i++) {
      bool present = Has(backing, one->SessionStoreKey("V" + r + "-" + std::to_string(i)));
      if (present == (i % 4 == 0)) return Fail("round " + r + ": session " + std::to_string(i) + (present ? " kept" : " lost"));
    }
  }
  return 0;
}

}  // namespace

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  if (argc < 2) return Fail("usage: oidc_token_cache_tests <case>");
  std::string name = argv[1];
  std::map<std::string, std::function<int()>> cases = {
      {"tc_EnvelopeRoundTrip", EnvelopeRoundTrip},
      {"tc_MemoryStoreEncrypts", MemoryStoreEncrypts},
      {"tc_AppStoreWithoutKeys", AppStoreWithoutKeys},
      {"tc_ProviderAndRotation", ProviderAndRotation},
      {"tc_ProviderUnavailable", ProviderUnavailable},
      {"tc_ReSignInDuringRefresh", ReSignInDuringRefresh},
      {"tc_IndexCapSignsOutOldest", IndexCapSignsOutOldest},
      {"tc_IndexFailureFailsSignIn", IndexFailureFailsSignIn},
      {"tc_SignalNotAckedOnFailure", SignalNotAckedOnFailure},
      {"tc_AccountEventEndsEveryTrackedSession", AccountEventEndsEveryTrackedSession},
      {"tc_UnknownKidNotAcked", UnknownKidNotAcked},
      {"tc_IndexKinds", IndexKinds},
      {"tc_IndexPrunesGone", IndexPrunesGone},
      {"tc_InvalidGrantNewGeneration", InvalidGrantNewGeneration},
      {"tc_RemovalRetriedLocally", RemovalRetriedLocally},
      {"tc_SessionOnlyUnknownKidNotAcked", SessionOnlyUnknownKidNotAcked},
      {"tc_RetryEndsOnlyEarlierSignIns", RetryEndsOnlyEarlierSignIns},
      {"tc_OnEndThrowsAfterRemovals", OnEndThrowsAfterRemovals},
      {"tc_EvictedFailureIsPastWindow", EvictedFailureIsPastWindow},
      {"tc_RetryBudgetPerPoll", RetryBudgetPerPoll},
      {"tc_OldIatIsPastWindow", OldIatIsPastWindow},
      {"tc_RetryWithKeysDownKeepsLaterSignIn", RetryWithKeysDownKeepsLaterSignIn},
      {"tc_RedeliveryKeepsLaterSignIn", RedeliveryKeepsLaterSignIn},
      {"tc_RetryRemovesOnlyCapturedSignIns", RetryRemovesOnlyCapturedSignIns},
      {"tc_LocalRetryDeadlineDrops", LocalRetryDeadlineDrops},
      {"tc_LocalRetryDeadlineBoundary", LocalRetryDeadlineBoundary},
      {"tc_ChangedMarkerIsBad", ChangedMarkerIsBad},
      {"tc_UnverifiedEmailIsNotTaken", UnverifiedEmailIsNotTaken},
      {"tc_SignOutWithKeysDown", SignOutWithKeysDown},
      {"tc_Lifetimes", Lifetimes},
      {"tc_SignalsRemoveExactly", SignalsRemoveExactly},
      {"tc_Redaction", Redaction},
      {"tc_Hardening", Hardening},
      {"tc_concurrency_RefreshAcrossProcesses", ConcurrentRefreshAcrossProcesses},
      {"tc_concurrency_SignOutRacesRefresh", SignOutRacesRefresh},
      {"tc_concurrency_RevocationUnderLoad", RevocationUnderLoad},
  };
  auto it = cases.find(name);
  if (it == cases.end()) return Fail("no case " + name);
  try {
    int rc = it->second();
    if (rc == 0) std::printf("ok %s\n", name.c_str());
    return rc;
  } catch (const std::exception &e) {
    return Fail(name + " threw: " + e.what());
  }
}

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The session token cache over a SessionStore (docs/token-cache.md): hashed
// store keys, encrypted entries, lifetimes checked at the read,
// compare-and-set writes, and the subject / sid / email indexes the Shared
// Signals removal reads. RelyingParty holds one; it holds no lock while it
// calls the store.

#ifndef IYA_SESSION_CACHE_HPP
#define IYA_SESSION_CACHE_HPP

#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "iya/oidc.hpp"
#include "json.hpp"
#include "token_cache.hpp"

namespace iya {

// The plaintext form of an entry, the one a C store and the envelope carry.
J SessionTokensToJSON(const SessionTokens &tokens);
bool SessionTokensFromJSON(const J &doc, SessionTokens &out);

namespace detail {
struct StoreKeys {
  static std::shared_ptr<CacheKeyProvider> Of(MemorySessionStore &store);
};
}  // namespace detail

class SessionCache {
 public:
  struct Settings {
    double idle_timeout_sec = 86400;
    double absolute_lifetime_sec = 2592000;
    bool index = false;
  };

  SessionCache();
  void SetStore(std::shared_ptr<SessionStore> store);
  void SetKeys(std::shared_ptr<CacheKeyProvider> keys);
  void Configure(const Settings &settings);
  double AbsoluteLifetimeSec() const;
  void SetIndex(bool on);

  std::string Slot(const std::string &session_id) const;
  // The same for a sign-out, which must not fail on a key problem: when the
  // provider cannot give the index key now, the last one it gave is used.
  // Throws only when there never was one.
  std::string SlotForRemoval(const std::string &session_id) const;
  // The entry under slot, after the lifetimes are checked (an expired, a
  // tampered, a legacy plaintext entry under a key, or one whose key is gone
  // is removed and is no session). stored is what the store holds: the
  // version a later Replace or RemoveIf compares against. last_used_at is
  // written back at most once a minute.
  // kept (when given) is set when the entry is there but cannot be read here
  // (a key this process does not have), as opposed to not being there.
  bool Load(const std::string &slot, SessionTokens &entry, SessionTokens &stored, bool touch = true,
            bool *kept = nullptr);
  // A new sign-in: created_at and last_used_at now, and the indexes.
  void Insert(const std::string &slot, SessionTokens entry);
  // stored -> entry, compare-and-set. stored is updated when it took.
  bool Replace(const std::string &slot, SessionTokens &stored, const SessionTokens &entry);
  bool RemoveIf(const std::string &slot, const SessionTokens &stored);
  void Remove(const std::string &slot);
  // The session slots an index names ("sub", "sid", "email"), and the index
  // entry's own slot.
  std::vector<std::string> Indexed(const std::string &kind, const std::string &value, std::string &index_slot,
                                   SessionTokens &index_stored);
  // Takes slots out of an index entry (compare-and-set, retried).
  void Unindex(const std::string &index_slot, const std::vector<std::string> &slots);

 private:
  struct View {
    std::shared_ptr<SessionStore> store;
    std::shared_ptr<CacheKeyProvider> keys;  // the application's, or the memory store's own
    bool own_keys = false;
    Settings settings;
  };
  View Snapshot() const;
  std::string SlotFor(const View &v, const std::string &ns, const std::string &id) const;
  bool Encode(const View &v, const std::string &ns, const std::string &slot, const std::string &plain_type,
              const J &plain, SessionTokens &out) const;
  enum Decoded { kOpened, kBad, kKept };
  Decoded Decode(const View &v, const std::string &ns, const std::string &slot, const SessionTokens &stored,
                 const std::string &plain_type, J &plain) const;
  bool Cas(const View &v, const std::string &slot, const SessionTokens *expected, const SessionTokens *next) const;
  void AddToIndex(const View &v, const std::string &kind, const std::string &value, const std::string &slot);

  mutable std::mutex mu_;
  std::shared_ptr<SessionStore> store_;
  std::shared_ptr<CacheKeyProvider> app_keys_;
  Settings settings_;
  // The last index key the provider gave (SlotForRemoval), and whose.
  mutable std::mutex last_index_mu_;
  mutable tokencache::SecretKey last_index_;
  mutable const CacheKeyProvider *last_index_of_ = nullptr;
  mutable bool fallback_warned_ = false;
};

}  // namespace iya

#endif

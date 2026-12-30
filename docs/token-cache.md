---
title: The session token cache
---

<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# The session token cache

`Complete` keeps the tokens of a sign-in (access token, refresh token, ID token, claims) in the session token cache, and `SessionAccessToken`, `DecideSession` and the Shared Signals receiver read it. Nothing that was cached before is dropped; what changed is how it is kept. Every default below needs nothing outside the library and OpenSSL: no key service, no store, no transmitter, no extra configuration key. A configuration that worked before works unchanged.

## Defaults

| Feature | Default | Turned on or changed by |
|---|---|---|
| Encryption of the library's in-memory store (`MemorySessionStore`) | **On**, under a random 32-byte key the store makes when it is built and holds only in memory | — (always on) |
| Hashed store keys | **On**: HMAC-SHA-256 under the provider's index key, SHA-256 without a provider | — (always on) |
| Encryption of a store the application supplies | **Off**: entries are kept as before, unencrypted, and the library prints one warning to stderr | `tokenCache.keys` + `tokenCache.indexKey`, `SetCacheKeyProvider`, `iya_oidc_set_cache_keys` |
| Idle timeout | **24 hours** (`86400`) | `tokenCache.idleTimeoutSec`; `0` turns it off |
| Absolute lifetime | **30 days** (`2592000`) | `tokenCache.absoluteLifetimeSec`; `0` turns it off |
| One refresh per session in the process; compare-and-set write-back | **On**; the built-in store has compare-and-set | `SessionStore::CompareAndSet`, `iya_oidc_set_session_store_cas` for an application store |
| Removal on Shared Signals events | **On once a receiver is built for the relying party** (`SignalsOptionsFor`, `iya_oidc_receiver_new_for_rp`, `iya_oidc_receiver_create` with `rp`); no receiver, nothing changes | `SignalsReceiver::Options::remove_cached_sessions` (`false` turns it off); `tokenCache.sharedSignalsIndex` for processes that sign people in without a receiver |
| DPoP | **Unchanged**: `dpop` stays `auto` (used when the provider advertises it) | `dpop`: `auto`, `always`, `never` |
| Redaction | **On** | — |
| Wiping keys and decrypted entries | **On** (`OPENSSL_cleanse`) | — |
| Process hardening (no core dumps, locked key pages) | **Off**; the library never calls it | `HardenProcess`, `iya_oidc_harden_process` |

## Encrypted entries

Every entry the relying party writes under a key is an envelope, `{"v":1,"kid":"…","nonce":"…","ct":"…"}`: AES-256-GCM (OpenSSL EVP) of the entry's JSON, a fresh random 12-byte nonce per write, the 16-byte tag at the end of `ct` (both base64url). The additional authenticated data is the length-prefixed (4-byte big-endian) UTF-8 of `iya-token-cache/v1`, the store namespace (`oidc-session`, or `oidc-session-index` for an index entry), the hashed store key and the `kid`, so an entry cannot be moved to another key, another namespace or another key id.

A `SessionStore` (C++) receives an envelope as a `SessionTokens` whose `token_type` is `iya::kSealedSessionType` (`iya-token-cache/v1`) and whose `access_token` is the envelope; every other member is empty. A store that keeps every member as it was given keeps it. A C store (`iya_oidc_session_store`) receives the envelope itself as `tokens_json`.

When a key is configured, an entry that does not authenticate or is malformed — tampered, or a plaintext entry from before the key was set — is no session: the read finds nothing, the person signs in again, and the entry is removed. It is never an error the application has to handle.

An entry sealed under a key id the provider does not know (`ById` returns false, or `by_id` returns 0) is no session **for now and is kept**: during a rolling rotation a process that has not received the new key yet must not delete what the others wrote, and it reads the entry once it has the key. A provider that cannot answer (an exception from `Current` or `ById`, `-1` from the C `by_id`, a key service that is down) makes the call fail and removes nothing.

## Key providers

The in-memory store needs none: it makes its own random key and index key, never exported and never logged. Two relying parties that share one `MemorySessionStore` object share its key.

A store the application supplies (Redis, SQL, anything shared or persistent) is encrypted only once the application supplies a provider:

```json
"tokenCache": {
  "keys": [
    { "kid": "2027-01", "key": "env:TOKEN_CACHE_KEY_2027_01" },
    { "kid": "2026-12", "key": "file:keys/token-cache-2026-12" }
  ],
  "indexKey": "env:TOKEN_CACHE_INDEX_KEY"
}
```

Each `key` and `indexKey` is 32 bytes in base64url, inline, `env:NAME` or `file:path`. The first key is current: new entries are written under it, and an entry is read under the key its `kid` names, so entries written before a rotation stay readable until they expire. Retire a key by removing it from the list; its entries then sign in again. `indexKey` must not change across rotations (changing it changes every store key, so every session signs in once more). A bad key, a short one, or an id outside `A-Z a-z 0-9 . _ -` (1 to 64) is refused at load, and the refusal never prints the key.

From code: `iya::StaticCacheKeyProvider({{kid, 32 bytes}, …}, index_key)`, or your own `iya::CacheKeyProvider` (`Current`, `ById`, `IndexKey`) over a key-management service, passed to `RelyingParty::SetCacheKeyProvider`. In C, `iya_oidc_set_cache_keys` takes the three callbacks (`current`, `by_id`, `index_key`); the library wipes every buffer it passes them. A key-management service is never a dependency of the library: it is only a callback the application provides.

## Hashed store keys

A store is never given the session identifier. The key of an entry is `s.` and the base64url of HMAC-SHA-256(index key, `oidc-session` NUL session id), or of SHA-256 of the same without a provider; an index entry's is `i.` and the same over `oidc-session-index` and the indexed value. `RelyingParty::SessionStoreKey` (`iya_oidc_session_store_key`) returns it, for an application that inspects its own store. `RelyingParty::PutSession(session_id, tokens)` keeps an entry the way `Complete` does (encrypted, timed, indexed), for an application that carries a session over from elsewhere; writing a store directly bypasses all of that, and an entry written that way into the memory store is no session.

**Upgrading changes the store keys**, so every session held in a persistent store signs in once more after the upgrade.

## Lifetimes

Every entry carries `created_at` (the sign-in time, kept across refreshes, inside the sealed record) and `last_used_at`. An entry with no sign-in time (one an application or an earlier version wrote straight into a store, not through `Complete` or `PutSession`) is never given one; its absolute lifetime counts from when this version first read it (`first_seen_at`, kept across refreshes). At every read, an entry idle for `tokenCache.idleTimeoutSec` (default 86400, 24 hours) or older than `tokenCache.absoluteLifetimeSec` (default 2592000, 30 days) is removed and is no session; `0` turns that one check off. `last_used_at` is written back at most once a minute, by compare-and-set, so reads stay cheap. There are no timers. The access token's own expiry still decides when it is refreshed (30 seconds before).

## Refresh

One refresh per session runs in the process; other callers wait for its result. The new tokens are written by compare-and-set against the version that was read, so:

- a sign-out (`RemoveSession`) never decrypts and never fails on a key problem: it deletes the entry by its store key, named with the last index key the provider gave when the provider cannot answer;
- a sign-out or a Shared Signals removal while the refresh ran wins, in this process or in any other sharing the store: the entry is not brought back;
- if the provider answers `invalid_grant` and the store meanwhile holds a different refresh token (another process rotated it first), its tokens are used; otherwise the entry is removed and the person signs in again;
- a sign-out followed by a new sign-in under the same session id while the refresh ran keeps the new sign-in: the "version" compared is the whole stored entry, which carries a random `generation` made at each sign-in and kept across refreshes (and, sealed, a fresh nonce per write), so a re-created entry never equals the one the refresh read, and no counter restarts;
- if only `last_used_at` moved, the write is tried again against what is there.

`SessionStore::CompareAndSet` (and the C `iya_oidc_set_session_store_cas`) is optional for an application store. Without it the library reads, compares and writes, which is not atomic between processes: two processes can then both refresh, and one write can overwrite the other's. Provide it for a store several processes share.

## Revocation on Shared Signals

A receiver built for a relying party removes the cache entries an event ends, through the store and its indexes (subject, provider `sid`, email), so every process sharing the store sees it:

| Event | Removes |
|---|---|
| CAEP `session-revoked` | the sessions of the provider session it names (`sid`); with no session in the subject, every session of the subject |
| CAEP `credential-change`, `token-claims-change` | every session of the subject (the next request signs in again) |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, `identifier-changed` | every session of the subject, also when a complex subject names a session too; a subject that names only a session: every session of that session's people |

The subject is matched on its `sub` (`iss_sub`, or the user of a complex subject) and on its email (`email` format, case-insensitive). Only an address the provider marked `email_verified: true` is indexed: an email is matched only when verified. `Login::email` is empty otherwise, and an address given to `SignalsReceiver::Track` must be a verified one. Anything the receiver did before (`on_end` for tracked sessions, the handlers) still happens. The receiver's own removals (its tracked rows and these cache entries) run first, then `on_end`; if `on_end` throws, that is logged and the SET is still acknowledged. `SignalEvent::cached_sessions_removed` is the number of entries the event removed. `RelyingParty::RemoveSessionsOf("sub" | "sid" | "email", value)` (`iya_oidc_sessions_remove_of`) does the same on demand.

The indexes are written once a receiver is built for the relying party. In a deployment where the processes that sign people in do not run the receiver, set `tokenCache.sharedSignalsIndex: true` (or call `IndexSessionsForSignals(true)`) in those processes. With no receiver and no switch, no index entry is written and the store holds exactly one entry per session, as before. A sign-in is indexed before its session is written, and a sign-in that cannot be indexed (the index entry kept changing, or it is sealed under a key this process does not have) fails, so no session exists that a signal could not reach. An index entry keeps the store keys of at most 256 sessions. The cap signs out only within one subject: the 257th session of a subject signs its oldest out (the entry is removed before the index forgets it). A `sid` or email index past the cap just forgets its oldest key; the session stays reachable through its subject. Each write of an index entry also drops the keys whose sessions are gone, once they are five minutes old.

When removing the entries fails (the store or the key provider cannot answer), the error is written to standard error, `SignalEvent::cached_sessions_error` says what it was, and the SET is neither acknowledged nor refused, so the transmitter delivers it again. That lasts `SignalsReceiver::Options::removal_retry_sec` (900, 15 minutes) from the SET's first failure; then the SET is refused, `SignalEvent::cached_sessions_retried_locally` is set, one error line is written, and the removal goes on a local list (at most `Options::removal_retry_max`, 10,000; when full the oldest is dropped, with a log line) that the polls try again until each succeeds. A poll tries at most 100 of them, or for 2 seconds, starting where the last one stopped (a removal tried and failed goes to the back), and says once when there were more than it could try. The first failures are remembered for at most 10,000 SETs too; a SET pushed out of that count to make room is past its window when it comes back, never given a fresh one. A SET whose `iat` is more than `removal_retry_sec` ago is past its window as well, on any failure. Every removal a SET causes (its first delivery, a redelivery, or a retry from the local list) ends only sessions signed in at or before a cut-off: the earliest of the SET's `iat`, the arrival of its first failed delivery and this arrival, plus `Options::retry_clock_tolerance_sec` (default 60), so someone who signed in again after the event keeps that session. A session whose sign-in time is not known counts as covered and is removed. A session the event names that is there but under a key this process does not have is a failed removal too, never "not found": it is left in place, the pass goes on with the rest, and fails once at the end. The same holds for an entry the key service cannot read at that moment: whether it falls within the cut-off is unknown, so it is left for the next attempt. Past the bound, a retry from the local list removes only the entries its SET's first failed removal left, and only while each still carries the same sign-in marker (the entry's `generation`, random per sign-in, kept across refreshes and re-encryption, and stored outside the envelope so it can be compared without the key): such an entry goes even if this process still cannot read it, while a sign-in made since (a new entry, or the same session signed in again) is kept. An entry that is not among them is a newer sign-in: it is kept, and is not a failure. When an index could not be read at the first failure, nothing was captured: the removal stays pending, and the first redelivery or retry that reads the list is the capture. A removal stays on the local list until its deadline, counted from its SET's first failure (from now, for a SET that is past its window by its `iat` on its first failure, or was pushed out of the count of first failures): `Options::local_retry_deadline_sec` when set, otherwise (the default, 0) `removal_retry_sec` plus `tokenCache.absoluteLifetimeSec` (30 days when that is off) plus 60 seconds, by when every session the event could name has ended by its lifetime. Past it, the removal is dropped and one error line is written. Each entry is removed as the version that was read (compare-and-set), read once more if another write got there first. What was removed before a failure stays removed, `SignalEvent::cached_sessions_removed` counts it, and `on_end` is told about the tracked sessions it ended, so a redelivery deals only with what is left. `RelyingParty::RemoveSessionsOf` without a cut-off (the application's own call) removes an entry the key service cannot read, so a key service that is down does not keep a session.

## Redaction

`operator<<` of `Login`, `Access`, `SessionTokens` and `Transaction` prints `<redacted>` for every token, refresh token, ID token, session handle, state, nonce and code verifier. No error message names a session handle, a token, a client secret or a cache key, and the configuration's refusals never print a key.

## Wiping, and the opt-in hardening

Cache keys are held in buffers that are wiped with `OPENSSL_cleanse` when they are released, and so is every decrypted entry, every plaintext the library sealed, and every key buffer passed to or from a provider. A `std::string` the application receives (a token in `Access`) is the application's to wipe.

`iya::HardenProcess(flags)` (`iya_oidc_harden_process`) is for the application to call, once, at start; the library never calls it, because it changes the whole process:

| Flag | Effect |
|---|---|
| `kHardenNoDumps` (`IYA_OIDC_HARDEN_NO_DUMPS`) | `prctl(PR_SET_DUMPABLE, 0)`: no core dump, and no `ptrace` attach by the same user. Linux only; elsewhere it reports "not supported on this platform" |
| `kHardenNoCoreFiles` (`IYA_OIDC_HARDEN_NO_CORE_FILES`) | `setrlimit(RLIMIT_CORE, 0)` |
| `kHardenLockKeys` (`IYA_OIDC_HARDEN_LOCK_KEYS`) | makes OpenSSL's secure heap (`CRYPTO_secure_malloc_init`, 64 KiB) unless the application already has: one arena with guard pages, locked into memory and on Linux excluded from core dumps (`MADV_DONTDUMP`). Every cache key made afterwards is held there; keys are never locked one by one. An application that sets up the secure heap itself gets the same without the flag . If the arena fills up, later keys go in ordinary memory and a warning is printed once. **Call it before starting any thread**: setting up the secure heap is not safe while other threads use OpenSSL |

A step that fails is reported (`OidcError("config")` / `IYA_OIDC_ERR_CONFIG`) and the others still apply.

## Upgrading from 0.5

- **Store keys and entries change.** The store is given the hashed key, never the session id, and the built-in `MemorySessionStore` holds sealed entries. An application that seeds or reads a `MemorySessionStore` (or its own store) directly by session id sees nothing there: use `PutSession` and `SessionStoreKey`. Sessions in a persistent store sign in once more.
- **The C++ ABI changed**: `SessionTokens` has new members (`created_at`, `last_used_at`, `generation`, `first_seen_at`), `SessionStore` has a new virtual `CompareAndSet`, `SignalEvent` has `cached_sessions_removed`, `cached_sessions_error` and `cached_sessions_retried_locally`, `SignalsReceiver::Options` has `removal_retry_sec`, `removal_retry_max`, `retry_clock_tolerance_sec` and `local_retry_deadline_sec`, `RelyingParty` has `RemoveSessionsOf` and `RemoveSessionsForSignal` overloads taking a sign-in cut-off or a `SessionRemoval` and `SessionAbsoluteLifetimeSec`, and `MemorySessionStore` overrides it. Rebuild everything that includes `iya/oidc.hpp`. The C API only gained functions; its existing functions and structures are unchanged.

## Tests

`tests/token_cache_tests.cpp` (`tc_*`): the envelope (fresh nonces; a changed ciphertext, slot, namespace, key id or key fails), the memory store's encrypted entries, an application store without keys (the default path with every opt-in off), a provider with rotation, an unknown key id (kept, and read once the key is back), a provider that cannot answer (the entry stays), a sign-out and sign-in by another process between a refresh's read and its write (the new sign-in is kept, sealed and plaintext), a tampered and a legacy plaintext entry, the lifetimes and `0`, each Shared Signals event across two relying parties over one backing store (exactly the named sessions go), redaction, and the hardening helper; and, with barrier-started threads over many rounds, refreshes from two processes at once (with and without compare-and-set), a sign-out and a revocation racing a refresh, and revocations under load. `TestTokenCacheCApi` covers the C functions. The Docker test stage runs them again under ThreadSanitizer.

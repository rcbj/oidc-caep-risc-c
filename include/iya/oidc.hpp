// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_OIDC_HPP
#define IYA_OIDC_HPP

#include <cstddef>
#include <functional>
#include <iosfwd>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace iya {

// Public failure. what() is the message. code is config, discovery, protocol,
// validation, signature, or ssf. oauth_error is set when the provider named one.
class OidcError : public std::runtime_error {
 public:
  std::string code;
  std::string oauth_error;
  OidcError(std::string code, std::string message, std::string oauth_error = {});
};

const char *DefaultScopes();

std::string HashClaim(const std::string &value, const std::string &alg);
const char *EventURI(const char *name);

// payload JSON of a compact JWS verified against a JWKS document {"keys":[...]}.
std::string VerifyCompactJWSPayload(const std::string &token, const std::string &jwks_json);

struct SubjectFields {
  std::string person;
  std::string email;
  std::string idp_session;
  int count = 0;
};

SubjectFields SubjectOfJSON(const std::string &sub_id_json, const std::string &issuer);

// Resolved configuration JSON. signals is omitted when CAEP/RISC stay on.
std::string ResolveConfigJSON(const std::string &raw_json, const std::string &base_dir);

// Keys for registering this client with the provider. A new private JWK (JSON
// text) with kid and use set. GenerateSigningKey: for privateKey / dpopKey,
// any algorithm SigningAlgorithms() lists ("EdDSA" makes an Ed25519 key; RS*
// and PS* make RSA-3072). GenerateEncryptionKey: for encryptionKeys, any
// algorithm EncryptionAlgorithms() lists, with alg set (iya-sts uses an AKP key
// only for exactly its alg). Throws OidcError("config").
std::string GenerateSigningKey(const std::string &alg, const std::string &kid);
std::string GenerateEncryptionKey(const std::string &alg, const std::string &kid);
// The public JWK of a private JWK or PEM key this library signs with (kid and use "sig" kept).
std::string PublicSigningJwk(const std::string &private_key, const std::string &kid);
// What the library signs client assertions and DPoP proofs with, and the JWE
// algorithms and encryptions it decrypts (CBC-HMAC only with allowCbcJwe).
const std::vector<std::string> &SigningAlgorithms();
const std::vector<std::string> &EncryptionAlgorithms();
std::vector<std::string> ContentEncryptions(bool allow_cbc);

struct Transaction {
  std::string state;
  std::string nonce;
  std::string code_verifier;
  std::string redirect_uri;
  std::string url;
  bool has_max_age = false;
  double max_age = 0;
  std::string expected_sub;
  // The acr_values this sign-in asked for (space-separated). When it is not empty,
  // Complete requires the ID token's acr to be one of them.
  std::string acr_values;
};

struct AuthorizeOptions {
  std::string redirect_uri;
  std::string scope;
  std::string prompt;
  std::string login_hint;
  bool has_max_age = false;
  double max_age = 0;
  std::string acr_values;
  std::string expected_sub;
};

struct Login {
  std::string subject;
  std::string issuer;
  // The email claim, only when email_verified is the boolean true; empty
  // otherwise.
  std::string email;
  std::string name;
  std::string preferred_username;
  std::string sid;
  std::string access_token;
  std::string id_token;
  std::string refresh_token;
  std::string token_type;
  std::string scope;
  std::string claims_json;
  double expires_at = 0;
  bool has_expires = false;
  // The key of this sign-in's entry in the session token cache: the one the
  // application passed to Complete, or one the library chose.
  std::string session_id;
  std::string acr;
};

struct Access {
  std::string access_token;
  std::string token_type;
  std::string scope;
  double expires_at = 0;
  bool has_expires = false;
};

struct EndSessionOptions {
  std::string id_token;
  bool post_logout_set = false;
  std::string post_logout;
  std::string state;
  std::string logout_hint;
};

// The tokens of one completed sign-in, as the session token cache keeps them.
// created_at (the sign-in time, kept across refreshes) and last_used_at
// (seconds since the epoch) are what the idle timeout and the absolute
// lifetime are checked against (docs/token-cache.md).
// generation is random per sign-in and kept across refreshes, so an entry
// re-created after a sign-out never compares equal to the one it replaced.
// An encrypted entry carries it outside the envelope too, as its sign-in
// marker: random, and readable without the key.
struct SessionTokens {
  std::string access_token;
  std::string token_type;
  std::string refresh_token;
  std::string id_token;
  std::string scope;
  std::string subject;
  std::string claims_json;
  double expires_at = 0;
  bool has_expires = false;
  double created_at = 0;
  double last_used_at = 0;
  std::string generation;
  // For an entry stored by an earlier version, with no created_at: when this
  // version first read it, which the absolute lifetime counts from. The
  // sign-in time stays unknown (created_at 0); it is never made up.
  double first_seen_at = 0;
};
bool operator==(const SessionTokens &a, const SessionTokens &b);
bool operator!=(const SessionTokens &a, const SessionTokens &b);

// What a store receives in place of the tokens when the entry is encrypted:
// token_type is this, and access_token holds the envelope
// {"v":1,"kid":...,"nonce":...,"ct":...}; every other member is empty. A
// store that keeps every member as it was given keeps an encrypted entry too.
extern const char *const kSealedSessionType;

// Where the session token cache lives. The default is MemorySessionStore; an
// application that runs several processes supplies one over a shared store.
// Every method may be called from several threads at once. The key a store is
// given is never the session identifier itself but a hash of it
// (RelyingParty::SessionStoreKey), and so is the key of every index entry.
class SessionStore {
 public:
  virtual ~SessionStore();
  virtual bool Get(const std::string &session_id, SessionTokens &out) = 0;
  virtual void Put(const std::string &session_id, const SessionTokens &tokens) = 0;
  virtual void Remove(const std::string &session_id) = 0;
  // Optional, atomic: when the entry under session_id equals *expected
  // (nullptr: there is none), replace it with *next (nullptr: remove it).
  // 1 when it did, 0 when the entry was something else. The default returns
  // -1, "not supported", and the library then reads, compares and writes,
  // which is not atomic between processes (docs/token-cache.md).
  virtual int CompareAndSet(const std::string &session_id, const SessionTokens *expected, const SessionTokens *next);
};

namespace detail {
struct StoreKeys;
}

// The default store. The relying party encrypts every entry it puts here
// with a random key this store made when it was built, held only in memory.
class MemorySessionStore : public SessionStore {
 public:
  MemorySessionStore();
  ~MemorySessionStore() override;
  bool Get(const std::string &session_id, SessionTokens &out) override;
  void Put(const std::string &session_id, const SessionTokens &tokens) override;
  void Remove(const std::string &session_id) override;
  int CompareAndSet(const std::string &session_id, const SessionTokens *expected, const SessionTokens *next) override;

 private:
  friend struct detail::StoreKeys;
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// Keys an application supplies for a shared or persistent session store
// (off by default: without one, such a store keeps its entries as before,
// unencrypted, and the library prints one warning). New entries are
// encrypted under Current(); an entry is read under the key its kid names, so
// entries written before a rotation stay readable until they expire.
class CacheKeyProvider {
 public:
  virtual ~CacheKeyProvider();
  // The key new entries are encrypted with: an id of 1 to 64 of
  // A-Z a-z 0-9 . _ - and exactly 32 bytes.
  virtual void Current(std::string &kid, std::string &key) = 0;
  // The key an entry names; false when the id is unknown (the entry is then
  // no session for now, and is kept, so a key still rolling out reads it
  // later). An exception (the key service cannot answer) fails the call and
  // keeps the entry too.
  virtual bool ById(const std::string &kid, std::string &key) = 0;
  // 32 bytes the store keys are HMAC-SHA-256 under. It must stay the same
  // across a rotation, or every session signs in again.
  virtual std::string IndexKey() = 0;
};
// A provider over fixed keys: keys[0] (id, 32 bytes) is current, the others
// are still read. Throws OidcError("config") for a key that is not 32 bytes,
// an id that is not allowed, or an index key that is not 32 bytes.
std::shared_ptr<CacheKeyProvider> StaticCacheKeyProvider(
    const std::vector<std::pair<std::string, std::string>> &keys, const std::string &index_key);

// Opt-in process hardening; the library never calls it. kHardenNoDumps is
// prctl(PR_SET_DUMPABLE, 0) (no core dump and no ptrace by the same user),
// kHardenNoCoreFiles is setrlimit(RLIMIT_CORE, 0), and kHardenLockKeys holds
// every cache key made afterwards in OpenSSL's secure heap (Linux: also
// MADV_DONTDUMP); kHardenNoDumps is Linux only. Throws
// OidcError("config") naming the step that failed; the others still apply.
// Call it before starting any thread: setting up the secure heap is not safe
// while other threads use OpenSSL.
enum HardenFlags : unsigned {
  kHardenNoDumps = 1,
  kHardenNoCoreFiles = 2,
  kHardenLockKeys = 4,
  kHardenAll = 7,
};
void HardenProcess(unsigned flags = kHardenAll);

// The answer to a resource request made with an access token.
struct ResourceResponse {
  int status = 0;
  std::string content_type;
  std::string body;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string header(const std::string &name) const;
};

// True when this build has the embedded PEP (the CMake option IYA_OIDC_PEP,
// on by default). Without it a configuration carrying a pep section is
// refused at load (OidcError "config").
bool HasEmbeddedPep();

// An obligation or an advice the PEP hands back with a Permit: the
// Obligations Profile type (step-up, notification, ...) or custom, and its
// properties as a JSON object.
struct PepObligation {
  std::string id;
  std::string type;
  std::string properties_json = "{}";
};

// What the signed-in person wants to do, to what. The *_json members are
// JSON objects ("" is {}): AuthZEN action and resource properties, and
// further context. The PEP's own context members (application,
// supported_obligations) are overwritten.
struct PepAccess {
  std::string action;
  std::string resource_type;
  std::string resource_id;
  std::string action_properties_json;
  std::string resource_properties_json;
  std::string context_json;
};

// The answer of the embedded PEP. http_status is 200 only for a Permit.
// kind is permit, deny, or unavailable. A missing pep section is Unavailable
// ("no pep section is configured") and does not throw. No signed-in subject
// is Deny ("no signed-in session") and the PDP is not asked. A Permit's
// obligations must be discharged before the access is given; its advice may
// be ignored.
struct PepDecision {
  std::string kind;
  std::string why;
  int http_status = 403;
  bool permit = false;
  std::vector<PepObligation> obligations;
  std::vector<PepObligation> advice;
};

class RelyingParty {
 public:
  ~RelyingParty();
  static std::unique_ptr<RelyingParty> Create(const std::string &config_json);
  static std::unique_ptr<RelyingParty> FromFile(const std::string &path);

  Transaction Authorize();
  Transaction Authorize(const AuthorizeOptions &opts);
  // Both forms keep the tokens in the session token cache: under session_id, or
  // under a new identifier returned in Login::session_id.
  Login Complete(const std::map<std::string, std::string> &query, const Transaction &txn);
  Login Complete(const std::map<std::string, std::string> &query, const Transaction &txn,
                 const std::string &session_id);
  Login Refresh(const std::string &refresh_token, const std::string &scope, const Login *previous);
  Access ClientCredentials(const std::string &scope);
  // The UserInfo document as a JSON object. UserInfoSubject returns its sub.
  std::string UserInfo(const std::string &access_token, const std::string &expected_sub);
  std::string UserInfoSubject(const std::string &access_token, const std::string &expected_sub);
  std::string EndSessionURL(const EndSessionOptions &opts);
  // action, resource type, resource id. userinfo_json is a UserInfo object
  // laid over the ID token claims. The subject id is the username claim
  // (from the ID token only), else preferred_username, else sub.
  PepDecision Decide(const Login &login, const std::string &action, const std::string &resource_type,
                     const std::string &resource_id, const std::string &userinfo_json = {});
  // Decide with action and resource properties and context. A *_json member
  // that is not a JSON object is OidcError("config").
  PepDecision Decide(const Login &login, const PepAccess &access, const std::string &userinfo_json = {});
  // Decide for the sign-in kept under session_id in the session token cache.
  // A session that ended (signed out, expired, removed by a CAEP
  // session-revoked) is Deny ("no signed-in session") and the PEP is not asked.
  PepDecision DecideSession(const std::string &session_id, const PepAccess &access,
                            const std::string &userinfo_json = {});

  // A valid access token for a session: the cached one while it has more than
  // 30 seconds left, otherwise one from the refresh token (the cache is updated).
  // A failed refresh removes the entry and throws. One refresh per session is
  // in flight in this process (other sessions refresh in parallel); a
  // RemoveSession while it runs wins, and the refresh throws instead of putting
  // the session back. Store methods must not call back into this object.
  Access SessionAccessToken(const std::string &session_id);
  void RemoveSession(const std::string &session_id);
  // nullptr restores a new MemorySessionStore.
  void SetSessionStore(std::shared_ptr<SessionStore> store);
  // Keeps tokens under session_id as Complete does (encrypted where a key
  // applies, created_at and last_used_at now, indexed for Shared Signals),
  // for an application that carries a session over from elsewhere.
  void PutSession(const std::string &session_id, const SessionTokens &tokens);
  // Keys for a store the application supplies (see CacheKeyProvider); also
  // the configuration's tokenCache.keys. nullptr: none (the default).
  void SetCacheKeyProvider(std::shared_ptr<CacheKeyProvider> keys);
  // The key the store holds a session under: base64url HMAC-SHA-256 under
  // the provider's index key, or SHA-256 without one. Not a secret.
  std::string SessionStoreKey(const std::string &session_id) const;
  // tokenCache.absoluteLifetimeSec (0: off).
  double SessionAbsoluteLifetimeSec() const;
  // Writes the subject, sid and email indexes the Shared Signals removal
  // reads. On when a SignalsReceiver is built for this relying party, or with
  // tokenCache.sharedSignalsIndex; turn it on in every process that signs
  // people in when another process runs the receiver.
  void IndexSessionsForSignals(bool on);
  // Removes every cached session of a subject ("sub"), of a provider
  // session ("sid") or of an email address ("email"), through the store and
  // its indexes, so every process sharing the store sees it. The number of
  // entries removed.
  size_t RemoveSessionsOf(const std::string &kind, const std::string &value);
  // What the receiver does with a Shared Signals event (event type URI): CAEP
  // session-revoked removes the sessions of the provider session it names,
  // else every session of the subject; CAEP credential-change and
  // token-claims-change, RISC sessions-revoked, account-disabled,
  // account-purged, credential-compromise and identifier-changed remove every
  // session of the subject. Any other event removes nothing.
  size_t RemoveSessionsForSignal(const std::string &event_type, const SubjectFields &subject);
  // The same, ending only sessions signed in at or before created_at_or_before
  // (seconds since the epoch); a session whose sign-in time is not known
  // (stored by an earlier version) counts as covered and is removed. What the
  // receiver uses when it retries a removal some time after the event.
  // With a cut-off, an entry that cannot be read (its key unknown here, or
  // the key service not answering) is left in place and the call throws at
  // the end.
  size_t RemoveSessionsOf(const std::string &kind, const std::string &value, double created_at_or_before);
  size_t RemoveSessionsForSignal(const std::string &event_type, const SubjectFields &subject,
                                 double created_at_or_before);
  // One removal pass, as the receiver runs it (docs/token-cache.md).
  struct SessionRemoval {
    // In: the cut-off, as above (0: none).
    double created_at_or_before = 0;
    // In: when set (a retry past the redelivery bound), only these entries
    // go (store key to sign-in marker, the entry's generation), and only
    // while they still carry that marker; any other entry is kept. An empty
    // marker (not known) falls back to the cut-off.
    const std::map<std::string, std::string> *only = nullptr;
    // Out: entries removed, counted also when the call throws.
    size_t removed = 0;
    // Out: the entries whose removal failed, with their markers (empty when
    // the entry could not be read at all).
    std::map<std::string, std::string> failed;
    // Out: false when an index could not be read, so failed is not the
    // whole list of what is left.
    bool listed = true;
  };
  size_t RemoveSessionsOf(const std::string &kind, const std::string &value, SessionRemoval &pass);
  size_t RemoveSessionsForSignal(const std::string &event_type, const SubjectFields &subject,
                                 SessionRemoval &pass);

  // A request to a resource server with an access token from this relying party:
  // Bearer, or DPoP with a proof (and one retry on a use_dpop_nonce challenge).
  ResourceResponse ResourceRequest(const std::string &method, const std::string &url, const std::string &access_token,
                                   const std::vector<std::pair<std::string, std::string>> &headers = {},
                                   const std::string *body = nullptr);
  // The Authorization (and DPoP) headers for one resource request.
  std::map<std::string, std::string> ResourceHeaders(const std::string &method, const std::string &url,
                                                     const std::string &access_token);
  // Remembers a DPoP-Nonce from a resource response; true when the request should
  // be sent once more because the resource server asked for a nonce.
  bool ResourceChallenge(const std::string &url, int status, const std::string &www_authenticate,
                         const std::string &dpop_nonce);
  bool dpop() const;
  std::string dpop_jkt() const;
  // {"keys":[...]}: the public JWKs to register for this client: the
  // private_key_jwt key (use "sig", with its kid and alg) and every key of
  // encryptionKeys (use "enc"). Never a private member.
  std::string ClientJwks() const;

  bool signals_off() const;
  std::string client_id() const;
  std::string issuer() const;
  std::string tls_ca() const;
  std::string ssf_transmitter() const;
  int poll_interval_ms() const;
  bool has_pep() const;
  // Status safe to put on a health page. No assertion key and no PEM.
  std::string PepStatusJSON() const;
  // ssf.addSubjects false turns Add Subject and Remove Subject off. Default on.
  bool add_subjects() const;
  // local, or central with a Permit cache: the receiver asks for policy events.
  bool PepWantsEvents() const;
  // The section's signals flag (inherited from the library when omitted).
  bool PepUsesSignals() const;
  std::string PepApplication() const;
  // "requested", "excluded", "down", or "none". No change unless the PEP
  // wants events (local, or central with a Permit cache), whatever its
  // signals flag says; the PEP polls while the stream is down or none.
  void ReportPepStream(const std::string &state);
  // The inner event object. A failure is logged and does not throw.
  void OnPepPolicy(const std::string &event_json);

 private:
  struct Impl;
  explicit RelyingParty(std::unique_ptr<Impl> impl);
  static std::unique_ptr<RelyingParty> Make(const std::string &resolved_json);
  std::unique_ptr<Impl> impl_;
};

struct SignalEvent {
  std::string type;
  std::string jti;
  bool ended = false;
  std::vector<std::string> sessions;
  std::map<std::string, std::string> subject;
  // Session token cache entries this event removed (RemoveSessionsForSignal),
  // when the receiver was built for a relying party.
  size_t cached_sessions_removed = 0;
  // Set when removing them failed (the store or the key provider). The SET is
  // then not acknowledged, so the transmitter delivers it again, until
  // Options::removal_retry_sec after the first failure; then it is refused
  // and the removal is retried locally (cached_sessions_retried_locally).
  std::string cached_sessions_error;
  bool cached_sessions_retried_locally = false;
};

class SignalsReceiver {
 public:
  struct Options {
    std::function<std::map<std::string, std::string>()> headers;
    // Per-request headers, for a DPoP proof bound to the method and URL.
    std::function<std::map<std::string, std::string>(const std::string &method, const std::string &url)>
        request_headers;
    // Called with every response; true sends the request once more (a DPoP nonce).
    std::function<bool(const std::string &url, int status, const std::string &www_authenticate,
                       const std::string &dpop_nonce)>
        on_response;
    int poll_interval_ms = 0;
    std::string description;
    std::string tls_ca;
    std::vector<std::string> events_requested;
    std::vector<std::string> end_on;
    // When set, and the relying party has a PEP that wants events, the
    // receiver also asks for pep-policies-changed and adds subjects.
    // The relying party must outlive the receiver.
    RelyingParty *relying_party = nullptr;
    // Add Subject and Remove Subject (SSF 1.0 8.1.3.2, 8.1.3.3). Default on;
    // a relying party whose ssf.addSubjects is false turns it off too.
    bool add_subjects = true;
    // With relying_party set: remove the session token cache entries an event
    // ends (RelyingParty::RemoveSessionsForSignal). Default on.
    bool remove_cached_sessions = true;
    // How long a SET whose removal keeps failing is left unacknowledged (so
    // the transmitter delivers it again), counted from its first failure.
    // After that the SET is refused and the removal is kept on a local list
    // (at most 10,000; the oldest dropped with a log) that every poll tries
    // again until it succeeds. Default 900 (15 minutes); 0 refuses at once.
    int removal_retry_sec = 900;
    // The most SETs whose first failure is remembered, and the most removals
    // on the local list (each); a SET pushed out of the first count is past
    // its window. Each poll retries at most 100 removals from the list, or
    // for 2 s, starting where the last poll stopped. Default 10000.
    int removal_retry_max = 10000;
    // A removal retried from that list ends only sessions signed in at or
    // before the SET's iat (its arrival time when it has none) plus this
    // much, so a person who signed in again after the event keeps that
    // session. Default 60.
    int retry_clock_tolerance_sec = 60;
    // How long after its SET's first failure a removal stays on that list:
    // past it, the removal is dropped and one error line is written. 0 (the
    // default): removal_retry_sec plus the relying party's absolute session
    // lifetime (30 days when that is off) plus 60 s.
    int local_retry_deadline_sec = 0;
  };

  ~SignalsReceiver();
  static std::unique_ptr<SignalsReceiver> New(
      const std::string &transmitter,
      std::function<void(const std::vector<std::string> &, const SignalEvent &)> on_end,
      Options opts);

  void On(const std::string &event_type, std::function<void(const SignalEvent &)> handler);
  void Start();
  // Returns only after every poll under way (the background one and any
  // PollOnce) has finished and its callbacks have returned: no callback runs
  // after Stop. Called from inside a callback it waits for every poll but its
  // own. After Stop, callbacks run only inside a PollOnce the application
  // calls itself, on its thread (polling by hand after Stop is supported).
  void Stop();
  // One poll in flight: a caller that finds one running waits for it and takes
  // its result. Must not be called from inside a callback of this receiver.
  bool PollOnce();
  // email: a verified address only (Login::email is one), or empty; an
  // event that names an address ends the sessions tracked with it.
  void Track(const std::string &local_id, const std::string &person, const std::string &email,
             const std::string &idp_session);
  void Untrack(const std::string &local_id);
  void Verify(const std::string &state);
  std::string stream_id() const;
  std::vector<std::string> events_requested() const;

 private:
  struct Impl;
  explicit SignalsReceiver(std::shared_ptr<Impl> impl);
  std::shared_ptr<Impl> impl_;
};

// Receiver options whose every transmitter call carries a client-credentials
// token from rp (scope ssf.manage by default) with a DPoP proof when the token
// is DPoP-bound, and rp's tlsCa. rp must outlive the receiver.
SignalsReceiver::Options SignalsOptionsFor(RelyingParty &rp, const std::string &scope = "ssf.manage");

// Printing never shows a token, a refresh token, a code verifier or a nonce:
// those members print as <redacted> (or <none> when empty).
std::ostream &operator<<(std::ostream &out, const SessionTokens &tokens);
std::ostream &operator<<(std::ostream &out, const Login &login);
std::ostream &operator<<(std::ostream &out, const Access &access);
std::ostream &operator<<(std::ostream &out, const Transaction &txn);

}  // namespace iya

#endif

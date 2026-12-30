// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_OIDC_H
#define IYA_OIDC_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IYA_OIDC_OK 0
#define IYA_OIDC_ERR_CONFIG 1
#define IYA_OIDC_ERR_DISCOVERY 2
#define IYA_OIDC_ERR_PROTOCOL 3
#define IYA_OIDC_ERR_VALIDATION 4
#define IYA_OIDC_ERR_SIGNATURE 5
#define IYA_OIDC_ERR_SSF 6

#define IYA_OIDC_DEFAULT_SCOPES "openid profile email offline_access ssf.read ssf.manage"

typedef struct iya_oidc_error {
  int code;
  char message[4096];
  char oauth_error[256];
} iya_oidc_error;

const char *iya_oidc_error_name(int code);
const char *iya_oidc_default_scopes(void);

int iya_oidc_hash_claim(const char *value, const char *alg, char *out, size_t out_len, iya_oidc_error *err);
const char *iya_oidc_event_type(const char *name);

int iya_oidc_verify_set(const char *token, const char *jwks_json, char **payload_json, iya_oidc_error *err);
int iya_oidc_subject_of(const char *sub_json, const char *issuer, char *person, size_t person_len, char *email,
                        size_t email_len, char *idp_session, size_t idp_len, int *count, iya_oidc_error *err);

int iya_oidc_resolve_config(const char *json, const char *base_dir, char **out_json, iya_oidc_error *err);

/* A new private JWK (JSON) for registering this client: a signing key for
   privateKey / dpopKey (alg: RS256 ... ML-DSA-87-Ed448), or an encryption key
   for encryptionKeys (alg: RSA-OAEP-256, ECDH-ES*, ML-KEM-*, HPKE-*). kid may be
   NULL. *jwk_out is freed with iya_oidc_string_free. */
int iya_oidc_generate_signing_key(const char *alg, const char *kid, char **jwk_out, iya_oidc_error *err);
int iya_oidc_generate_encryption_key(const char *alg, const char *kid, char **jwk_out, iya_oidc_error *err);

typedef struct iya_oidc_rp iya_oidc_rp;
typedef struct iya_oidc_txn iya_oidc_txn;
typedef struct iya_oidc_login iya_oidc_login;

int iya_oidc_create(const char *config_json, iya_oidc_rp **out, iya_oidc_error *err);
int iya_oidc_open_file(const char *path, iya_oidc_rp **out, iya_oidc_error *err);
void iya_oidc_rp_free(iya_oidc_rp *rp);

int iya_oidc_authorize(iya_oidc_rp *rp, iya_oidc_txn **out, iya_oidc_error *err);
/* iya_oidc_authorize with per-request values; NULL or "" keeps the configured one.
   redirect_uri is held to the configuration's rule (https, or http on a loopback
   host). acr_values is space-separated; the ID token's acr must be one of them. */
int iya_oidc_authorize_with(iya_oidc_rp *rp, const char *redirect_uri, const char *scope, const char *acr_values,
                            iya_oidc_txn **out, iya_oidc_error *err);
iya_oidc_txn *iya_oidc_txn_clone(const iya_oidc_txn *txn);
void iya_oidc_txn_set_state(iya_oidc_txn *txn, const char *state);
void iya_oidc_txn_set_nonce(iya_oidc_txn *txn, const char *nonce);
const char *iya_oidc_txn_url(const iya_oidc_txn *txn);
const char *iya_oidc_txn_state(const iya_oidc_txn *txn);
const char *iya_oidc_txn_acr_values(const iya_oidc_txn *txn);
void iya_oidc_txn_free(iya_oidc_txn *txn);

int iya_oidc_complete(iya_oidc_rp *rp, const char *const *keys, const char *const *vals, size_t nquery,
                      const iya_oidc_txn *txn, iya_oidc_login **out, iya_oidc_error *err);
/* iya_oidc_complete keeping the tokens in the session token cache under session_id
   (NULL or "": an identifier the library chooses, iya_oidc_login_session_id).
   iya_oidc_complete caches the same way under a chosen identifier. */
int iya_oidc_complete_session(iya_oidc_rp *rp, const char *const *keys, const char *const *vals, size_t nquery,
                              const iya_oidc_txn *txn, const char *session_id, iya_oidc_login **out,
                              iya_oidc_error *err);
int iya_oidc_refresh(iya_oidc_rp *rp, const char *refresh_token, const char *scope, const iya_oidc_login *previous,
                     iya_oidc_login **out, iya_oidc_error *err);
int iya_oidc_client_credentials(iya_oidc_rp *rp, const char *scope, char **access_token, iya_oidc_error *err);
int iya_oidc_userinfo(iya_oidc_rp *rp, const char *access_token, const char *expected_sub, char **sub_out,
                      iya_oidc_error *err);

/* The embedded PEP. A Permit is http_status 200 and permit 1. Everything else
   is 403. A missing pep section is kind "unavailable" and does not fail the
   call. login NULL is no signed-in session. userinfo_json may be NULL.
   out may be NULL.

   obligations_json and advice_json are a Permit's obligations and advice as
   JSON arrays of {id, type, properties} ("[]" when there are none, and for a
   Deny or an Unavailable). iya_oidc_decide_access and
   iya_oidc_decide_session set them, and iya_oidc_decision_free frees them;
   iya_oidc_decide leaves both NULL. */
typedef struct iya_oidc_decision {
  char kind[32];
  char why[2048];
  int http_status;
  int permit;
  char *obligations_json;
  char *advice_json;
} iya_oidc_decision;
int iya_oidc_decide(iya_oidc_rp *rp, const iya_oidc_login *login, const char *action, const char *resource_type,
                    const char *resource_id, const char *userinfo_json, iya_oidc_decision *out, iya_oidc_error *err);

/* What is asked for. action, resource_type and resource_id are AuthZEN's; the
   *_json members are JSON objects, or NULL (or "") for {}. Anything else is
   IYA_OIDC_ERR_CONFIG. context_json's application and supported_obligations
   are the PEP's and are overwritten. */
typedef struct iya_oidc_access {
  const char *action;
  const char *resource_type;
  const char *resource_id;
  const char *action_properties_json;
  const char *resource_properties_json;
  const char *context_json;
} iya_oidc_access;
int iya_oidc_decide_access(iya_oidc_rp *rp, const iya_oidc_login *login, const iya_oidc_access *access,
                           const char *userinfo_json, iya_oidc_decision *out, iya_oidc_error *err);
/* For the sign-in kept under session_id in the session token cache. A session
   that ended (signed out, expired, removed by a CAEP session-revoked) is a
   Deny ("no signed-in session"), and the PEP is not asked. */
int iya_oidc_decide_session(iya_oidc_rp *rp, const char *session_id, const iya_oidc_access *access,
                            const char *userinfo_json, iya_oidc_decision *out, iya_oidc_error *err);
void iya_oidc_decision_free(iya_oidc_decision *decision);
/* The PEP's status as a JSON object, {} without a pep section; holds no key and
   no PEM. Free *json_out with iya_oidc_string_free. */
int iya_oidc_pep_status(const iya_oidc_rp *rp, char **json_out, iya_oidc_error *err);
/* 1 when this build has the embedded PEP (CMake IYA_OIDC_PEP=ON, the default).
   Without it a configuration carrying a pep section is IYA_OIDC_ERR_CONFIG. */
int iya_oidc_pep_built(void);

char *iya_oidc_end_session_url(iya_oidc_rp *rp, const char *id_token, const char *state);

const char *iya_oidc_login_subject(const iya_oidc_login *login);
const char *iya_oidc_login_issuer(const iya_oidc_login *login);
/* The email claim, only when email_verified is the boolean true; "" otherwise. */
const char *iya_oidc_login_email(const iya_oidc_login *login);
const char *iya_oidc_login_preferred_username(const iya_oidc_login *login);
const char *iya_oidc_login_sid(const iya_oidc_login *login);
const char *iya_oidc_login_access_token(const iya_oidc_login *login);
const char *iya_oidc_login_id_token(const iya_oidc_login *login);
const char *iya_oidc_login_refresh_token(const iya_oidc_login *login);
const char *iya_oidc_login_token_type(const iya_oidc_login *login);
const char *iya_oidc_login_session_id(const iya_oidc_login *login);
const char *iya_oidc_login_acr(const iya_oidc_login *login);
void iya_oidc_login_free(iya_oidc_login *login);

/* The session token cache. A valid access token for a session: the cached one
   while it has more than 30 seconds left, otherwise one from the refresh token
   (with a DPoP proof when DPoP is in use). A failed refresh removes the entry.
   access_token and token_type (either may be NULL) are freed with
   iya_oidc_string_free. */
int iya_oidc_session_access_token(iya_oidc_rp *rp, const char *session_id, char **access_token, char **token_type,
                                  iya_oidc_error *err);
void iya_oidc_session_remove(iya_oidc_rp *rp, const char *session_id);

/* A replacement for the in-memory session store, for a store shared by several
   processes. The entry is a JSON object (access_token, token_type, refresh_token,
   id_token, scope, subject, claims_json, expires_at). get returns 1 and sets
   *tokens_json to a string allocated with malloc (the library frees it), or 0 when
   there is no entry. The callbacks may be called from several threads at once.
   NULL restores the in-memory store. */
typedef struct iya_oidc_session_store {
  void *user;
  int (*get)(void *user, const char *session_id, char **tokens_json);
  void (*put)(void *user, const char *session_id, const char *tokens_json);
  void (*remove)(void *user, const char *session_id);
} iya_oidc_session_store;
int iya_oidc_set_session_store(iya_oidc_rp *rp, const iya_oidc_session_store *store, iya_oidc_error *err);

/* The session token cache's security (docs/token-cache.md). session_id, as a
   store callback receives it, is not the application's identifier but a hash
   of it (iya_oidc_session_store_key); upgrading from a version that keyed the
   store by the identifier signs every session in a persistent store in once
   more. With a key provider, tokens_json is the encrypted envelope
   {"v":1,"kid":...,"nonce":...,"ct":...}; without one, an application store
   keeps the JSON object above (with created_at and last_used_at) and the
   library prints one warning. The in-memory store always encrypts, under a
   random key made for it. */

/* iya_oidc_set_session_store with an atomic compare-and-set: when the entry
   under session_id is expected_json (NULL: there is none), replace it with
   next_json (NULL: remove it), and return 1; return 0 when it was something
   else. Without it the library reads, compares and writes, which is not
   atomic between processes. */
typedef int (*iya_oidc_session_cas_fn)(void *user, const char *session_id, const char *expected_json,
                                       const char *next_json);
int iya_oidc_set_session_store_cas(iya_oidc_rp *rp, const iya_oidc_session_store *store,
                                   iya_oidc_session_cas_fn compare_and_set, iya_oidc_error *err);

/* Keys for a store the application supplies (off by default). current writes
   the key id (1 to 64 of A-Z a-z 0-9 . _ -, NUL-terminated, at most 64 bytes)
   into kid and 32 bytes into key, and returns 1. by_id writes the 32 bytes of
   the key kid names and returns 1, returns 0 when it is unknown (the entry is
   no session for now, and is kept), or returns -1 when it cannot answer now
   (the call fails, and the entry is kept). index_key
   writes 32 bytes that stay the same across rotations and returns 1. The
   library wipes every buffer it passed. The callbacks may be called from
   several threads at once. NULL removes the provider. tokenCache.keys in the
   configuration is the same with fixed keys. */
typedef struct iya_oidc_cache_keys {
  void *user;
  int (*current)(void *user, char kid[65], unsigned char key[32]);
  int (*by_id)(void *user, const char *kid, unsigned char key[32]);
  int (*index_key)(void *user, unsigned char key[32]);
} iya_oidc_cache_keys;
int iya_oidc_set_cache_keys(iya_oidc_rp *rp, const iya_oidc_cache_keys *keys, iya_oidc_error *err);

/* The key the store holds session_id under, freed with iya_oidc_string_free. */
char *iya_oidc_session_store_key(iya_oidc_rp *rp, const char *session_id);

/* Removes every cached session of a subject (kind "sub"), a provider session
   ("sid") or an email address ("email") through the store, so every process
   sharing it sees the removal; *removed (may be NULL) is how many. The
   indexes this reads are written once a receiver is made for rp, or with
   tokenCache.sharedSignalsIndex, or after iya_oidc_index_sessions(rp, 1). */
int iya_oidc_sessions_remove_of(iya_oidc_rp *rp, const char *kind, const char *value, size_t *removed,
                                iya_oidc_error *err);
void iya_oidc_index_sessions(iya_oidc_rp *rp, int on);

/* Opt-in process hardening; the library never calls it. Flags (or'ed):
   IYA_OIDC_HARDEN_NO_DUMPS is prctl(PR_SET_DUMPABLE, 0),
   IYA_OIDC_HARDEN_NO_CORE_FILES is setrlimit(RLIMIT_CORE, 0), and
   IYA_OIDC_HARDEN_LOCK_KEYS holds every cache key made afterwards in
   OpenSSL's secure heap (locked, guarded, not dumped). NO_DUMPS is Linux only. A failed step is IYA_OIDC_ERR_CONFIG naming it; the others apply.
   Call it before starting any thread: setting up the secure heap is not
   safe while other threads use OpenSSL. */
#define IYA_OIDC_HARDEN_NO_DUMPS 1u
#define IYA_OIDC_HARDEN_NO_CORE_FILES 2u
#define IYA_OIDC_HARDEN_LOCK_KEYS 4u
#define IYA_OIDC_HARDEN_ALL 7u
int iya_oidc_harden_process(unsigned flags, iya_oidc_error *err);

/* A request to a resource server with an access token from this relying party:
   Authorization Bearer, or DPoP with a proof bound to the token (ath) and one
   retry when the server asks for a DPoP nonce. body and content_type may be NULL.
   *response_body is freed with iya_oidc_string_free. */
int iya_oidc_resource_request(iya_oidc_rp *rp, const char *method, const char *url, const char *access_token,
                              const char *body, const char *content_type, int *status, char **response_body,
                              iya_oidc_error *err);
/* 1 when this relying party sends DPoP proofs; the thumbprint of its DPoP key, or "".
   The thumbprint is fixed when the handle is made: the pointer stays valid, and
   unchanged, until iya_oidc_rp_free, and any thread may read it. */
int iya_oidc_dpop(const iya_oidc_rp *rp);
const char *iya_oidc_dpop_jkt(const iya_oidc_rp *rp);
/* {"keys":[...]}: the public JWKs to register for this client (the
   private_key_jwt key and every encryptionKeys key). Freed with iya_oidc_string_free. */
int iya_oidc_client_jwks(const iya_oidc_rp *rp, char **jwks_out, iya_oidc_error *err);

typedef struct iya_oidc_receiver iya_oidc_receiver;
typedef void (*iya_oidc_on_end_fn)(const char **ids, size_t count, void *user);
typedef void (*iya_oidc_on_event_fn)(const char *type, int ended, void *user);

int iya_oidc_receiver_new(const char *transmitter, iya_oidc_on_end_fn on_end, void *user, const char *authorization,
                          int poll_interval_ms, iya_oidc_receiver **out, iya_oidc_error *err);
/* A receiver whose every transmitter call carries a client-credentials token from rp
   (scope NULL or "": ssf.manage), with a DPoP proof when that token is DPoP-bound,
   and rp's tlsCa and pollIntervalMs. Ended sessions are also removed from rp's
   session token cache. rp must outlive the receiver. */
int iya_oidc_receiver_new_for_rp(const char *transmitter, iya_oidc_on_end_fn on_end, void *user, iya_oidc_rp *rp,
                                 const char *scope, iya_oidc_receiver **out, iya_oidc_error *err);
/* A receiver from options. tls_ca is a PEM trust chain, a file path, or
   NULL/"" for rp's tlsCa (or the system store). tls_cert and tls_key must be
   NULL or "": the relying party authenticates to the transmitter with its
   client-credentials token, as oidc-caep-risc-rust does, and holds no TLS
   client identity. add_subjects is 1 (the default after
   iya_oidc_receiver_options_init) or 0; rp's ssf.addSubjects false turns it
   off too. pep_of is the relying party whose token authorizes every
   transmitter call (scope, NULL or "": ssf.manage), whose session cache loses
   an ended session, and whose PEP the stream serves (pep-policies-changed is
   asked for when it wants events); it must outlive the receiver. Without
   pep_of, authorization (a whole Authorization header value) or nothing is
   sent. poll_interval_ms 0 is rp's pollIntervalMs, else 5000. */
typedef struct iya_oidc_receiver_options {
  const char *transmitter;
  int poll_interval_ms;
  const char *tls_ca;
  const char *tls_cert;
  const char *tls_key;
  const char *description;
  int add_subjects;
  iya_oidc_rp *pep_of;
  const char *scope;
  const char *authorization;
} iya_oidc_receiver_options;
void iya_oidc_receiver_options_init(iya_oidc_receiver_options *options);
int iya_oidc_receiver_create(const iya_oidc_receiver_options *options, iya_oidc_on_end_fn on_end, void *user,
                             iya_oidc_receiver **out, iya_oidc_error *err);
int iya_oidc_receiver_on(iya_oidc_receiver *rx, const char *event_type, iya_oidc_on_event_fn fn, void *user,
                         iya_oidc_error *err);
int iya_oidc_receiver_start(iya_oidc_receiver *rx, iya_oidc_error *err);
/* Stop returns only after every poll under way (the background one and any
   iya_oidc_receiver_poll_once) has finished and its callbacks have returned; no
   background callback runs after it. A later iya_oidc_receiver_poll_once still
   polls, and runs its callbacks on the calling thread before it returns. */
void iya_oidc_receiver_stop(iya_oidc_receiver *rx);
int iya_oidc_receiver_poll_once(iya_oidc_receiver *rx, int *more, iya_oidc_error *err);
/* email: a verified address only (iya_oidc_login_email gives one), or NULL;
   an event that names an address ends the sessions tracked with it. */
int iya_oidc_receiver_track(iya_oidc_receiver *rx, const char *local_id, const char *person, const char *email,
                            const char *idp_session, iya_oidc_error *err);
int iya_oidc_receiver_verify(iya_oidc_receiver *rx, const char *state, iya_oidc_error *err);
/* The stream id, or "" before the receiver started. The pointer stays valid,
   and its text unchanged, until iya_oidc_receiver_free (a later call may return
   a different pointer when the stream changed); any thread may call it. */
const char *iya_oidc_receiver_stream_id(iya_oidc_receiver *rx);
void iya_oidc_receiver_free(iya_oidc_receiver *rx);

void iya_oidc_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_TEST_STUB_H
#define IYA_TEST_STUB_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct iya_test_provider iya_test_provider;
typedef struct iya_test_tx iya_test_tx;

iya_test_provider *iya_test_provider_start(void);
void iya_test_provider_free(iya_test_provider *provider);
const char *iya_test_provider_url(iya_test_provider *provider);
char *iya_test_provider_config(iya_test_provider *provider, const char *overrides_json);
char *iya_test_provider_config_jwt(iya_test_provider *provider);
void iya_test_provider_set_par(iya_test_provider *provider, int on);
/* Each authorization without a login_hint signs in a new person: user-d1, user-d2, ... */
void iya_test_provider_set_distinct_users(iya_test_provider *provider, int on);
void iya_test_provider_set_corrupt(iya_test_provider *provider, int on);
void iya_test_provider_set_aud(iya_test_provider *provider, const char *aud);
void iya_test_provider_set_exp(iya_test_provider *provider, long long exp);
void iya_test_provider_set_bad_at_hash(iya_test_provider *provider, int on);
/* mode 0: no dpop_signing_alg_values_supported; 1: ES256 and RS256; 2: RS256 only. */
void iya_test_provider_set_dpop(iya_test_provider *provider, int mode);
void iya_test_provider_set_dpop_nonce(iya_test_provider *provider, int on);
void iya_test_provider_set_require_par(iya_test_provider *provider, int on);
/* The next ID token only. what: 1 drops typ, 2 drops at_hash. */
void iya_test_provider_set_omit(iya_test_provider *provider, int what);
void iya_test_provider_set_acr(iya_test_provider *provider, const char *acr);
/* The token_type of the next token response, whatever the proof says. */
void iya_test_provider_set_token_type(iya_test_provider *provider, const char *type);
void iya_test_provider_set_iat_offset(iya_test_provider *provider, long long offset);
void iya_test_provider_set_expires_in(iya_test_provider *provider, int seconds);
/* Pads access tokens with filler to this many characters, the size of a real post-quantum JWT. */
void iya_test_provider_set_access_token_length(iya_test_provider *provider, size_t length);
/* UserInfo reads the request and answers this status, as a server that refuses it does. 0: off. */
void iya_test_provider_set_userinfo_status(iya_test_provider *provider, int status);
void iya_test_provider_set_algs(iya_test_provider *provider, const char *json_array);
void iya_test_provider_revoke_refresh(iya_test_provider *provider);
/* json_array NULL: back to the mode set_dpop chose / no list. */
void iya_test_provider_set_dpop_algs(iya_test_provider *provider, const char *json_array);
void iya_test_provider_set_assertion_algs(iya_test_provider *provider, const char *json_array);
/* The client's registered public keys: assertions in any algorithm verify against them. */
void iya_test_provider_set_client_jwks(iya_test_provider *provider, const char *jwks_json);
/* ID tokens and/or UserInfo (alg "" or NULL: not encrypted) encrypted to recipient_jwk_json
   (RSA-OAEP-256 or ML-KEM-768, A256GCM); unsigned_inner encrypts bare claims. */
void iya_test_provider_set_encryption(iya_test_provider *provider, const char *id_token_alg, const char *userinfo_alg,
                                      const char *recipient_jwk_json, int unsigned_inner);
const char *iya_test_provider_note(iya_test_provider *provider, const char *name);
char *iya_test_provider_metadata(iya_test_provider *provider);

int iya_test_manual(const char *url, int *status, char *location, size_t location_len);

iya_test_tx *iya_test_tx_start(void);
void iya_test_tx_free(iya_test_tx *tx);
const char *iya_test_tx_url(iya_test_tx *tx);
int iya_test_tx_created(iya_test_tx *tx);
const char *iya_test_tx_authorization(iya_test_tx *tx);
char *iya_test_tx_deliver(iya_test_tx *tx, const char *event_type, const char *sub_json, const char *extra_json,
                          int other_key);
void iya_test_tx_set_dpop_nonce(iya_test_tx *tx, int on);
int iya_test_tx_dpop_proofs(iya_test_tx *tx);
int iya_test_tx_dpop_challenges(iya_test_tx *tx);
int iya_test_tx_ack_count(iya_test_tx *tx);
const char *iya_test_tx_ack_at(iya_test_tx *tx, int index);
const char *iya_test_tx_err(iya_test_tx *tx, const char *jti);
/* The iat of SETs delivered from now on: now plus this many seconds. */
void iya_test_tx_set_iat_offset(iya_test_tx *tx, long long seconds);
const char *iya_test_tx_verify_state(iya_test_tx *tx);
int iya_test_tx_verify_status(iya_test_tx *tx);
/* Publish Add and Remove Subject endpoints (each answering after delay_ms). */
void iya_test_tx_set_subjects(iya_test_tx *tx, int on, int delay_ms);
/* 1 when the subject (its sub, email or id) was added and not removed since. */
int iya_test_tx_has_subject(iya_test_tx *tx, const char *name);
int iya_test_tx_subject_calls(iya_test_tx *tx);
int iya_test_tx_polls(iya_test_tx *tx);

char *iya_test_sign_set(const char *payload_json, const char *header_json, int which_key);
char *iya_test_ssf_jwks(void);

/* kind: 0 absent, 1 null, 2 false, 3 true, 4 number, 5 string. path is dot-separated. */
int iya_test_lookup(const char *json, const char *path, char *out, size_t out_len, int *kind);

#ifdef __cplusplus
}
#endif

#endif

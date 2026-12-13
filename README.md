# oidc-caep-risc-c

A confidential OpenID Connect relying party for a traditional C or C++ application, and a CAEP and RISC receiver on one Shared Signals poll stream. Authorization Code with PKCE (S256) is required. The token request is on the back channel. Client authentication is `client_secret_basic`, `client_secret_post`, or `private_key_jwt`. A public client (`tokenEndpointAuthMethod` `"none"`) is refused.

The protocol is implemented once, in C++17. `include/iya/oidc.hpp` is that implementation. `include/iya_oidc.h` declares the same operations as `extern "C"`. Those functions are defined in this library and call the C++ classes. C callers and C++ callers link one library, `iya_oidc`. The C functions are the ABI. They are not a second protocol stack.

JSON configuration keys match the Go library `oidc-caep-risc-go`. `signals` omitted or `true` keeps CAEP and RISC on. `signals: false` does not start the receiver, does not require transmitter metadata, and drops `ssf.read` and `ssf.manage` from the scope list after the default scopes are applied. The default scope string still names those two scopes. The shipped demo leaves `signals` on (the key is omitted). A value that is neither `true` nor `false` is refused. `pollIntervalMs` is a millisecond pause, not a port.

The license is MIT.

## Using it from CMake

The build installs the library, its public headers and a CMake package. It builds static by
default and shared with `-DBUILD_SHARED_LIBS=ON`; `-DIYA_OIDC_BUILD_TESTS=OFF -DIYA_OIDC_BUILD_PROGRAMS=OFF`
builds the library alone (both are on only when this is the top-level project). Then:

```cmake
find_package(iya_oidc REQUIRED)
target_link_libraries(app PRIVATE iya::oidc)
```

The embedded iya-sts PEP is optional, as oidc-caep-risc-rust's `pep` feature is: the option
`IYA_OIDC_PEP` (on by default) fetches [`iya-pep-c`](https://github.com/rcbj/iya-pep-c) at a pinned
commit and links it; `-DIYA_OIDC_PEP=OFF` builds the library without it, and a configuration
carrying a `pep` section is then refused at load (`pep is configured, and this build has no
embedded PEP (build with -DIYA_OIDC_PEP=ON)`). See `docs/remote-pep.md`.

The package finds the library's own dependencies (`iya_pep` only when it was built with the
PEP), and the target carries the include directory and C++17. The Docker test stage checks this: it installs the static and the shared
library and builds the C++ smoke test against each through `find_package` (`tests/package/`).

A pull request merged into `main` releases the library after the test workflow succeeds on that commit: `release.yml` tags `v<VERSION>` and makes a GitHub Release, whose source archive is what a package recipe (such as a ConanCenter one) builds from. A direct push does not release. A tag that already exists stays. A pull request into `main` that changes the library must raise `VERSION`, which the CMake project, the package and the tag all read: `version-check.yml` fails it otherwise, so the bump lands on `develop` first. `release.yml` then tags the merge commit on `main`, and a change to tests, the demo, or the docs releases nothing.

## Using it from Conan

`conanfile.py` at the root of this repository builds the library from the checkout and puts
the package `iya-oidc-caep-risc` in your local Conan cache (Conan 2, a C++17 profile). Clone a release
tag and create it:

```sh
git clone --branch v0.2.1 https://github.com/rcbj/oidc-caep-risc-c.git
conan create oidc-caep-risc-c --version=0.2.1 --build=missing
```

`--version` may be left out, since the recipe reads `VERSION`; given, it must match.
`-o "iya-oidc-caep-risc/*:shared=True"` builds the shared library and
`-o "iya-oidc-caep-risc/*:pep=False"` builds it without the embedded PEP (`cpp_info.libs` then
names `iya_oidc` alone; with the PEP, `iya_oidc` and `iya_pep`); the recipe refuses Windows, which
the library does not support yet. A project then requires it like any other package:

```
[requires]
iya-oidc-caep-risc/0.2.1

[generators]
CMakeDeps
CMakeToolchain
```

and finds it with `find_package(iya_oidc REQUIRED)` as above. The package is not on
ConanCenter: its maintainers asked for a longer history before including it. `conan/` keeps
the ConanCenter-layout recipe, which builds from the release archive instead of a checkout.

## Usage

C++:

```cpp
#include "iya/oidc.hpp"

auto rp = iya::RelyingParty::FromFile("oidc.json");
iya::Transaction request = rp->Authorize();
// redirect the browser to request.url; keep state, nonce, and code_verifier
iya::Login who = rp->Complete(query, request);
```

`iya::OidcError` extends `std::runtime_error`. `what()` is the message. `code` is `config`, `discovery`, `protocol`, `validation`, `signature`, or `ssf`. The C++ methods throw that type and do not log.

C:

```c
#include "iya_oidc.h"

iya_oidc_error err;
iya_oidc_rp *rp = NULL;
if (iya_oidc_open_file("oidc.json", &rp, &err) != IYA_OIDC_OK) return err.code;
iya_oidc_txn *txn = NULL;
if (iya_oidc_authorize(rp, &txn, &err) != IYA_OIDC_OK) return err.code;
/* redirect the browser to iya_oidc_txn_url(txn); keep the transaction */
iya_oidc_login *who = NULL;
if (iya_oidc_complete(rp, keys, vals, n, txn, &who, &err) != IYA_OIDC_OK) return err.code;
```

A C function logs once with `fprintf(stderr, "oidc: %s: %s\n", code, message)` and returns the integer code. `err.message` is the same text. `iya_oidc_error_name` maps the code to the same names as `iya::OidcError::code`.

Tokens stay in this process. Keep the transaction until the browser returns. A code is accepted once. A callback that is not this sign-in is refused. ID tokens are checked, including `typ` and `at_hash`.

`iya_oidc_create` (`RelyingParty::Create`) and `iya_oidc_open_file` (`RelyingParty::FromFile`) resolve the configuration the same way: the same defaults, the same redirect-URI rule, and metadata given inline (`metadata`) is validated like discovered metadata. A relative path in a configuration given to `iya_oidc_create` is read from the current directory.

### DPoP (RFC 9449)

`dpop` is `auto` (default), `always`, or `never`. The proof's algorithm is `dpopAlg`, else the `dpopKey`'s own, else `ES256`; any algorithm in [Signed by the library](#signed-by-the-library) may be used, post-quantum included. `auto` uses DPoP when the provider lists that algorithm in `dpop_signing_alg_values_supported`; `always` fails at creation when it does not; `never` sends no proofs. The key is generated for that algorithm when the relying party is created and held in memory, or is the key `dpopKey` names (PEM or a private JWK, for an application that runs several processes). An Ed448 DPoP key is refused at creation: iya-sts refuses Ed448 DPoP proofs until [rcbj/iya-sts#2708](https://github.com/rcbj/iya-sts/issues/2708). A proof goes on every request to the PAR and token endpoints (code, refresh and client-credentials grants), and on every resource request made with a DPoP-bound token (UserInfo, the SSF transmitter), with `ath`. `dpop_jkt` is sent on the authorization request (in the PAR body when PAR is used). A `use_dpop_nonce` answer (400 from the authorization server, 401 with `WWW-Authenticate: DPoP error="use_dpop_nonce"` from a resource server) is retried once with the nonce it gave, and the latest nonce per server origin goes on the next proof. When a proof was sent the `token_type` must be `DPoP`, and when none was it must be `Bearer`.

```c
int status = 0;
char *body = NULL;
iya_oidc_resource_request(rp, "GET", "https://api.example/items", token, NULL, NULL, &status, &body, &err);
```

`iya_oidc_resource_request` (`RelyingParty::ResourceRequest`) sends `Authorization: Bearer` or `Authorization: DPoP` with a proof as this relying party's tokens require. `iya_oidc_receiver_new_for_rp` (`iya::SignalsOptionsFor`) builds a receiver whose every transmitter call carries a client-credentials token from the relying party, with a proof when it is DPoP-bound.

### The session token cache

`Complete` keeps the tokens of a completed sign-in under a session identifier: the one passed to `iya_oidc_complete_session` (`Complete(query, txn, session_id)`), or one the library chooses (`iya_oidc_login_session_id`). `iya_oidc_session_access_token` (`SessionAccessToken`) returns the cached access token while it has more than 30 seconds left, and otherwise refreshes it (with a DPoP proof when DPoP is in use) and updates the entry. A failed refresh removes the entry and is refused. `iya_oidc_session_remove` (`RemoveSession`) clears an entry at sign-out; a receiver made with `iya_oidc_receiver_new_for_rp` also clears it when a CAEP event ends the session. The store is in memory; `iya_oidc_set_session_store` (`SetSessionStore`, an `iya::SessionStore`) replaces it with one shared by several processes.

### Thread safety

A web application serves many users from many request threads, and this library is built for that.

- **Shared across request threads:** one `iya::RelyingParty` (`iya_oidc_rp`), one `iya::SignalsReceiver` (`iya_oidc_receiver`) and `iya::MemorySessionStore`. Every method may be called from any thread at once: the JWKS, the client-credentials token, the DPoP nonces, the session cache and the receiver's index are behind locks. Build them once, before the server starts taking requests.
- **Not shared:** an `iya::Transaction` (`iya_oidc_txn`) and an `iya::Login` (`iya_oidc_login`) belong to one request. A transaction (its `state`, nonce and code verifier) is bound to the browser that started the sign-in: keep it in that browser's own cookie or session, never in a process-wide "current" variable, and pass it to `Complete` only for the callback that browser makes. A code and a state are accepted once, even when the same callback arrives on several threads at once.
- **Refresh:** `SessionAccessToken` refreshes one session once, however many threads ask (other sessions refresh in parallel), and a `RemoveSession` (sign-out) while that refresh runs wins: the refresh throws and the session stays removed. Those guarantees hold inside one process. An application whose processes share a store (`SetSessionStore`) should make the store's refresh single-flight per session too (a lock or compare-and-set keyed by the session id), or two processes may spend a rotated refresh token twice. A store's methods may be called from several threads at once and must not call back into the relying party.
- **Receiver callbacks** (`on_end`, `On` handlers, the C callbacks) run on the receiver's background poll thread, or on the thread that called `PollOnce`. They must not block for long, and must not take a lock that the application holds while it calls `Track`, `Untrack` or `Stop`: release the application's own lock first (`Untrack` may call the transmitter). `Stop` returns only after every poll under way has finished and its callbacks have returned, so no background callback runs after it; a `PollOnce` the application calls after `Stop` still polls, on its own thread. Concurrent `Track` and `Untrack` calls for the same person leave the transmitter's subject list matching who is still tracked.
- **C strings:** every `char **` out-parameter and every `char *` a function returns is a copy the caller frees with `iya_oidc_string_free`. The `const char *` getters return pointers the library owns and never rewrites: `iya_oidc_txn_*` and `iya_oidc_login_*` live until that transaction or login is freed; `iya_oidc_dpop_jkt` is fixed when the relying party is made and lives until `iya_oidc_rp_free`; `iya_oidc_receiver_stream_id` stays valid until `iya_oidc_receiver_free` (a later call returns a different pointer if the stream changed). `iya_oidc_error_name`, `iya_oidc_default_scopes` and `iya_oidc_event_type` return constants. `iya_oidc_error` is the caller's own struct.

### ID tokens

The accepted algorithms are `idTokenSigningAlgs` (default `["RS256"]`) narrowed to the ones the provider advertises; creation fails when none is left. `idTokenSignedResponseAlg` pins one algorithm, which the provider must advertise. `none` is never accepted, and a symmetric algorithm (`HS256`) only when it is named. The header must carry `typ` (`JWT` or `application/jwt`), and when the token response carries an access token the ID token must carry a matching `at_hash`; `requireIdTokenTypAndAtHash: false` checks them only when present. An `iat` more than `clockToleranceSec` in the future is refused. When `acr_values` is requested (`acrValues`, or `iya_oidc_authorize_with`), the ID token from the code exchange must carry an `acr` that is one of them; a refresh does not check it again.

## Configuration

| Key | Meaning |
|---|---|
| `clientId`, `client_id` | Confidential client identifier. Required. |
| `clientSecret` | Literal, `env:NAME`, or `file:path`. Required unless `private_key_jwt`. |
| `tokenEndpointAuthMethod` | `client_secret_basic` (default), `client_secret_post`, or `private_key_jwt`. `"none"` is refused. |
| `redirectUri`, `redirect_uri` | Authorization code redirect. Required. `https`, or `http` on `localhost`, `127.0.0.1` or `[::1]`; `allowInsecure` does not widen this. A per-request redirect URI is held to the same rule. |
| `postLogoutRedirectUri`, `post_logout_redirect_uri` | Optional end-session redirect. |
| `scopes` | String or array. Must include `openid`. Omitted uses `openid profile email offline_access ssf.read ssf.manage`. |
| `signals` | Omitted or `true` keeps CAEP and RISC. `false` drops `ssf.read` and `ssf.manage` from the applied scope list and does not start the receiver. |
| `metadataUrl` | `https://issuer/.well-known/openid-configuration`. |
| `issuer` | Must match the issuer in that URL when both are set. |
| `metadataFile` | Provider metadata already on disk. |
| `metadata` | Provider metadata as an object, validated like discovered metadata. |
| `privateKey` | The `private_key_jwt` key: a PEM private key (PKCS#8, or a traditional RSA / EC key) or a private JWK (a JSON object; composites only as a JWK), as a literal, `env:NAME`, `file:path`, or a path. See [Signed by the library](#signed-by-the-library). |
| `privateKeyAlg` | The client assertion's algorithm. Omitted: the key's own (`RS256` for an RSA key, `ES256`/`ES384`/`ES512`/`ES256K` by the EC curve, `EdDSA` for Ed25519 and Ed448, the `alg` of an `AKP` key). It must fit the key, and the provider must list it in `token_endpoint_auth_signing_alg_values_supported` when it publishes that list. |
| `privateKeyKid` | The assertion header's `kid`. Omitted: the private JWK's `kid`, or none for a PEM key. |
| `tlsCa` | The provider's TLS listener CA trust chain: PEM, inline, `file:`, `env:`, or a path (demo: `generated/idp-ca.pem`). Every certificate in it is a trust anchor, and the system roots are not added. A missing file or an empty env var omits the key, and the system roots are used. |
| `par` | `auto` (default), `always`, or `never`. When the provider sets `require_pushed_authorization_requests`, `never` fails at creation and `auto` always pushes. `always` without a PAR endpoint fails at creation. |
| `dpop` | `auto` (default), `always`, or `never`. |
| `dpopKey` | Optional DPoP key: a PEM private key or a private JWK, as a literal, `env:NAME`, `file:path`, or a path. Generated in memory for `dpopAlg` when omitted. Ed448 is refused (rcbj/iya-sts#2708). |
| `dpopAlg` | The DPoP proof algorithm. Omitted: the `dpopKey`'s own, else `ES256`. |
| `encryptionKeys` | Private JWKs that JWE ID Tokens and UserInfo responses are decrypted with: a JWK Set, a list of JWKs, or a file (path, `file:` or `env:`) holding either. See [Encryption algorithms](#encryption-algorithms). |
| `idTokenEncryptedResponseAlg`, `idTokenEncryptedResponseEnc` | What the client registered as `id_token_encrypted_response_alg` / `_enc`. When set, an ID Token that is not a JWE of that `alg` (and `enc`; default `A256GCM`) is refused, a key of `encryptionKeys` must fit the `alg`, and the provider must list both when it publishes the lists. |
| `userinfoEncryptedResponseAlg`, `userinfoEncryptedResponseEnc` | The same for `userinfo_encrypted_response_alg` / `_enc`. |
| `allowCbcJwe` | `true` accepts `A128CBC-HS256`, `A192CBC-HS384` and `A256CBC-HS512` content encryption (iya-sts sends it only in development or with `crypto.allowCbcJwe`). Default `false`. |
| `idTokenSigningAlgs` | Accepted ID token algorithms, a list. Defaults to `["RS256"]`. |
| `idTokenSignedResponseAlg` | Pins the ID token algorithm when set. |
| `requireIdTokenTypAndAtHash` | Defaults to `true`. `false` checks `typ` and `at_hash` only when present. |
| `acrValues` | `acr_values` to request, a string or a list. The ID token's `acr` must be one of them. |
| `clockToleranceSec` | Defaults to 30. |
| `maxIdTokenAgeSec` | Defaults to 600. |
| `allowInsecure` | Allows a non-loopback `http` provider in development. It does not relax the redirect-URI rule. |
| `ssf.transmitter` | Transmitter base URL. A trailing slash is removed. Required only when `signals` is on and the object is present. |
| `ssf.pollIntervalMs` | Poll pause in milliseconds. `3000` stays a poll interval. |
| `ssf.addSubjects` | Omitted or `true` adds a signed-in person to the transmitter and removes them when their last session ends. `false` turns that off. Any other value is refused. Stored only when `signals` is on and `ssf.transmitter` is set. |
| `pep` | Optional object. Off unless present. Builds the embedded PEP (`docs/remote-pep.md`). `name` and `assertionKey` are required. `mode` defaults to `local`. Unknown members are refused. Refused at load by a build without the PEP (`IYA_OIDC_PEP=OFF`). |

The embedded PEP's C++ and C API (`docs/remote-pep.md`, *Decide*): `RelyingParty::Decide(login, PepAccess, userinfo)` and `DecideSession(session_id, PepAccess)` take action and resource properties and context and return a `PepDecision` with `obligations` and `advice`; in C, `iya_oidc_decide_access`, `iya_oidc_decide_session`, `iya_oidc_decision_free`, `iya_oidc_pep_status`, `iya_oidc_pep_built`, and `iya_oidc_receiver_options_init` / `iya_oidc_receiver_create` (TLS trust, `add_subjects`, `pep_of`).

## Signature algorithms

This section has two parts: what the library verifies ([Verified](#verified)) and what it signs itself ([Signed by the library](#signed-by-the-library)). What it encrypts is in [Encryption algorithms](#encryption-algorithms).

### Verified

`src/sigalg.cpp` verifies, on OpenSSL, every signature an iya-sts identity provider can put on what this library receives: Security Event Tokens on the Shared Signals stream (`VerifyCompactJWSPayload`, the receiver's check), and ID Tokens and signed UserInfo responses (`application/jwt`) through the ID Token validator (`VerifyIDTokenSignature`). A Security Event Token may carry any asymmetric algorithm in the table. An ID Token or signed UserInfo is accepted only with an algorithm named in `idTokenSigningAlgs` (default `["RS256"]`) and advertised by the provider (see [Configuration](#configuration)); any row of the table may be named.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5, SHA-256 | SETs, ID Tokens, signed UserInfo | RSA key of 2048 bits or more |
| `RS384` | RSA PKCS#1 v1.5, SHA-384 | SETs, ID Tokens, signed UserInfo | RSA key of 2048 bits or more |
| `RS512` | RSA PKCS#1 v1.5, SHA-512 | SETs, ID Tokens, signed UserInfo | RSA key of 2048 bits or more |
| `PS256` | RSA-PSS, SHA-256 | SETs, ID Tokens, signed UserInfo | RSA key of 2048 bits or more; salt = hash length |
| `PS384` | RSA-PSS, SHA-384 | SETs, ID Tokens, signed UserInfo | RSA key of 2048 bits or more; salt = hash length |
| `PS512` | RSA-PSS, SHA-512 | SETs, ID Tokens, signed UserInfo | RSA key of 2048 bits or more; salt = hash length |
| `ES256` | ECDSA P-256, SHA-256 | SETs, ID Tokens, signed UserInfo | `EC` key, `crv` `P-256`; signature `r \|\| s` |
| `ES384` | ECDSA P-384, SHA-384 | SETs, ID Tokens, signed UserInfo | `EC` key, `crv` `P-384`; signature `r \|\| s` |
| `ES512` | ECDSA P-521, SHA-512 | SETs, ID Tokens, signed UserInfo | `EC` key, `crv` `P-521`; signature `r \|\| s` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | SETs, ID Tokens, signed UserInfo | `EC` key, `crv` `secp256k1`; signature `r \|\| s` |
| `EdDSA` | EdDSA (RFC 8037), Ed25519 and Ed448 | SETs, ID Tokens, signed UserInfo | `OKP` key; the key's `crv` decides, `Ed25519` or `Ed448` |
| `Ed25519` | EdDSA Ed25519 (RFC 9864) | SETs, ID Tokens, signed UserInfo | `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | ML-DSA (FIPS 204), pure, empty context | SETs, ID Tokens, signed UserInfo | `AKP` key (RFC 9964) whose `alg` is `ML-DSA-44`; registered in RFC 9964 |
| `ML-DSA-65` | ML-DSA (FIPS 204), pure, empty context | SETs, ID Tokens, signed UserInfo | `AKP` key whose `alg` is `ML-DSA-65`; registered in RFC 9964 |
| `ML-DSA-87` | ML-DSA (FIPS 204), pure, empty context | SETs, ID Tokens, signed UserInfo | `AKP` key whose `alg` is `ML-DSA-87`; registered in RFC 9964 |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205), pure, empty context | SETs, ID Tokens, signed UserInfo | `AKP` key whose `alg` is `SLH-DSA-SHA2-128s`; JOSE post-quantum draft name |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205), pure, empty context | SETs, ID Tokens, signed UserInfo | `AKP` key whose `alg` is `SLH-DSA-SHAKE-128s`; JOSE post-quantum draft name |
| `ML-DSA-44-ES256` | Composite ML-DSA-44 + ECDSA P-256 | SETs, ID Tokens, signed UserInfo | `AKP` key; draft-ietf-jose-pq-composite-sigs -03 and -07 name |
| `ML-DSA-65-ES256` | Composite ML-DSA-65 + ECDSA P-256 | SETs, ID Tokens, signed UserInfo | `AKP` key; -03 and -07 name |
| `ML-DSA-65-ES384` | Composite ML-DSA-65 + ECDSA P-384 | SETs, ID Tokens, signed UserInfo | `AKP` key; -07 name |
| `ML-DSA-87-ES384` | Composite ML-DSA-87 + ECDSA P-384 | SETs, ID Tokens, signed UserInfo | `AKP` key; -03 and -07 name |
| `ML-DSA-44-Ed25519` | Composite ML-DSA-44 + Ed25519 | SETs, ID Tokens, signed UserInfo | `AKP` key; -03 and -07 name |
| `ML-DSA-65-Ed25519` | Composite ML-DSA-65 + Ed25519 | SETs, ID Tokens, signed UserInfo | `AKP` key; -03 name (dropped in -07) |
| `ML-DSA-87-Ed448` | Composite ML-DSA-87 + Ed448 | SETs, ID Tokens, signed UserInfo | `AKP` key; -03 name (dropped in -07) |
| `HS256` | HMAC SHA-256 | ID Tokens, signed UserInfo | client secret of 32 octets or more |
| `HS384` | HMAC SHA-384 | ID Tokens, signed UserInfo | client secret of 48 octets or more |
| `HS512` | HMAC SHA-512 | ID Tokens, signed UserInfo | client secret of 64 octets or more |

- **Composites** (draft-ietf-jose-pq-composite-sigs): both halves must verify, over `M' = Prefix || Label || 0x00 || PH(M)`. The ECDSA composites read both drafts' encodings: -07's `0x04 || x || y` key and DER signature, and -03's `x || y` key and `r || s` signature. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. Only `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered JOSE names (RFC 9964); the SLH-DSA and composite names are draft names.
- **Keys:** chosen by the header's `kid`; with no `kid`, every published key that fits is tried. A key must fit the algorithm: its `kty`, an `EC` key's `crv`, an `OKP` key's `crv` (`EdDSA` verifies with the curve the key names), an `AKP` key's `alg`, and a key's own `alg` and `use`, when present, must agree. RSA keys under 2048 bits, or with an even exponent or an exponent of 1, are refused. The receiver fetches the transmitter's JWKS once more when no key fits or none verifies.
- **Refused:** `none` (also as a configured ID Token algorithm), `HS256`/`HS384`/`HS512` on Security Event Tokens, every name not in the table (a Security Event Token's error lists the supported ones), and a header with `crit`.
- **HMAC client secret:** an `HS*` ID Token is checked with the client secret, which must be at least as long as the hash: 32, 48 or 64 octets (RFC 7518 section 3.2). A shorter secret makes every `HS*` ID Token fail with the `signature` error before any MAC is computed ("the client secret is N octets; HS256 needs at least 32 (RFC 7518 section 3.2)"), as in the other OIDC libraries. A client registered with a shorter secret needs a new one.
- **`at_hash`, `c_hash`, `s_hash`:** the hash per algorithm is an explicit table (`HashClaim` in `src/rp.cpp`, iya-sts's table), never a rule read off the digits in the name; the claim is the left half of the hash, base64url.

| `alg` | Hash |
|---|---|
| `RS256` `PS256` `ES256` `HS256` `ES256K` | SHA-256 |
| `RS384` `PS384` `ES384` `HS384` | SHA-384 |
| `RS512` `PS512` `ES512` `HS512` | SHA-512 |
| `EdDSA` (Ed25519 and Ed448), `Ed25519` | SHA-512 |
| `ML-DSA-44` | SHA-256 |
| `ML-DSA-65` | SHA-384 |
| `ML-DSA-87` | SHA-512 |
| `SLH-DSA-SHA2-128s` `SLH-DSA-SHAKE-128s` | SHA-256 |
| `ML-DSA-44-ES256` `ML-DSA-65-ES256` | SHA-256 |
| `ML-DSA-65-ES384` `ML-DSA-87-ES384` | SHA-384 |
| `ML-DSA-44-Ed25519` `ML-DSA-65-Ed25519` | SHA-512 |
| `ML-DSA-87-Ed448` | SHAKE256, 114-octet output |
| anything else | SHA-256 |

- **Runtime:** OpenSSL 3.5 or later (Apache-2.0) does all of it, including ML-DSA, SLH-DSA and the FIPS 204 context string. CMake asks for it (`find_package(OpenSSL 3.5 REQUIRED)`), the Conan recipe requires `openssl/[>=3.5 <4]`, the code does not compile against older headers, and a process that loads an older `libcrypto` at run time refuses a post-quantum signature with "needs OpenSSL 3.5 or later; this process runs …" instead of a verdict. C++17 and CMake 3.16 or later; the Docker images are Debian trixie (OpenSSL 3.5).
- **Interop:** `tests/sig_vectors.cpp` runs the vectors in `tests/vectors` (made by iya-sts's own signer) through `VerifyCompactJWSPayload` and `VerifyIDTokenSignature`: every valid one verifies, every altered one is refused with the `signature` error, HMAC vectors are refused as Security Event Tokens, and `TestEveryListedAlgorithmHasAPassingVector` fails if an algorithm on the list has no vector that verifies.

### Signed by the library

Read from the code: `src/signer.cpp` (`Signer`) makes every signature with OpenSSL 3.5, the signatures `src/sigalg.cpp` verifies; `src/rp.cpp` builds the assertion (`ApplyClientAuth`) and the proof (`Impl::Proof`). RSA PKCS#1 v1.5 or RSA-PSS (salt = hash length, MGF1 with the same hash); ECDSA as `r || s` padded to the curve size; PureEdDSA (Ed448 with an empty context); ML-DSA and SLH-DSA pure, with an empty context, hedged; the composites per draft-ietf-jose-pq-composite-sigs: `M' = Prefix || Label || 0x00 || PH(M)`, the ML-DSA half with the Label as its context, the ECDSA half in the -07 form (DER, and a `0x04 || x || y` point in the public key).

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| `private_key_jwt` client assertion (RFC 7523) on every PAR and token request (code, refresh and client-credentials grants), header `{"alg","typ":"JWT","kid"}` (`kid` when known), claims `iss` = `sub` = client id, `aud` = the issuer, `jti`, `iat`, `exp` = `iat` + 60 s | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `ES256K`, `EdDSA` (Ed25519 and Ed448), `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` | the key's own (`RS256` for RSA) | RSA of 2048 bits or more (iya-sts in product wants 3072); EC on P-256, P-384, P-521 or secp256k1, identified by the curve's OID (brainpool and other curves are refused); Ed25519, Ed448; ML-DSA and SLH-DSA as PKCS#8 PEM or an `AKP` JWK (`priv` = the 32-octet ML-DSA seed, or the FIPS 205 private key); composites as an `AKP` JWK (`priv` = the 32-octet ML-DSA seed followed by an RFC 5915 `ECPrivateKey` (-07) or the bare scalar (-03), or the RFC 8032 private key). X25519 and X448 keys are refused as signing keys. Checked when the relying party is created. | `tokenEndpointAuthMethod: "private_key_jwt"`, `privateKey`, `privateKeyAlg`, `privateKeyKid`; the provider's `token_endpoint_auth_signing_alg_values_supported`, when published, must list the algorithm |
| DPoP proof (RFC 9449), header `{"typ":"dpop+jwt","alg","jwk"}` (the public key only), claims `jti`, `htm`, `htu`, `iat`, `nonce` when the server gave one, `ath` on resource requests | the same list, except `EdDSA` on Ed448 | `ES256` | as above; generated per relying party for `dpopAlg` when no `dpopKey` is given (RSA keys are generated at 3072 bits) | `dpop`, `dpopAlg`, `dpopKey`; `auto` turns DPoP on only when the provider lists the algorithm in `dpop_signing_alg_values_supported` |
| Embedded PEP's own client assertion and DPoP proofs (built only with `IYA_OIDC_PEP=ON` and a `pep` section; signed by [`iya-pep-c`](https://github.com/rcbj/iya-pep-c) at the commit pinned in `CMakeLists.txt`) | `ES256` or `RS256`, decided by the key | by the key | `pep.assertionKey`: EC P-256 (`ES256`) or RSA of 2048 bits or more (`RS256`); it must differ from the `private_key_jwt` key and the DPoP key | `pep.assertionKey` ([docs/remote-pep.md](docs/remote-pep.md)) |

- **Ed448 DPoP:** iya-sts refuses an `EdDSA` DPoP proof with an Ed448 key until [rcbj/iya-sts#2708](https://github.com/rcbj/iya-sts/issues/2708), although it advertises `EdDSA`; this library refuses an Ed448 `dpopKey` at creation with an error naming the issue. Ed448 client assertions are accepted by iya-sts and offered.
- **ES256K:** iya-sts accepts it in product mode only where the realm lists it (`keys.signingAlgorithms` or `keys.acceptedSigningAlgorithms`).
- **Not signed:** the authorization request and the pushed authorization request are plain form parameters (no request object, no JAR); `client_secret_basic` and `client_secret_post` send the secret and sign nothing. The SSF receiver signs nothing of its own; its transmitter calls carry the relying party's DPoP proofs when the token is DPoP-bound.
- **Not offered:** `HS*` (no `client_secret_jwt`), `none`, and the RFC 9864 name `Ed25519` (iya-sts refuses fully specified names in JOSE; an Ed25519 key signs `EdDSA`).
- **Keys for registration:** `iya::GenerateSigningKey(alg, kid)` (`iya_oidc_generate_signing_key`) makes a private JWK for any algorithm above; `iya::PublicSigningJwk` gives a key's public JWK; `RelyingParty::ClientJwks()` (`iya_oidc_client_jwks`) returns the JWK Set to register (`jwks`): the assertion key (`use` `sig`, its `kid` and `alg`) and every `encryptionKeys` key, public members only.
- **Verified against iya-sts:** `tests/outbound.cpp` (`TestTheRelyingPartySignsWithEveryAlgorithm`) has the relying party sign a client assertion and a DPoP proof with every algorithm, which the stub provider verifies; with `OUTBOUND_ARTIFACTS=<dir>` it writes them in the input format of sig-interop-vectors/outbound/tools/sts-verify.mjs, which runs iya-sts's own verifiers over them (not in CI: the iya-sts image is not public). `TestEveryOfferedAlgorithmSignsAndVerifies` fails if an algorithm offered has no passing sign-and-verify.

## Encryption algorithms

The library decrypts; it encrypts nothing (no request objects are sent, encrypted or not). With `encryptionKeys` it opens JWE (RFC 7516, compact) ID Tokens (code and refresh grants) and UserInfo responses (`application/jwt`) that iya-sts encrypts to the client (`src/jwe.cpp`, OpenSSL 3.5). The inner token must be a signed JWS (nested JWT, signed then encrypted, `cty` `JWT`), which is then verified as in [Verified](#verified); an encrypted but unsigned token is refused. The ID Token kept for `id_token_hint` is the inner signed one (OpenID Connect Core 3.1.2.1).

| What | Key management (`alg`) | Content encryption (`enc`) | Refused | Config |
|---|---|---|---|---|
| JWE ID Token, JWE UserInfo (to this client) | `RSA-OAEP-256`; `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (P-256, P-384, P-521; Concat KDF, SHA-256); `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (direct) and `ML-KEM-512+A128KW`, `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` (draft-ietf-jose-pqc-kem-05: `ek` header, KMAC256 key derivation, 64-octet `d \|\| z` seed as `priv`); HPKE Integrated Encryption `HPKE-0` to `HPKE-16` and Key Encryption `HPKE-0-KE` to `HPKE-16-KE` except `HPKE-4-KE` and `HPKE-6-KE` (draft-ietf-jose-hpke-encrypt-22): DHKEM P-256/P-384/P-521/X25519/X448 suites `HPKE-0` to `HPKE-7` through OpenSSL's `OSSL_HPKE`; `HPKE-8`/`HPKE-9` (MLKEM768-P256), `HPKE-10`/`HPKE-11` (X-Wing), `HPKE-12`/`HPKE-13` (MLKEM1024-P384), `HPKE-14`/`HPKE-15`/`HPKE-16` (ML-KEM-512/768/1024) with the one-stage SHAKE256 key schedule of draft-ietf-hpke-pq, built on OpenSSL's ML-KEM, X25519, ECDH, SHAKE256 and SHA3-256 | `A128GCM`, `A192GCM`, `A256GCM`; `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` only with `allowCbcJwe: true` (MAC checked first, in constant time); none for Integrated HPKE | `RSA1_5`, `RSA-OAEP` (SHA-1), `dir`, `A*KW`, `A*GCMKW`, `PBES2-*`, `zip`, `crit`, a JWE with no key of this client that fits its `alg`, CBC without the opt-in | `encryptionKeys`, `idTokenEncryptedResponseAlg`/`Enc`, `userinfoEncryptedResponseAlg`/`Enc`, `allowCbcJwe` |

- **Every HPKE suite iya-sts offers is supported**; none is missing. OpenSSL 3.5's `OSSL_HPKE` has only the DHKEM suites, so the post-quantum and hybrid KEMs are built in `src/jwe.cpp` from OpenSSL primitives. The hybrid layouts (`HPKE-8` to `HPKE-13`) come from draft-reddy-cose-jose-pqc-hybrid-hpke-11 and X-Wing from draft-connolly-cfrg-xwing-kem; their names may change.
- **Keys:** RSA (2048 bits or more), EC (P-256/384/521), OKP (X25519, X448) and `AKP` private JWKs with `use` `enc` or none. iya-sts takes, for each `alg`, the first key that fits (it ignores `kid`); an `AKP` key serves exactly its own `alg` (an `ML-KEM-768` key does not serve `ML-KEM-768+A192KW` or `HPKE-15`), so register one key per `alg`. This library picks the key the JWE's `kid` names when it has it, else tries every key that fits. `iya::GenerateEncryptionKey(alg, kid)` (`iya_oidc_generate_encryption_key`) makes a key for any `alg` above, and `ClientJwks()` publishes its public half.
- **Registering with iya-sts:** register the public keys (`jwks`) and `id_token_encrypted_response_alg`/`_enc` (`oauthIdTokenEncryptedResponseAlg`/`Enc`) and `userinfo_encrypted_response_alg`/`_enc`, and set the same values here. The ML-KEM and HPKE algs are advertised and accepted at registration only when the realm's `keys.offerKemEncryption` is on (default off). With an `alg` and no `enc`, iya-sts uses `A128CBC-HS256` where CBC is allowed and `A256GCM` otherwise: register the `enc` explicitly.
- **One error:** every cryptographic failure (a wrong key, an altered header or ciphertext, a bad tag, a bad key unwrap, bad padding) is the same "the JWE could not be decrypted", so the error tells nothing about where it failed; an RSA-OAEP failure continues with a random key, so it fails at the tag like the rest.
- **Interop:** `tests/outbound.cpp` decrypts every vector in `tests/vectors/outbound/jwe` (made by iya-sts's own encryption code, data only) and checks every wrong-key twin fails with the one error; the nested ML-DSA-65 ID Token in X-Wing verifies; `TestEveryDecryptedAlgorithmHasAPassingVector` fails if an `alg` or `enc` this library accepts has no vector that decrypts. The relying party's own path is tested with ID Tokens and UserInfo the stub encrypts (`RSA-OAEP-256` and `ML-KEM-768`, by a second implementation in `tests/jwe_seal.hpp`).

The session token cache (`MemorySessionStore`) keeps tokens in process memory unencrypted; a store given to `SetSessionStore` is responsible for protecting what it keeps. TLS is OpenSSL's, through the library's HTTP client (`src/http.cpp`, see [The iya-sts trust chain](#the-iya-sts-trust-chain-tlsca)), and is not counted here.

**Other cryptography:** PKCE `S256` only (`code_challenge` = base64url SHA-256 of the verifier; a provider whose `code_challenge_methods_supported` omits `S256` is refused); DPoP `ath` = base64url SHA-256 of the access token; `dpop_jkt` = the RFC 7638 SHA-256 JWK thumbprint of the DPoP key (`alg`, `kty`, `pub` for an `AKP` key); `state`, `nonce`, the PKCE verifier and generated session ids are 32 bytes from OpenSSL's CSPRNG (`RAND_bytes`), base64url; `jti` values are random version 4 UUIDs from the same CSPRNG; `at_hash`/`c_hash`/`s_hash` use the [table above](#verified).

## Tests

```bash
docker build --target test .
```

The `test` stage builds the library with the embedded PEP and runs `ctest` in Debian trixie, then builds the same suite with ThreadSanitizer and runs it again (`tests/tsan.sh`; `tests/tsan.supp` suppresses nothing), then builds it with `-DIYA_OIDC_PEP=OFF` and runs the suite again (the PEP tests are replaced by `TestAPepSectionIsRefusedWithoutThePep`). GitHub Actions uses that command. The demo image does not run the suite. The tests build an in-process stub provider and a stub transmitter. They do not need a live iya-sts. `tests/trust.c` serves HTTPS from a four-certificate chain shaped like iya-sts's and checks that the whole `tlsCa` chain file is the trust store (the leaf alone or another root is refused), that a forged leaf followed by the real CA certificates is refused, that the host name is verified (right chain, wrong name refused; a DNS name and `127.0.0.1` via an IP SAN accepted), and that `scripts/trust_chain.py` writes the whole chain from `GET /tls/server-certificate` and from the handshake.

The `concurrency_*` cases (`tests/concurrency_tests.cpp`) release their threads together and repeat for many rounds: twelve people signing in at once each keep their own session, claims and tokens, and one sign-out leaves the others signed in; a callback replayed on eight threads is accepted once; one refresh per session, different sessions in parallel; a sign-out during a refresh is not undone; one JWKS fetch for concurrent first sign-ins; the session store under concurrent put, get and remove; concurrent `Track` and `Untrack` of one person keep the stream's subjects right; a `session-revoked` ends only that person's sessions; `Stop` waits for a running callback; the C getters are stable across threads; and the demo, started as a process, serves eight browsers (cookie jars) at once, each seeing only its own session.

A TSan binary cannot start where the kernel's mmap ASLR entropy is 32 bits (`vm.mmap_rnd_bits`, the default on current Ubuntu and Debian kernels), and `docker build` does not allow `setarch -R`. There `tests/tsan.sh` prints `TSan SKIPPED` and the build continues. CI sets `vm.mmap_rnd_bits=28` and passes `--build-arg TSAN=required`, so it never skips. To run it locally, build the `test` stage and run `docker run --rm --security-opt seccomp=unconfined <image> sh -c 'TSAN=required sh tests/tsan.sh /tmp/build-tsan'`.

## Live iya-sts test and the nightly suite

```bash
python3 scripts/live_iya_sts.py
```

The script starts the latest `main` of iya-sts in a container (memory mode, no persistence, no clustering), registers the demo with it, signs in through the demo, emits CAEP `credential-change` and then `session-revoked`, and requires the demo's `GET /live-status` to show both, the second one with the local session ended. It prints JSON ending in `"ok": true`. `IYA_STS_URL` uses an iya-sts that is already running (and does not stop it), `IYA_STS_IMAGE` starts a fresh container from that image, and otherwise iya-sts `main` is cloned and built. `LIVE_STS_PORT` (default 18528) and `LIVE_DEMO_PORT` (default 18628) are the host ports; 3000, 8081 and 18481-18495 are refused. Always use a fresh iya-sts: a second run against an already-registered client is not supported. The library and the demo build and run only in containers; the script needs the host's `python3` (standard library) and Docker.

`GET /live-status` answers `{"signedIn", "subject", "receiver", "events": [{"type", "jti"}], "username", "sub", "acr", "pep"}` and never a token. `username` comes from UserInfo. `pep` is the PEP status when a `pep` section is configured, and `null` otherwise; it carries no key. When a `session-revoked` event names a provider session the receiver does not track, the demo ends the local sessions of the person (or email) the event names, and only those.

`.github/workflows/nightly.yml` runs the unit suite and the live script every day at 07:50 UTC (`50 7 * * *`), and on demand. Push and pull-request CI stays in `tests.yml`.

## The iya-sts trust chain (`tlsCa`)

`tlsCa` (demo default `generated/idp-ca.pem`, relative to `demo/`) is iya-sts's TLS listener CA trust chain. `scripts/configure_iya_sts.py` writes it on every run through `scripts/trust_chain.py`: the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain presented in the TLS handshake when that is missing. It prints the path, the anchor's subject and its SHA-256.

The install script never prints a generated test-user password or the client secret: a generated password goes to `demo/generated/<user>.password` and the client secret to the file `secretFile` names, each created mode 0600, and only the password file's path is printed; `--dry-run`'s plan never holds the client secret. No line it or the live script prints carries anything derived from a password or secret.

The library loads every PEM block of `tlsCa` into its OpenSSL trust store, so the presented path ends at the self-signed Root, and it verifies that the listener's certificate names the host in the URL: a DNS name against a DNS SAN, an IP literal (such as `127.0.0.1`) against an IP SAN. A certificate that chains to the trusted root but does not name the host is refused, and so is a forged leaf sent ahead of the real CA certificates.

The demo image build copies `demo/` after compiling, and `.dockerignore` admits only `demo/generated/idp-ca.pem` from `demo/generated`, so the image carries the chain at `/app/demo/generated/idp-ca.pem` with no bind mount. The client secret stays out of the image. A build before the install script has run still succeeds; the image then has no chain. Rebuild the image after re-running the install script against a different iya-sts. The entrypoint also refreshes the chain at start unless `TLS_CA_REFRESH=0`.

## Layout

| Path | What it is |
|---|---|
| `include/iya/oidc.hpp` | C++ classes. The protocol implementation. |
| `include/iya_oidc.h` | `extern "C"` ABI over those classes. |
| `src` | The only implementation. JSON, HTTP/1.1, and OpenSSL. |
| `tests` | C tests of the relying party and Shared Signals cases, plus one C++ smoke test. Both link `iya_oidc`. |
| `demo` | `demo/main.cpp` and `demo/public/`. Config is `demo/oidc.json`. |
| `scripts/configure_iya_sts.py` | Registers the confidential client on iya-sts and writes the listener CA trust chain where `tlsCa` names it. Loopback redirects follow the running container's `PORT`, then the shell `PORT`. |
| `scripts/trust_chain.py` | Fetches and saves that chain. |
| `scripts/live_iya_sts.py` | The live sign-in against a fresh iya-sts. |
| `Dockerfile`, `docker-compose.yml` | The demo image. Compose uses host networking. |

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

`PORT` defaults to 3000. A loopback redirect and post-logout URL follow `PORT`. Any other host is left as written. An explicit `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The default `http://localhost:3000` is not an explicit public URL.

```sh
docker compose up --build
```

`GET /healthz` returns `ok`. `GET /` is the page. `GET /login` starts the code flow and redirects. `GET /callback` completes the code exchange. `POST /logout` signs the local session out. `GET /live-status` reports the sign-in (`signedIn`, `subject`, `username`, `sub`, `acr`), the accepted Shared Signals events, and `pep` as JSON, without tokens. The signals receiver runs when `signals` is not `false`.

The top bar links `/`, `/attribute-protected`, and `/orders/42`. Those two pages are 401 while signed out. With a `pep` section, `GET /attribute-protected` is `read` on `attribute-protected` (`attr1` must be `abc123`) and `GET /orders/42` is `read` on `order` (the sign-in must carry an `acr`); anything else the PEP answers is 403. Without a `pep` section both are 403 and the PDP is not asked. A signed-in home says `Signed in as` the UserInfo `username`, then `preferred_username`, then `sub`. See `docs/remote-pep.md`.

```sh
python scripts/configure_iya_sts.py --config demo/oidc.json --pep
```

A bare `--pep` is `local`. `--pep central` asks iya-sts for every decision. The script writes `demo/generated/pep-key.pem` (mode 0600, never printed) and a `pep` section. It does not print the key.

`docker-compose.yml` sets `network_mode: host` and does not publish a host port. The image sets `ENV PORT=3000`. The health check calls `http://127.0.0.1:${PORT}/healthz`. The running container's `PORT` wins over the shell's when the registrar runs.

Register the client with:

```sh
python scripts/configure_iya_sts.py --config demo/oidc.json
```

It also writes the trust chain to `demo/generated/idp-ca.pem`; rebuild the demo image afterwards (`docker compose build`).

The demo serves requests concurrently, one thread per connection and at most 64 at once, and drops a connection that sends or reads nothing for 15 seconds. Each browser's sign-in transaction is in its own sealed cookie and each session is keyed by its own cookie (a new sign-in in a browser that is already signed in ends the old session); every signed-in user sees every Shared Signals event in `/live-status`, but an event ends only the sessions of the person it is about.

Open `http://127.0.0.1:$PORT` after the provider is up. Do not bind port 3000 while another demo is already using it.

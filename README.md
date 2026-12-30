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

`dpop` is `auto` (default), `always`, or `never`. The proof's algorithm is `dpopAlg`, else the `dpopKey`'s own, else `ES256`; any algorithm in [Signed by the library](docs/algorithms.md#signed-by-the-library) may be used, post-quantum included. `auto` uses DPoP when the provider lists that algorithm in `dpop_signing_alg_values_supported`; `always` fails at creation when it does not; `never` sends no proofs. The key is generated for that algorithm when the relying party is created and held in memory, or is the key `dpopKey` names (PEM or a private JWK, for an application that runs several processes). An Ed448 DPoP key is refused at creation: iya-sts refuses Ed448 DPoP proofs until [rcbj/iya-sts#2708](https://github.com/rcbj/iya-sts/issues/2708). A proof goes on every request to the PAR and token endpoints (code, refresh and client-credentials grants), and on every resource request made with a DPoP-bound token (UserInfo, the SSF transmitter), with `ath`. `dpop_jkt` is sent on the authorization request (in the PAR body when PAR is used). A `use_dpop_nonce` answer (400 from the authorization server, 401 with `WWW-Authenticate: DPoP error="use_dpop_nonce"` from a resource server) is retried once with the nonce it gave, and the latest nonce per server origin goes on the next proof. When a proof was sent the `token_type` must be `DPoP`, and when none was it must be `Bearer`.

```c
int status = 0;
char *body = NULL;
iya_oidc_resource_request(rp, "GET", "https://api.example/items", token, NULL, NULL, &status, &body, &err);
```

`iya_oidc_resource_request` (`RelyingParty::ResourceRequest`) sends `Authorization: Bearer` or `Authorization: DPoP` with a proof as this relying party's tokens require. `iya_oidc_receiver_new_for_rp` (`iya::SignalsOptionsFor`) builds a receiver whose every transmitter call carries a client-credentials token from the relying party, with a proof when it is DPoP-bound.

### The session token cache

`Complete` keeps the tokens of a completed sign-in under a session identifier: the one passed to `iya_oidc_complete_session` (`Complete(query, txn, session_id)`), or one the library chooses (`iya_oidc_login_session_id`). `iya_oidc_session_access_token` (`SessionAccessToken`) returns the cached access token while it has more than 30 seconds left, and otherwise refreshes it (with a DPoP proof when DPoP is in use) and updates the entry. A failed refresh removes the entry and is refused. `iya_oidc_session_remove` (`RemoveSession`) clears an entry at sign-out; a receiver made with `iya_oidc_receiver_new_for_rp` also clears it when a CAEP event ends the session. The store is in memory; `iya_oidc_set_session_store` (`SetSessionStore`, an `iya::SessionStore`) replaces it with one shared by several processes.

The in-memory store's entries are encrypted (AES-256-GCM) under a random key made for it and held only in memory; the store is keyed by a hash of the session identifier, never the identifier; an entry idle for 24 hours or older than 30 days is no session (`tokenCache.idleTimeoutSec`, `tokenCache.absoluteLifetimeSec`); a refresh is written back by compare-and-set and never brings back an entry a sign-out or a revocation removed; a receiver built for the relying party removes the entries a CAEP or RISC event ends, through the store, so every process sharing it sees it; nothing printable shows a token. A store the application supplies is encrypted once it is given keys (`tokenCache.keys`, `SetCacheKeyProvider`, `iya_oidc_set_cache_keys`); without them it keeps its entries as before and the library prints one warning. **Upgrading changes the store keys, so sessions held in a persistent store sign in once more.** Every option, its default and the opt-in process hardening (`HardenProcess`, `iya_oidc_harden_process`) are in [The session token cache](docs/token-cache.md).

### Thread safety

A web application serves many users from many request threads, and this library is built for that.

- **Shared across request threads:** one `iya::RelyingParty` (`iya_oidc_rp`), one `iya::SignalsReceiver` (`iya_oidc_receiver`) and `iya::MemorySessionStore`. Every method may be called from any thread at once: the JWKS, the client-credentials token, the DPoP nonces, the session cache and the receiver's index are behind locks. Build them once, before the server starts taking requests.
- **Not shared:** an `iya::Transaction` (`iya_oidc_txn`) and an `iya::Login` (`iya_oidc_login`) belong to one request. A transaction (its `state`, nonce and code verifier) is bound to the browser that started the sign-in: keep it in that browser's own cookie or session, never in a process-wide "current" variable, and pass it to `Complete` only for the callback that browser makes. A code and a state are accepted once, even when the same callback arrives on several threads at once.
- **Refresh:** `SessionAccessToken` refreshes one session once, however many threads ask (other sessions refresh in parallel), and a `RemoveSession` (sign-out) while that refresh runs wins: the refresh throws and the session stays removed. Across processes that share a store, the write-back is a compare-and-set against the version read (`SessionStore::CompareAndSet`, `iya_oidc_set_session_store_cas`), so a sign-out or a revocation in another process also wins; a store without it falls back to read, compare and write, which is not atomic between processes ([Refresh](docs/token-cache.md#refresh)). A store's methods may be called from several threads at once and must not call back into the relying party.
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
| `privateKey` | The `private_key_jwt` key: a PEM private key (PKCS#8, or a traditional RSA / EC key) or a private JWK (a JSON object; composites only as a JWK), as a literal, `env:NAME`, `file:path`, or a path. See [Signed by the library](docs/algorithms.md#signed-by-the-library). |
| `privateKeyAlg` | The client assertion's algorithm. Omitted: the key's own (`RS256` for an RSA key, `ES256`/`ES384`/`ES512`/`ES256K` by the EC curve, `EdDSA` for Ed25519 and Ed448, the `alg` of an `AKP` key). It must fit the key, and the provider must list it in `token_endpoint_auth_signing_alg_values_supported` when it publishes that list. |
| `privateKeyKid` | The assertion header's `kid`. Omitted: the private JWK's `kid`, or none for a PEM key. |
| `tlsCa` | The provider's TLS listener CA trust chain: PEM, inline, `file:`, `env:`, or a path (demo: `generated/idp-ca.pem`). Every certificate in it is a trust anchor, and the system roots are not added. A missing file or an empty env var omits the key, and the system roots are used. |
| `par` | `auto` (default), `always`, or `never`. When the provider sets `require_pushed_authorization_requests`, `never` fails at creation and `auto` always pushes. `always` without a PAR endpoint fails at creation. |
| `dpop` | `auto` (default), `always`, or `never`. |
| `dpopKey` | Optional DPoP key: a PEM private key or a private JWK, as a literal, `env:NAME`, `file:path`, or a path. Generated in memory for `dpopAlg` when omitted. Ed448 is refused (rcbj/iya-sts#2708). |
| `dpopAlg` | The DPoP proof algorithm. Omitted: the `dpopKey`'s own, else `ES256`. Post-quantum proofs make large headers: see [Request size](docs/algorithms.md#request-size-with-post-quantum-dpop). |
| `encryptionKeys` | Private JWKs that JWE ID Tokens and UserInfo responses are decrypted with: a JWK Set, a list of JWKs, or a file (path, `file:` or `env:`) holding either. See [Encryption algorithms](docs/algorithms.md#encryption-algorithms). |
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
| `tokenCache` | Optional object ([The session token cache](docs/token-cache.md)): `idleTimeoutSec` (default 86400) and `absoluteLifetimeSec` (default 2592000), `0` turning one off; `keys` (`[{kid, key}]`, 32-byte base64url keys as a literal, `env:NAME` or `file:path`, the first current) with `indexKey`, which encrypt an application-supplied store (off by default); `sharedSignalsIndex` (default `false`). |
| `pep` | Optional object. Off unless present. Builds the embedded PEP (`docs/remote-pep.md`). `name` and `assertionKey` are required. `mode` defaults to `local`. Unknown members are refused. Refused at load by a build without the PEP (`IYA_OIDC_PEP=OFF`). |

The embedded PEP's C++ and C API (`docs/remote-pep.md`, *Decide*): `RelyingParty::Decide(login, PepAccess, userinfo)` and `DecideSession(session_id, PepAccess)` take action and resource properties and context and return a `PepDecision` with `obligations` and `advice`; in C, `iya_oidc_decide_access`, `iya_oidc_decide_session`, `iya_oidc_decision_free`, `iya_oidc_pep_status`, `iya_oidc_pep_built`, and `iya_oidc_receiver_options_init` / `iya_oidc_receiver_create` (TLS trust, `add_subjects`, `pep_of`).

## Signature and encryption algorithms

What this library verifies, what it signs, and what it encrypts or decrypts is in [Signature and encryption algorithms](docs/algorithms.md). [Which library carries each algorithm](docs/algorithms.md#which-library-carries-each-algorithm) lists the provider of each: [libjwt](https://github.com/benmcollins/libjwt) 3.8.0 (MPL-2.0) verifies JWS and decrypts RSA-OAEP-256 and ECDH-ES JWE, and this library's own code on OpenSSL 3.5 carries the post-quantum rows, ML-KEM and HPKE JWE, and signing. libjwt is found through pkg-config; where the system does not package 3.8.0 or later, `scripts/build-crypto-deps.sh <prefix>` builds it from its release archive, pinned and checksummed, as the Docker image does, and `PKG_CONFIG_PATH=<prefix>/lib/pkgconfig` lets CMake and Conan find it.

## Tests

```bash
docker build --target test .
```

The `test` stage builds the library with the embedded PEP and runs `ctest` in Debian trixie, then builds the same suite with ThreadSanitizer and runs it again (`tests/tsan.sh`; `tests/tsan.supp` holds one entry, for OpenSSL's lock-free cache lookups in libcrypto (`called_from_lib:libcrypto.so.3`); a race in this repository is fixed, not suppressed), then builds it with `-DIYA_OIDC_PEP=OFF` and runs the suite again (the PEP tests are replaced by `TestAPepSectionIsRefusedWithoutThePep`). GitHub Actions uses that command. The demo image does not run the suite. The tests build an in-process stub provider and a stub transmitter. They do not need a live iya-sts. `tests/trust.c` serves HTTPS from a four-certificate chain shaped like iya-sts's and checks that the whole `tlsCa` chain file is the trust store (the leaf alone or another root is refused), that a forged leaf followed by the real CA certificates is refused, that the host name is verified (right chain, wrong name refused; a DNS name and `127.0.0.1` via an IP SAN accepted), and that `scripts/trust_chain.py` writes the whole chain from `GET /tls/server-certificate` and from the handshake.

The `tc_*` cases (`tests/token_cache_tests.cpp`) cover the session token cache: encryption, store keys, key rotation, lifetimes, each Shared Signals removal across two relying parties over one store, redaction, hardening, and refreshes racing sign-outs and revocations ([Tests](docs/token-cache.md#tests)).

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
| `src` | The only implementation. JSON, HTTP/1.1, OpenSSL, and libjwt through `src/crypto_table.cpp`. |
| `tests` | C tests of the relying party and Shared Signals cases, plus one C++ smoke test. Both link `iya_oidc`. |
| `demo` | `demo/main.cpp` and `demo/public/`. Config is `demo/oidc.json`. |
| `scripts/configure_iya_sts.py` | Registers the confidential client on iya-sts and writes the listener CA trust chain where `tlsCa` names it. Loopback redirects follow the running container's `PORT`, then the shell `PORT`. Each `/admin-api` operation the index (`GET /admin-api`) marks for a transaction (`roles/add-member`, `users/set-password`) is sent with an `Iya-Transaction-ID`, created just before with the script's own token and used once, so the script runs against a product-mode iya-sts (`transactions.enforce` on). An iya-sts that cannot create one for a program (before rcbj/iya-sts#2761) gets the call without it; if that call is then refused with `transaction_required`, the script stops and says to run a newer iya-sts or set the realm's `transactions.enforce` to `warn`. The identifier is never printed. |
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

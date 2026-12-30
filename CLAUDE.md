# oidc-caep-risc-c

A confidential OpenID Connect relying party for a traditional C or C++ application, and a CAEP and RISC receiver on one Shared Signals poll stream. Authorization Code with PKCE (S256) is required. Client authentication is `client_secret_basic`, `client_secret_post`, or `private_key_jwt`. A public client (`none`) is refused.

The protocol is implemented once, in C++17, in `src/`. `include/iya/oidc.hpp` is the C++ API. `include/iya_oidc.h` is the C ABI: `extern "C"` functions in this library call those classes. C and C++ callers link one binary, `iya_oidc`. Do not implement the protocol a second time behind the C header. Do not wrap another language port.

`signals` defaults to on. `signals: false` turns CAEP and RISC off: the receiver does not start, transmitter metadata is not required, and the authorization request does not include `ssf.read` or `ssf.manage`. The default scope string still names those two scopes. They are removed after that default is applied. A value that is neither true nor false is refused. The shipped demo omits `signals`, so they stay on. `pollIntervalMs` is a millisecond pause, not a port.

A `pep` object, present, builds the embedded PEP from [`iya-pep-c`](https://github.com/rcbj/iya-pep-c) at the `FetchContent` commit in `CMakeLists.txt` (`iya::pep`) when the CMake option `IYA_OIDC_PEP` is on (the default); `OFF` builds without iya-pep (`IYA_OIDC_HAS_PEP` undefined in `rp.cpp`) and refuses a `pep` section at load. Keep `ssf.cpp` free of `iya/pep.hpp`. `Decide` returns Unavailable when the section is absent. A Permit is HTTP 200; every other decision is 403, and carries obligations and advice. The PEP key must differ from the relying-party key and the DPoP key (`PemThumbprint`). The receiver reports the stream state whenever the PEP wants events, whatever `pep.signals` says (as Rust). `docs/remote-pep.md` is the operator note.

The license is the MIT License in `LICENSE`. The library is a CMake package: `find_package(iya_oidc)` gives `iya::oidc`; static by default, shared with `BUILD_SHARED_LIBS`; `IYA_OIDC_BUILD_TESTS` and `IYA_OIDC_BUILD_PROGRAMS` default on only at the top level. `tests/package/check.sh` (run by the Docker test stage) installs both variants and builds the smoke test against each. A pull request merged into `main` releases the library after the test workflow succeeds on that commit: `release.yml` tags `v<VERSION>` and makes a GitHub Release, whose source archive is what a package recipe (such as a ConanCenter one) builds from. A direct push does not release. A tag that already exists stays. A pull request into `main` that changes the library must raise `VERSION`, which the CMake project, the package and the tag all read: `version-check.yml` fails it otherwise, so the bump lands on `develop` first. `release.yml` then tags the merge commit on `main`, and a change to tests, the demo, or the docs releases nothing. `develop` and `main` are the branches the test workflow runs. The root `conanfile.py` is the clone-and-`conan create` recipe ConanCenter's maintainers recommended when they declined the package (conan-io/conan-center-index#31317–#31320, 2026-11-03): it builds from the checkout's own files (`exports_sources`), takes its version from `VERSION` and refuses a different `--version`, and runs `conan/all/test_package`. `conan/` stays for a later ConanCenter submission.

Cryptography goes through `src/crypto_table.cpp`, one row per algorithm naming its provider: `standard` is libjwt 3.8.0 (MPL-2.0; JWS verification, the ID Token HMAC, and RSA-OAEP-256 and ECDH-ES JWE, `src/jose_std.cpp`), `iya` is this library's own OpenSSL 3.5 code (`src/sigalg.cpp`, `src/signer.cpp`, `src/jwe.cpp`) for the post-quantum rows, ML-KEM and HPKE JWE, and all signing. The wrapper keeps the policy for both: the key by `kid` from the JWKS, the key rules, the HMAC secret length, the refusals (`none`, `RSA1_5`, `dir`, key wrap with a shared key, PBES2, `zip`, `crit`), `allowCbcJwe`, strict base64url, the claim checks and the `at_hash` table, and the one decryption error. Moving a row is a one-line flip once its `until` release exists and `tests/vectors` pass on it (`tests/crypto_table.cpp`). libjwt is found by pkg-config; `scripts/build-crypto-deps.sh` builds it pinned and checksummed (the Dockerfile runs it). OpenSSL's first use of each kind of key and algorithm runs once under `std::call_once` (`jose_std::init`), because OpenSSL looks its caches up with lock-free, RCU-style reads whose ordering ThreadSanitizer cannot see in an uninstrumented libcrypto; `tests/tsan.supp`'s one entry, `called_from_lib:libcrypto.so.3`, covers the paths init() does not precede. OpenSSL comes from the Debian packages (`libssl` and `libcrypto`). HTTP/1.1 and JSON are in this repository. No curl, no JSON library, no OAuth library, and no Boost.

## Client profile (#15)

`RelyingParty::Create` (and `iya_oidc_create`) resolves the configuration like `FromFile`, so the defaults (`par` and `dpop` auto, `clockToleranceSec` 30, `maxIdTokenAgeSec` 600, `idTokenSigningAlgs` `["RS256"]`, `requireIdTokenTypAndAtHash` true), the redirect rule (https, or http on a loopback host; `allowInsecure` does not widen it, also for a per-request redirect URI) and the metadata checks (an inline `metadata` object too) apply to both. Resolving is idempotent (`privateKeyPem`, `dpopKeyPem` and `metadata` in a resolved configuration are read back).

DPoP is in `src/rp.cpp` (`Impl::Proof`, `PostForm`, `Resource`): a key generated per relying party for `dpopAlg` (default ES256) or `dpopKey`, a proof on PAR, token (every grant) and resource requests (`ath`), `dpop_jkt` on the authorization request, one retry per `use_dpop_nonce`, nonces kept per origin, `token_type` DPoP exactly when a proof was sent. `auto` turns on only when the DPoP algorithm is advertised. The SSF receiver gets per-request headers and a retry decision through `SignalsReceiver::Options::request_headers` and `on_response`; `SignalsOptionsFor(rp)` and `iya_oidc_receiver_new_for_rp` fill them. ID token algorithms: the list narrowed to the provider's, failing only when empty; a pin must be advertised. `acr` is checked on the code exchange only. The session token cache is `SessionStore` (default `MemorySessionStore`; C: `iya_oidc_session_store`, entries as JSON) behind `SessionCache` (`src/session_cache.cpp`), with the envelope, hashed store keys and wiping in `src/token_cache.cpp` (OpenSSL only, protocol-free, the same file in the other C++ libraries); `SessionAccessToken` refreshes at 30 seconds left, and a failed refresh removes the entry. `docs/token-cache.md` is the one description of the cache's security and its defaults (memory store always encrypted under its own random key; an application store only with `tokenCache.keys` / `SetCacheKeyProvider`; store keys never the session id; lifetimes at the read; compare-and-set write-back; removal on Shared Signals once a receiver is built for the relying party; `HardenProcess` never called by the library); change it with that code. Thread safety (README "Thread safety"): `SessionAccessToken` is single-flight per session (`KeyedSlots<SessionSlot>` in `rp.cpp`, keyed by the store key) and a `RemoveSession` during the refresh wins (a removal count checked before the write, and the write a compare-and-set against the version read); `Keys()` and the receiver's JWKS are `SingleFlight`; the receiver's Add/Remove Subject is `Reconcile` under a per-subject lock reading the index; `Stop` waits for every poll under way and joins the loop thread (never a timeout or detach); the C getters never rewrite a pointer they handed out. `tests/concurrency_tests.cpp` (`concurrency_*`) is the permanent suite, and the test stage reruns everything under TSan (`tests/tsan.sh`; CI passes `TSAN=required`). The stub provider (`tests/stub.cpp`) checks DPoP proofs itself (its RFC 7638 thumbprint is written out, not the library's) and records what it saw in notes (`iya_test_provider_note`).

## Layout

| Path | What it is |
|---|---|
| `include/iya/oidc.hpp` | C++ classes. `FromFile`, `Authorize`, `Complete`. |
| `include/iya_oidc.h` | The same operations as `extern "C"`. |
| `src` | The only implementation. |
| `tests` | `ctest`. A stub provider and a stub transmitter. `tests/trust.c`: the `tlsCa` chain, a forged leaf, the host name, and `trust_chain.py`. No live iya-sts. |
| `demo` | `demo/main.cpp` and `demo/public/`. Config is `demo/oidc.json`. |
| `scripts` | `configure_iya_sts.py` registers the confidential client and writes the listener CA chain named by `tlsCa`. `--pep` (bare means `local`) also writes the PEP account, key, catalogue row, and `pep` section. `trust_chain.py` fetches and saves that chain. `live_iya_sts.py` is the live sign-in. |
| `docs/remote-pep.md` | The embedded PEP: the section, the two key refusals, subjects, and the demo pages. |
| `Dockerfile`, `docker-compose.yml` | The demo image. Compose uses host networking. |

## Usage

```cpp
auto rp = iya::RelyingParty::FromFile("oidc.json");
iya::Transaction request = rp->Authorize();
iya::Login who = rp->Complete(query, request);
```

Keep the transaction (`state`, nonce, code verifier) until the browser returns. Tokens stay in this process. C++ throws `iya::OidcError` and does not log. The C functions log that failure once and return `IYA_OIDC_ERR_*` plus `iya_oidc_error`.

## Tests

```bash
docker build --target test .
```

The `test` stage is a sibling of the demo build. It runs `ctest` in Debian trixie (OpenSSL 3.5, the minimum: `src/sigalg.cpp` verifies ML-DSA and SLH-DSA). GitHub Actions uses that command. Do not run the compiler or the library on the host. `docker build .` builds the demo and does not run the suite.

## Live test and nightly

`python3 scripts/live_iya_sts.py` (host stdlib python3 and Docker; never CMake or a compiler on the host) starts a fresh iya-sts `main` in memory mode as container `iya-sts-live-oidc-caep-risc-c` on `LIVE_STS_PORT` (default 18528), copies the checkout to a scratch build context, builds the demo image, runs `scripts/configure_iya_sts.py` on the host against that copy (which writes the trust chain), rebuilds the image (which bakes the chain in), checks the image's chain equals the saved one, runs `oidc-caep-risc-c-live-demo` with `--network host` on `LIVE_DEMO_PORT` (default 18628) mounting only `client-secret` and with `TLS_CA_REFRESH=0`, signs in through `/authn-api`, emits `credential-change` then `session-revoked`, and checks `GET /live-status`. `IYA_STS_URL` and `IYA_STS_IMAGE` select an existing iya-sts or image. It never binds 3000, 8081 or 18481-18495. Always against a fresh iya-sts. Secrets reach `docker run` as `-e NAME` and are never printed. `.github/workflows/nightly.yml` runs the unit image and the live script at 07:50 UTC (`50 7 * * *`).

`/live-status` is `{signedIn, subject, receiver, events: [{type, jti}], username, sub, acr, pep}`, never tokens. `username` is UserInfo's `username`, then `preferred_username`, then `sub`. `pep` is `PepStatusJSON` or `null`. The demo completes a sign-in under its session cookie's id, reads the access token from the session cache on `GET /` and calls UserInfo with it (DPoP when bound), removes the cache entry at sign-out and when a CAEP event ends the session, and builds its receiver with `SignalsOptionsFor`. `scripts/configure_iya_sts.py` registers the client with `oauthIdTokenSignedResponseAlg: RS256` (iya-sts's name for `id_token_signed_response_alg`). A `session-revoked` whose provider session matched no tracked session ends the demo's local sessions of the person or email it names, and no others (`RememberLiveEvent` in `demo/main.cpp`, not the library).

## tlsCa, the iya-sts trust chain

`tlsCa` (demo default `generated/idp-ca.pem`) is iya-sts's listener CA trust chain. `scripts/configure_iya_sts.py` writes the whole chain on every run via `scripts/trust_chain.py` (`GET /tls/server-certificate`, falling back to the handshake) and prints the path, anchor subject and SHA-256. `src/http.cpp` loads every PEM block as an anchor (and, with `tlsCa` set, no system roots) and verifies the host name (`SSL_set1_host`, or `X509_VERIFY_PARAM_set1_ip_asc` for an IP literal, which gets no SNI). There is no pinned shortcut: a forged leaf followed by the real CA certificates fails verification. The test and build stages copy only `CMakeLists.txt`, `VERSION`, `include`, `src`, `tests`, `scripts` and `demo/main.cpp`; the demo stage then does `COPY demo demo`, and `.dockerignore` excludes `demo/generated/*` except `idp-ca.pem`, so the image carries the chain and no secret, and a build without it still succeeds. Rebuild the demo image after re-running the install script against a different iya-sts. `demo/entrypoint.sh` still refreshes the chain at start unless `TLS_CA_REFRESH=0`.

The install script never prints a generated test-user password or the client secret: a generated password goes to `demo/generated/<user>.password` and the client secret to the file `secretFile` names, each created mode 0600, and only the password file's path is printed; `--dry-run`'s plan never holds the client secret. No line it or the live script prints carries anything derived from a password or secret.

## Demo

`docker-compose.yml` sets `network_mode: host`. The process binds `PORT`, default 3000. `ENV PORT=3000` in the image keeps an unset value on 3000, and the health check calls `http://127.0.0.1:${PORT}/healthz`.

```sh
docker compose up --build
```

`GET /healthz` returns `ok`. `GET /live-status` is the JSON above. `GET /` is the page. `GET /login` redirects to the provider. `GET /callback` completes the sign-in. `POST /logout` ends the local session. The nav links `/attribute-protected` and `/orders/42`; both are 401 signed out, then the PEP's 200 or 403. The signals receiver runs when `signals` is not false.

A loopback redirect follows `PORT` in the running server and in `scripts/configure_iya_sts.py`. Any other host is left as written. An explicit `--public-url` or a non-empty `PUBLIC_URL` replaces the origin and keeps the path. The running container's `PORT` wins over the shell's when the script registers the application.

```sh
python scripts/configure_iya_sts.py --config demo/oidc.json
```

Open `http://127.0.0.1:$PORT` after the provider is up. Do not bind port 3000 while another demo is already using it.

## Signature algorithms

The README's [Signature algorithms](docs/algorithms.md#signature-algorithms) section is the one list of what the library verifies (Security Event Tokens; ID Tokens and signed UserInfo, which also keep HS256/384/512), with the HMAC secret length, the `at_hash` table (`HashClaim`) and the runtime (OpenSSL 3.5 or later). Change it with the code (`src/sigalg.cpp`, `src/crypto.cpp`, `src/rp.cpp`); the wire formats are sig-interop-vectors/SPEC.md. The composite ML-DSA half takes the Label as its FIPS 204 context; `EdDSA`'s curve is the key's `crv`. `tests/sig_vectors.cpp` holds it: it runs iya-sts's interop data in `tests/vectors` (data only, never iya-sts code) through the public verification path and `TestEveryListedAlgorithmHasAPassingVector` fails when a listed algorithm has no vector that verifies. Do not list an algorithm without a vector.

What the library signs and decrypts is in the same README section's [Signed by the library](docs/algorithms.md#signed-by-the-library) table and the [Encryption algorithms](docs/algorithms.md#encryption-algorithms) section, read from the code. `src/signer.cpp` (`Signer`, `LoadSigner` in `src/crypto.cpp`) signs the `private_key_jwt` assertion (`ApplyClientAuth`; `privateKey` PEM or private JWK, `privateKeyAlg` from the key and checked against it and the provider's `token_endpoint_auth_signing_alg_values_supported`, `privateKeyKid`) and DPoP proofs (`Impl::Proof`; `dpopAlg`/`dpopKey`, Ed448 refused until rcbj/iya-sts#2708) with every algorithm iya-sts accepts, post-quantum and composites (-07) included; curve by OID, RSA 2048 minimum, X25519/X448 refused. `src/jwe.cpp` decrypts JWE ID Tokens and UserInfo (`Impl::Open`, `encryptionKeys`, `*EncryptedResponseAlg/Enc`, `allowCbcJwe`): RSA-OAEP-256, ECDH-ES(+KW), ML-KEM (KMAC256), every HPKE suite (OSSL_HPKE for the DHKEM ones, the PQ/hybrid KEMs and the SHAKE256 key schedule written on OpenSSL primitives), one error for every cryptographic failure, inner JWS required. `tests/outbound.cpp` holds it: the vectors in `tests/vectors/outbound/jwe` (iya-sts data only), the guard tests (`TestEveryDecryptedAlgorithmHasAPassingVector`, `TestEveryOfferedAlgorithmSignsAndVerifies`), and `OUTBOUND_ARTIFACTS=<dir>` writes the assertions and proofs for sig-interop-vectors/outbound's iya-sts harness (local only). Change those sections with that code.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.

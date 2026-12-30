---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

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

### Request size with post-quantum DPoP

A request bound with DPoP carries the access token and the proof in its headers, and post-quantum signatures make both large: about 18,200 characters when both are signed with ML-DSA-87, and about 13,500 with ML-DSA-65. This library sends such a request whole. The API or proxy that receives it must accept at least 32 KB of request headers; many stop at 8 or 16 KB by default and answer 431 (`UserInfo` then throws an `OidcError` that names the status; `iya_oidc_userinfo` puts the same message in its `iya_oidc_error`). Until yours accepts that much, `dpopAlg` can stay classical (`ES256`, the default).

## Which library carries each algorithm

Every algorithm below has one row in `src/crypto_table.cpp`, the only place a provider is chosen. **standard** is a released, widely used library: [libjwt](https://github.com/benmcollins/libjwt) 3.8.0 (MPL-2.0), which verifies JWS (RSA PKCS#1 v1.5, ECDSA, EdDSA and the HMAC of an ID Token or UserInfo response) and decrypts JWE (`RSA-OAEP-256` and `ECDH-ES` with or without AES key wrap, every listed `enc`). **iya** is this library's own code on OpenSSL 3.5, kept for what no released libjwt carries yet: RSASSA-PSS, ML-DSA, SLH-DSA, the composites, the RFC 9864 name `Ed25519`, ML-KEM and HPKE JWE, and JWS signing (libjwt 3.8.0 builds the protected header itself, and this library signs headers it builds: DPoP proofs, client assertions). Moving a row is a one-line change once the release in its last column exists and the vectors in `tests/vectors` pass on it; `crypto_table_tests TestEveryIyaRowNamesWhatItWaitsFor` prints that list.

The rules are this library's whichever provider runs: the key comes from the provider's or transmitter's JWKS by `kid`, never from the token; RSA keys of 2048 bits or more; an HMAC secret at least as long as the hash; `none`, and HMAC on a Security Event Token, are refused before any provider is asked; `RSA1_5`, `dir`, AES key wrap and AES-GCM key wrap with a shared key, PBES2, `zip` and `crit` are refused; CBC content encryption needs `allowCbcJwe`; base64url segments are decoded strictly; claims (`exp`, `iat`, `at_hash` and the rest) are checked by this library, never the provider; and every decryption failure is the one error. PSS (`PS256`, `PS384`, `PS512`) is verified by this library's code with salt length equal to the hash length. A compact token longer than 1 MiB is refused on every row, before either provider is asked; libjwt's own JSON limits (jansson's) apply in addition on the standard rows only, and this library's JSON parser reads the header and payload on both, refusing a member name that appears twice in one object.

| Algorithm | Use | Provider | Library | Moves to the standard library with |
|---|---|---|---|---|
| `RS256` | JWS, verified | standard | libjwt 3.8.0 | — |
| `RS384` | JWS, verified | standard | libjwt 3.8.0 | — |
| `RS512` | JWS, verified | standard | libjwt 3.8.0 | — |
| `PS256` | JWS, verified | iya | OpenSSL | a libjwt release that verifies RSASSA-PSS with the salt length fixed to the hash length (RFC 7518 section 3.5) |
| `PS384` | JWS, verified | iya | OpenSSL | a libjwt release that verifies RSASSA-PSS with the salt length fixed to the hash length (RFC 7518 section 3.5) |
| `PS512` | JWS, verified | iya | OpenSSL | a libjwt release that verifies RSASSA-PSS with the salt length fixed to the hash length (RFC 7518 section 3.5) |
| `ES256` | JWS, verified | standard | libjwt 3.8.0 | — |
| `ES384` | JWS, verified | standard | libjwt 3.8.0 | — |
| `ES512` | JWS, verified | standard | libjwt 3.8.0 | — |
| `ES256K` | JWS, verified | standard | libjwt 3.8.0 | — |
| `EdDSA` | JWS, verified | standard | libjwt 3.8.0 | — |
| `Ed25519` | JWS, verified | iya | OpenSSL | a libjwt release with the RFC 9864 fully-specified name Ed25519 |
| `ML-DSA-44` | JWS, verified | iya | OpenSSL | a libjwt release with ML-DSA (RFC 9964) on by default, not behind the experimental WITH_ML_DSA |
| `ML-DSA-65` | JWS, verified | iya | OpenSSL | a libjwt release with ML-DSA (RFC 9964) on by default, not behind the experimental WITH_ML_DSA |
| `ML-DSA-87` | JWS, verified | iya | OpenSSL | a libjwt release with ML-DSA (RFC 9964) on by default, not behind the experimental WITH_ML_DSA |
| `SLH-DSA-SHA2-128s` | JWS, verified | iya | OpenSSL | a libjwt release with SLH-DSA in JOSE (draft-ietf-cose-sphincs-plus) |
| `SLH-DSA-SHAKE-128s` | JWS, verified | iya | OpenSSL | a libjwt release with SLH-DSA in JOSE (draft-ietf-cose-sphincs-plus) |
| `ML-DSA-44-ES256` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-65-ES256` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-65-ES384` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-87-ES384` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-44-Ed25519` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-65-Ed25519` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-87-Ed448` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `HS256` | JWS HMAC, verified | standard | libjwt 3.8.0 | — |
| `HS384` | JWS HMAC, verified | standard | libjwt 3.8.0 | — |
| `HS512` | JWS HMAC, verified | standard | libjwt 3.8.0 | — |
| `RS256` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `RS384` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `RS512` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `PS256` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `PS384` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `PS512` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ES256` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ES384` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ES512` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ES256K` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `EdDSA` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-44` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-65` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-87` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `SLH-DSA-SHA2-128s` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `SLH-DSA-SHAKE-128s` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-44-ES256` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-65-ES256` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-65-ES384` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-87-ES384` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-44-Ed25519` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-65-Ed25519` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `ML-DSA-87-Ed448` | JWS, signed | iya | OpenSSL | a libjwt release that signs a JWS signing input the caller builds (3.8.0's jwt_builder writes the protected header and the claims itself, and this library signs headers it builds: DPoP proofs, client assertions, request objects) |
| `RSA-OAEP-256` | JWE, key management | standard | libjwt 3.8.0 | — |
| `ECDH-ES` | JWE, key management | standard | libjwt 3.8.0 | — |
| `ECDH-ES+A128KW` | JWE, key management | standard | libjwt 3.8.0 | — |
| `ECDH-ES+A192KW` | JWE, key management | standard | libjwt 3.8.0 | — |
| `ECDH-ES+A256KW` | JWE, key management | standard | libjwt 3.8.0 | — |
| `ML-KEM-512` | JWE, key management | iya | OpenSSL | a libjwt release with ML-KEM JWE (draft-ietf-jose-pqc-kem) |
| `ML-KEM-768` | JWE, key management | iya | OpenSSL | a libjwt release with ML-KEM JWE (draft-ietf-jose-pqc-kem) |
| `ML-KEM-1024` | JWE, key management | iya | OpenSSL | a libjwt release with ML-KEM JWE (draft-ietf-jose-pqc-kem) |
| `ML-KEM-512+A128KW` | JWE, key management | iya | OpenSSL | a libjwt release with ML-KEM JWE (draft-ietf-jose-pqc-kem) |
| `ML-KEM-768+A192KW` | JWE, key management | iya | OpenSSL | a libjwt release with ML-KEM JWE (draft-ietf-jose-pqc-kem) |
| `ML-KEM-1024+A256KW` | JWE, key management | iya | OpenSSL | a libjwt release with ML-KEM JWE (draft-ietf-jose-pqc-kem) |
| `HPKE-0` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-1` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-2` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-3` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-4` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-5` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-6` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-7` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-8` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-9` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-10` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-11` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-12` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-13` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-14` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-15` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-16` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-0-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-1-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-2-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-3-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-5-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-7-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-8-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-9-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-10-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-11-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-12-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-13-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-14-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-15-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `HPKE-16-KE` | JWE, key management | iya | OpenSSL | a libjwt release with HPKE JWE (draft-ietf-jose-hpke-encrypt) |
| `A128GCM` | JWE, content | standard | libjwt 3.8.0 | — |
| `A192GCM` | JWE, content | standard | libjwt 3.8.0 | — |
| `A256GCM` | JWE, content | standard | libjwt 3.8.0 | — |
| `A128CBC-HS256` | JWE, content | standard | libjwt 3.8.0 | — |
| `A192CBC-HS384` | JWE, content | standard | libjwt 3.8.0 | — |
| `A256CBC-HS512` | JWE, content | standard | libjwt 3.8.0 | — |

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

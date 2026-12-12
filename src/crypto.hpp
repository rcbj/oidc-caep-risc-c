// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_CRYPTO_HPP
#define IYA_CRYPTO_HPP

#include <openssl/evp.h>

#include <cstdint>
#include <string>
#include <vector>

#include "json.hpp"
#include "sigalg.hpp"

namespace iya {

struct AlgSpec {
  const char *name;
  const char *kty;
  const char *hash;
  const char *mode;
};

const AlgSpec *LookupAlg(const std::string &name);
const std::vector<std::string> &AsymmetricAlgs();
const std::vector<std::string> &SupportedJWSAlgs();
// SupportedJWSAlgs and HS256, HS384, HS512: what an ID token may be signed with.
const std::vector<std::string> &IDTokenAlgs();

EVP_PKEY *LoadPrivateKey(const std::string &pem, const std::string &alg);
void FreeKey(EVP_PKEY *key);

std::vector<uint8_t> SignJWS(EVP_PKEY *key, const std::string &alg, const uint8_t *input, size_t len);
bool VerifySignature(EVP_PKEY *key, const std::string &alg, const uint8_t *input, size_t len, const uint8_t *sig,
                     size_t sig_len);
bool VerifyHMAC(const std::string &secret, const std::string &alg, const uint8_t *input, size_t len,
                const uint8_t *sig, size_t sig_len);
EVP_PKEY *PublicKeyFromJWK(const J &jwk);
// The members of a published JWK src/sigalg.cpp reads.
sigalg::Jwk SigalgJwk(const J &jwk);

// The ID token validator's signature check (ValidateIDToken runs it): alg must be
// in algorithms; HS* uses client_secret, the rest a key of jwks. Throws
// OidcError("signature") when the signature does not verify.
void VerifyIDTokenSignature(const std::string &token, const std::vector<std::string> &algorithms,
                            const std::vector<J> &jwks, const std::string &client_secret);

// DPoP (RFC 9449): a fresh P-256 key, its public JWK, and its RFC 7638 thumbprint.
EVP_PKEY *GenerateP256();
J PublicJWKOfP256(EVP_PKEY *key);
std::string JWKThumbprint(const J &jwk);
std::string SHA256B64URL(const std::string &value);

}  // namespace iya

#endif

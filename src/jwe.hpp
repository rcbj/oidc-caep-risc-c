// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// JWE decryption (RFC 7516) for what an iya-sts identity provider encrypts to a
// client: ID Tokens and UserInfo. Key management: RSA-OAEP-256, ECDH-ES and
// ECDH-ES+A128KW/A192KW/A256KW (RFC 7518); ML-KEM-512/768/1024 direct and
// ML-KEM-512+A128KW, ML-KEM-768+A192KW, ML-KEM-1024+A256KW
// (draft-ietf-jose-pqc-kem, KMAC256 key derivation); HPKE-0 to HPKE-16
// Integrated Encryption and HPKE-n-KE Key Encryption
// (draft-ietf-jose-hpke-encrypt; the post-quantum KEMs of draft-ietf-hpke-pq,
// X-Wing included). Content: A128GCM, A192GCM, A256GCM; A128CBC-HS256,
// A192CBC-HS384 and A256CBC-HS512 only with an explicit opt-in.
// OpenSSL 3.5 does the cryptography (OSSL_HPKE for the classical HPKE suites).

#pragma once

#include <openssl/evp.h>

#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "json.hpp"

namespace iya::jwe {

// A JWE that is refused. Every cryptographic failure (wrong key, altered
// ciphertext, bad tag, bad padding, bad key unwrap) has the one message
// kDecryptFailed, so the error says nothing about where it failed.
class Error : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

extern const char* const kDecryptFailed;

// The JWE alg values this module decrypts, in documentation order.
const std::vector<std::string>& algorithms();
// The JWE enc values: the three GCM ones, then (with allow_cbc) the CBC-HMAC ones.
std::vector<std::string> encryptions(bool allow_cbc);
// The HPKE algs whose KEM is post-quantum or hybrid (HPKE-8 to HPKE-16 and -KE).
bool is_post_quantum(const std::string& alg);

class KeySet {
 public:
  KeySet();
  KeySet(KeySet&&) noexcept;
  KeySet& operator=(KeySet&&) noexcept;
  ~KeySet();
  // Private JWKs (RSA, EC, OKP X25519 / X448, AKP ML-KEM-* or HPKE-*). A key
  // with "use" other than "enc" is refused, as is an RSA key under 2048 bits.
  static KeySet FromJwks(const std::vector<J>& private_jwks);
  bool empty() const;
  // Whether some key here fits alg (its type, curve, and AKP alg).
  bool Serves(const std::string& alg) const;
  // {"keys":[...]}: every key's public JWK, with kid, use "enc" and alg.
  std::string PublicJwks() const;

  struct Key;
  const std::vector<std::unique_ptr<Key>>& keys() const;

 private:
  std::vector<std::unique_ptr<Key>> keys_;
};

struct Options {
  bool allow_cbc = false;      // A*CBC-HS* (mirrors iya-sts crypto.allowCbcJwe)
  std::string required_alg;    // when set, the JWE alg must be this one
  std::string required_enc;    // when set (and the alg has an enc), the enc must be this one
};

struct Decrypted {
  std::string plaintext;
  std::string alg;
  std::string enc;
  std::string cty;
};

// Decrypts a compact JWE (five parts). Throws Error.
Decrypted Decrypt(const std::string& compact, const KeySet& keys, const Options& options);

// A new private JWK (JSON text) for alg, with kid, use "enc" and alg set.
// RSA-OAEP-256: RSA-3072; ECDH-ES*: EC P-256; ML-KEM-*: AKP with the 64-octet
// seed; HPKE-n / HPKE-n-KE: the suite's key.
std::string GenerateKey(const std::string& alg, const std::string& kid);

}  // namespace iya::jwe

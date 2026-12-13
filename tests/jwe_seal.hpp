// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Test-side JWE encryption for the stub provider: what a provider sends a
// client that registered id_token_encrypted_response_alg / userinfo_... .
// RSA-OAEP-256 and ML-KEM-768 (direct, KMAC256 per draft-ietf-jose-pqc-kem),
// each with A256GCM. Written here, apart from src/jwe.cpp, so the library's
// decryption is checked against a second implementation.

#pragma once

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include <stdexcept>
#include <string>
#include <vector>

#include "b64.hpp"
#include "crypto.hpp"
#include "json.hpp"

namespace jwe_seal {

using Bytes = std::vector<unsigned char>;

inline Bytes gcm_seal(const Bytes& key, const Bytes& iv, const std::string& aad, const std::string& plain, Bytes& tag) {
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  Bytes out(plain.size() + 16);
  int len = 0;
  int total = 0;
  EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key.data(), iv.data());
  EVP_EncryptUpdate(ctx, nullptr, &len, reinterpret_cast<const unsigned char*>(aad.data()), static_cast<int>(aad.size()));
  EVP_EncryptUpdate(ctx, out.data(), &len, reinterpret_cast<const unsigned char*>(plain.data()), static_cast<int>(plain.size()));
  total = len;
  EVP_EncryptFinal_ex(ctx, out.data() + total, &len);
  total += len;
  tag.resize(16);
  EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag.data());
  EVP_CIPHER_CTX_free(ctx);
  out.resize(static_cast<size_t>(total));
  return out;
}

inline Bytes kmac256(const Bytes& key, const Bytes& data, size_t len) {
  EVP_MAC* mac = EVP_MAC_fetch(nullptr, "KMAC-256", nullptr);
  EVP_MAC_CTX* ctx = EVP_MAC_CTX_new(mac);
  size_t size = len;
  OSSL_PARAM params[2] = {OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &size), OSSL_PARAM_construct_end()};
  Bytes out(len);
  size_t got = 0;
  EVP_MAC_init(ctx, key.data(), key.size(), params);
  EVP_MAC_update(ctx, data.data(), data.size());
  EVP_MAC_final(ctx, out.data(), &got, out.size());
  EVP_MAC_CTX_free(ctx);
  EVP_MAC_free(mac);
  return out;
}

// plaintext encrypted to the recipient's public JWK (RSA, or AKP ML-KEM-768).
inline std::string Seal(const std::string& alg, const iya::J& recipient, const std::string& plaintext, const std::string& cty) {
  iya::J header = iya::J::obj();
  header.set("alg", iya::J::str(alg));
  header.set("enc", iya::J::str("A256GCM"));
  header.set("typ", iya::J::str("JWT"));
  if (!cty.empty()) header.set("cty", iya::J::str(cty));
  header.set("kid", iya::J::str(iya::Sprint(recipient.find("kid"))));
  Bytes cek(32);
  Bytes encrypted_key;
  if (alg == "RSA-OAEP-256") {
    RAND_bytes(cek.data(), 32);
    EVP_PKEY* key = iya::PublicKeyFromJWK(recipient);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(key, nullptr);
    size_t len = 0;
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);
    EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256());
    EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256());
    EVP_PKEY_encrypt(ctx, nullptr, &len, cek.data(), cek.size());
    encrypted_key.resize(len);
    EVP_PKEY_encrypt(ctx, encrypted_key.data(), &len, cek.data(), cek.size());
    encrypted_key.resize(len);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
  } else if (alg == "ML-KEM-768") {
    auto pub = iya::B64URLDecode(iya::Sprint(recipient.find("pub")), "pub");
    EVP_PKEY* key = EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-KEM-768", nullptr, pub.data(), pub.size());
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr);
    size_t ct_len = 0;
    size_t ss_len = 0;
    EVP_PKEY_encapsulate_init(ctx, nullptr);
    EVP_PKEY_encapsulate(ctx, nullptr, &ct_len, nullptr, &ss_len);
    Bytes ct(ct_len);
    Bytes ss(ss_len);
    EVP_PKEY_encapsulate(ctx, ct.data(), &ct_len, ss.data(), &ss_len);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    header.set("ek", iya::J::str(iya::B64URLEncode(ct.data(), ct.size())));
    std::string id = "A256GCM";
    Bytes x = {0, 0, 0, static_cast<unsigned char>(id.size())};
    x.insert(x.end(), id.begin(), id.end());
    Bytes bits = {0, 0, 1, 0};  // 256
    x.insert(x.end(), bits.begin(), bits.end());
    cek = kmac256(ss, x, 32);
  } else {
    throw std::runtime_error("jwe_seal: " + alg);
  }
  std::string protected_b64 = iya::B64URLEncode(iya::Stringify(header));
  Bytes iv(12);
  RAND_bytes(iv.data(), 12);
  Bytes tag;
  Bytes ct = gcm_seal(cek, iv, protected_b64, plaintext, tag);
  return protected_b64 + "." + iya::B64URLEncode(encrypted_key.data(), encrypted_key.size()) + "." +
         iya::B64URLEncode(iv.data(), iv.size()) + "." + iya::B64URLEncode(ct.data(), ct.size()) + "." +
         iya::B64URLEncode(tag.data(), tag.size());
}

}  // namespace jwe_seal

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "jwe.hpp"
#include "json_names.hpp"

#include "crypto_table.hpp"
#include "jose_std.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include <cstdint>
#include <cstring>

namespace iya::jwe {

const char* const kDecryptFailed = "the JWE could not be decrypted";

namespace {

using Bytes = std::vector<unsigned char>;

struct PkeyFree {
  void operator()(EVP_PKEY* key) const { EVP_PKEY_free(key); }
};
struct CtxFree {
  void operator()(EVP_PKEY_CTX* ctx) const { EVP_PKEY_CTX_free(ctx); }
};
struct CipherCtxFree {
  void operator()(EVP_CIPHER_CTX* ctx) const { EVP_CIPHER_CTX_free(ctx); }
};
struct MdCtxFree {
  void operator()(EVP_MD_CTX* ctx) const { EVP_MD_CTX_free(ctx); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
using Ctx = std::unique_ptr<EVP_PKEY_CTX, CtxFree>;

// A cryptographic failure inside one attempt; reported as kDecryptFailed.
struct Fail {};

void cleanse(Bytes& b) {
  if (!b.empty()) OPENSSL_cleanse(b.data(), b.size());
}

bool b64url_decode(const std::string& in, Bytes& out) {
  out.clear();
  if (in.size() % 4 == 1) return false;
  unsigned int acc = 0;
  int bits = 0;
  for (char c : in) {
    int v;
    if (c >= 'A' && c <= 'Z') v = c - 'A';
    else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
    else if (c >= '0' && c <= '9') v = c - '0' + 52;
    else if (c == '-') v = 62;
    else if (c == '_') v = 63;
    else return false;
    acc = (acc << 6) | static_cast<unsigned int>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<unsigned char>((acc >> bits) & 0xFF));
    }
  }
  return !(bits > 0 && (acc & ((1u << bits) - 1)) != 0);
}

std::string b64url(const unsigned char* data, size_t len) {
  static const char* abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  unsigned int acc = 0;
  int bits = 0;
  for (size_t i = 0; i < len; i++) {
    acc = (acc << 8) | data[i];
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out.push_back(abc[(acc >> bits) & 0x3F]);
    }
  }
  if (bits > 0) out.push_back(abc[(acc << (6 - bits)) & 0x3F]);
  return out;
}
std::string b64url(const Bytes& b) { return b64url(b.data(), b.size()); }

std::string text_of(const J& obj, const char* name) {
  const J* v = obj.find(name);
  return v && v->type == JType::String ? v->s : std::string();
}

Bytes member(const J& jwk, const char* name) {
  Bytes out;
  std::string text = text_of(jwk, name);
  if (text.empty() || !b64url_decode(text, out)) throw Error(std::string("the encryption JWK member ") + name + " is missing or not base64url");
  return out;
}

void put_u32(Bytes& out, uint32_t v) {
  out.push_back(static_cast<unsigned char>(v >> 24));
  out.push_back(static_cast<unsigned char>(v >> 16));
  out.push_back(static_cast<unsigned char>(v >> 8));
  out.push_back(static_cast<unsigned char>(v));
}
void put_u16(Bytes& out, size_t v) {
  out.push_back(static_cast<unsigned char>(v >> 8));
  out.push_back(static_cast<unsigned char>(v));
}
void append(Bytes& out, const Bytes& in) { out.insert(out.end(), in.begin(), in.end()); }
void append(Bytes& out, const std::string& in) { out.insert(out.end(), in.begin(), in.end()); }

// ---- content encryption ----------------------------------------------------

struct Enc {
  const char* name;
  size_t cek;     // octets
  bool cbc;
};
const Enc kEncs[] = {
    {"A128GCM", 16, false},       {"A192GCM", 24, false},       {"A256GCM", 32, false},
    {"A128CBC-HS256", 32, true}, {"A192CBC-HS384", 48, true}, {"A256CBC-HS512", 64, true},
};
const Enc* enc_named(const std::string& name) {
  for (const auto& e : kEncs)
    if (name == e.name) return &e;
  return nullptr;
}

const EVP_CIPHER* gcm_for(size_t key_len) {
  return key_len == 16 ? EVP_aes_128_gcm() : key_len == 24 ? EVP_aes_192_gcm() : EVP_aes_256_gcm();
}

Bytes gcm_open(const EVP_CIPHER* cipher, const Bytes& key, const Bytes& iv, const unsigned char* aad, size_t aad_len,
               const Bytes& ct, const Bytes& tag) {
  if (iv.size() != 12 || tag.size() != 16) throw Fail{};
  std::unique_ptr<EVP_CIPHER_CTX, CipherCtxFree> ctx(EVP_CIPHER_CTX_new());
  Bytes out(ct.size() + 16);
  int len = 0;
  int total = 0;
  if (!ctx || EVP_DecryptInit_ex(ctx.get(), cipher, nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) != 1 ||
      EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), iv.data()) != 1 ||
      (aad_len && EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad, static_cast<int>(aad_len)) != 1) ||
      EVP_DecryptUpdate(ctx.get(), out.data(), &len, ct.data(), static_cast<int>(ct.size())) != 1) {
    throw Fail{};
  }
  total = len;
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, 16, const_cast<unsigned char*>(tag.data())) != 1 ||
      EVP_DecryptFinal_ex(ctx.get(), out.data() + total, &len) != 1) {
    cleanse(out);
    throw Fail{};
  }
  out.resize(static_cast<size_t>(total + len));
  return out;
}

// RFC 7518 section 5.2: MAC first (constant-time compare), then CBC with PKCS#7.
Bytes cbc_hmac_open(const Bytes& cek, const Bytes& iv, const std::string& aad, const Bytes& ct, const Bytes& tag) {
  size_t half = cek.size() / 2;
  const EVP_MD* md = half == 16 ? EVP_sha256() : half == 24 ? EVP_sha384() : EVP_sha512();
  const EVP_CIPHER* cipher = half == 16 ? EVP_aes_128_cbc() : half == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc();
  if (iv.size() != 16 || tag.size() != half) throw Fail{};
  Bytes mac_input(aad.begin(), aad.end());
  append(mac_input, iv);
  append(mac_input, ct);
  uint64_t al = static_cast<uint64_t>(aad.size()) * 8;
  for (int i = 7; i >= 0; i--) mac_input.push_back(static_cast<unsigned char>(al >> (8 * i)));
  unsigned char mac[EVP_MAX_MD_SIZE];
  size_t mac_len = 0;
  if (!EVP_Q_mac(nullptr, "HMAC", nullptr, EVP_MD_get0_name(md), nullptr, cek.data(), half, mac_input.data(),
                 mac_input.size(), mac, sizeof mac, &mac_len) ||
      CRYPTO_memcmp(mac, tag.data(), half) != 0) {
    throw Fail{};
  }
  std::unique_ptr<EVP_CIPHER_CTX, CipherCtxFree> ctx(EVP_CIPHER_CTX_new());
  Bytes out(ct.size() + 16);
  int len = 0;
  int total = 0;
  if (!ctx || EVP_DecryptInit_ex(ctx.get(), cipher, nullptr, cek.data() + half, iv.data()) != 1 ||
      EVP_DecryptUpdate(ctx.get(), out.data(), &len, ct.data(), static_cast<int>(ct.size())) != 1) {
    throw Fail{};
  }
  total = len;
  if (EVP_DecryptFinal_ex(ctx.get(), out.data() + total, &len) != 1) throw Fail{};
  out.resize(static_cast<size_t>(total + len));
  return out;
}

Bytes content_open(const Enc& enc, const Bytes& cek, const Bytes& iv, const std::string& aad, const Bytes& ct,
                   const Bytes& tag) {
  if (cek.size() != enc.cek) throw Fail{};
  if (enc.cbc) return cbc_hmac_open(cek, iv, aad, ct, tag);
  return gcm_open(gcm_for(enc.cek), cek, iv, reinterpret_cast<const unsigned char*>(aad.data()), aad.size(), ct, tag);
}

// ---- key wrap, KDFs ---------------------------------------------------------

Bytes aes_unwrap(const Bytes& kek, const Bytes& wrapped) {
  const EVP_CIPHER* cipher = kek.size() == 16   ? EVP_aes_128_wrap()
                             : kek.size() == 24 ? EVP_aes_192_wrap()
                             : kek.size() == 32 ? EVP_aes_256_wrap()
                                                : nullptr;
  if (!cipher || wrapped.size() < 24 || wrapped.size() % 8 != 0) throw Fail{};
  std::unique_ptr<EVP_CIPHER_CTX, CipherCtxFree> ctx(EVP_CIPHER_CTX_new());
  Bytes out(wrapped.size() + 8);
  int len = 0;
  int total = 0;
  if (!ctx) throw Fail{};
  EVP_CIPHER_CTX_set_flags(ctx.get(), EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
  if (EVP_DecryptInit_ex(ctx.get(), cipher, nullptr, kek.data(), nullptr) != 1 ||
      EVP_DecryptUpdate(ctx.get(), out.data(), &len, wrapped.data(), static_cast<int>(wrapped.size())) != 1) {
    throw Fail{};
  }
  total = len;
  if (EVP_DecryptFinal_ex(ctx.get(), out.data() + total, &len) != 1) throw Fail{};
  out.resize(static_cast<size_t>(total + len));
  return out;
}

// KMAC256(key = ss, X, L octets, S = "") (NIST SP 800-185).
Bytes kmac256(const Bytes& key, const Bytes& data, size_t out_len) {
  EVP_MAC* mac = EVP_MAC_fetch(nullptr, "KMAC-256", nullptr);
  EVP_MAC_CTX* ctx = mac ? EVP_MAC_CTX_new(mac) : nullptr;
  size_t size = out_len;
  OSSL_PARAM params[2] = {OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &size), OSSL_PARAM_construct_end()};
  Bytes out(out_len);
  size_t got = 0;
  bool ok = ctx && EVP_MAC_init(ctx, key.data(), key.size(), params) == 1 &&
            EVP_MAC_update(ctx, data.data(), data.size()) == 1 && EVP_MAC_final(ctx, out.data(), &got, out.size()) == 1 &&
            got == out_len;
  EVP_MAC_CTX_free(ctx);
  EVP_MAC_free(mac);
  if (!ok) throw Fail{};
  return out;
}

// RFC 7518 section 4.6.2: Concat KDF with SHA-256.
Bytes concat_kdf(const Bytes& z, const std::string& algorithm_id, const Bytes& apu, const Bytes& apv, size_t key_len) {
  Bytes other;
  put_u32(other, static_cast<uint32_t>(algorithm_id.size()));
  append(other, algorithm_id);
  put_u32(other, static_cast<uint32_t>(apu.size()));
  append(other, apu);
  put_u32(other, static_cast<uint32_t>(apv.size()));
  append(other, apv);
  put_u32(other, static_cast<uint32_t>(key_len * 8));
  Bytes out;
  for (uint32_t counter = 1; out.size() < key_len; counter++) {
    Bytes block;
    put_u32(block, counter);
    append(block, z);
    append(block, other);
    unsigned char sum[32];
    unsigned int n = 0;
    if (EVP_Digest(block.data(), block.size(), sum, &n, EVP_sha256(), nullptr) != 1) throw Fail{};
    out.insert(out.end(), sum, sum + n);
    cleanse(block);
  }
  out.resize(key_len);
  return out;
}

Bytes shake256(const Bytes& in, size_t out_len) {
  std::unique_ptr<EVP_MD_CTX, MdCtxFree> ctx(EVP_MD_CTX_new());
  Bytes out(out_len);
  if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_shake256(), nullptr) != 1 ||
      EVP_DigestUpdate(ctx.get(), in.data(), in.size()) != 1 ||
      EVP_DigestFinalXOF(ctx.get(), out.data(), out.size()) != 1) {
    throw Fail{};
  }
  return out;
}

Bytes sha3_256(const Bytes& in) {
  unsigned char sum[32];
  unsigned int n = 0;
  if (EVP_Digest(in.data(), in.size(), sum, &n, EVP_sha3_256(), nullptr) != 1) throw Fail{};
  return Bytes(sum, sum + n);
}

// ---- key agreement and KEMs -------------------------------------------------

Bytes derive(EVP_PKEY* mine, EVP_PKEY* peer) {
  Ctx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, mine, nullptr));
  size_t len = 0;
  if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 || EVP_PKEY_derive_set_peer(ctx.get(), peer) != 1 ||
      EVP_PKEY_derive(ctx.get(), nullptr, &len) != 1) {
    throw Fail{};
  }
  Bytes out(len);
  if (EVP_PKEY_derive(ctx.get(), out.data(), &len) != 1) throw Fail{};
  out.resize(len);
  return out;
}

Pkey ec_public(const char* group, const Bytes& point) {
  OSSL_PARAM params[3];
  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char*>(group), 0);
  params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, const_cast<unsigned char*>(point.data()),
                                                point.size());
  params[2] = OSSL_PARAM_construct_end();
  Ctx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
  EVP_PKEY* key = nullptr;
  if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
      EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_PUBLIC_KEY, params) != 1) {
    throw Fail{};
  }
  // fromdata does not check the point is on the curve; this does.
  Ctx check(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr));
  if (!check || EVP_PKEY_public_check(check.get()) != 1) {
    EVP_PKEY_free(key);
    throw Fail{};
  }
  return Pkey(key);
}

Bytes ec_point(EVP_PKEY* key) {
  size_t len = 0;
  if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &len) != 1) return {};
  Bytes out(len);
  if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, out.data(), out.size(), &len) != 1) return {};
  out.resize(len);
  return out;
}

Bytes raw_public(EVP_PKEY* key) {
  size_t len = 0;
  if (EVP_PKEY_get_raw_public_key(key, nullptr, &len) != 1) return {};
  Bytes out(len);
  if (EVP_PKEY_get_raw_public_key(key, out.data(), &len) != 1) return {};
  out.resize(len);
  return out;
}

Bytes kem_decap(EVP_PKEY* key, const unsigned char* ct, size_t ct_len) {
  Ctx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr));
  size_t len = 0;
  if (!ctx || EVP_PKEY_decapsulate_init(ctx.get(), nullptr) != 1 ||
      EVP_PKEY_decapsulate(ctx.get(), nullptr, &len, ct, ct_len) != 1) {
    throw Fail{};
  }
  Bytes out(len);
  if (EVP_PKEY_decapsulate(ctx.get(), out.data(), &len, ct, ct_len) != 1) throw Fail{};
  out.resize(len);
  return out;
}

struct MlKem {
  const char* name;
  size_t pub;
  size_t ct;
};
const MlKem kMlKem512 = {"ML-KEM-512", 800, 768};
const MlKem kMlKem768 = {"ML-KEM-768", 1184, 1088};
const MlKem kMlKem1024 = {"ML-KEM-1024", 1568, 1568};

Pkey ml_kem_from_seed(const MlKem& kem, const Bytes& seed) {
  if (seed.size() != 64) throw Error(std::string("an ") + kem.name + " private key is the 64-octet seed d || z");
  OSSL_PARAM params[2] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED,
                                                            const_cast<unsigned char*>(seed.data()), seed.size()),
                          OSSL_PARAM_construct_end()};
  Ctx ctx(EVP_PKEY_CTX_new_from_name(nullptr, kem.name, nullptr));
  EVP_PKEY* key = nullptr;
  if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
      EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_KEYPAIR, params) != 1) {
    throw Error(std::string("the ") + kem.name + " key could not be built from its seed");
  }
  return Pkey(key);
}

// ---- HPKE -------------------------------------------------------------------

enum class Kem { P256, P384, P521, X25519, X448, MlKem768P256, XWing, MlKem1024P384, MlKem512, MlKem768, MlKem1024 };

struct Suite {
  int number;
  Kem kem;
  uint16_t kem_id;
  uint16_t kdf_id;
  uint16_t aead_id;
};
const Suite kSuites[] = {
    {0, Kem::P256, 0x0010, 0x0001, 0x0001},          {1, Kem::P384, 0x0011, 0x0002, 0x0002},
    {2, Kem::P521, 0x0012, 0x0003, 0x0002},          {3, Kem::X25519, 0x0020, 0x0001, 0x0001},
    {4, Kem::X25519, 0x0020, 0x0001, 0x0003},        {5, Kem::X448, 0x0021, 0x0003, 0x0002},
    {6, Kem::X448, 0x0021, 0x0003, 0x0003},          {7, Kem::P256, 0x0010, 0x0001, 0x0002},
    {8, Kem::MlKem768P256, 0x0050, 0x0011, 0x0002},  {9, Kem::MlKem768P256, 0x0050, 0x0011, 0x0003},
    {10, Kem::XWing, 0x647a, 0x0011, 0x0002},        {11, Kem::XWing, 0x647a, 0x0011, 0x0003},
    {12, Kem::MlKem1024P384, 0x0051, 0x0011, 0x0002}, {13, Kem::MlKem1024P384, 0x0051, 0x0011, 0x0003},
    {14, Kem::MlKem512, 0x0040, 0x0011, 0x0001},     {15, Kem::MlKem768, 0x0041, 0x0011, 0x0002},
    {16, Kem::MlKem1024, 0x0042, 0x0011, 0x0002},
};

// "HPKE-<n>" or "HPKE-<n>-KE" (-4-KE and -6-KE do not exist).
const Suite* suite_of(const std::string& alg, bool* key_encryption) {
  if (alg.rfind("HPKE-", 0) != 0) return nullptr;
  std::string rest = alg.substr(5);
  bool ke = false;
  if (rest.size() > 3 && rest.compare(rest.size() - 3, 3, "-KE") == 0) {
    ke = true;
    rest = rest.substr(0, rest.size() - 3);
  }
  if (rest.empty() || rest.size() > 2 || (rest.size() == 2 && rest[0] == '0')) return nullptr;
  int n = 0;
  for (char c : rest) {
    if (c < '0' || c > '9') return nullptr;
    n = n * 10 + (c - '0');
  }
  if (ke && (n == 4 || n == 6)) return nullptr;
  for (const auto& s : kSuites) {
    if (s.number == n) {
      if (key_encryption) *key_encryption = ke;
      return &s;
    }
  }
  return nullptr;
}

bool classical(Kem kem) { return kem == Kem::P256 || kem == Kem::P384 || kem == Kem::P521 || kem == Kem::X25519 || kem == Kem::X448; }

const char* ec_group(Kem kem) {
  return kem == Kem::P256 || kem == Kem::MlKem768P256 ? "P-256" : kem == Kem::P384 || kem == Kem::MlKem1024P384 ? "P-384" : "P-521";
}

const MlKem* ml_kem_of(Kem kem) {
  switch (kem) {
    case Kem::MlKem512: return &kMlKem512;
    case Kem::MlKem768:
    case Kem::MlKem768P256:
    case Kem::XWing: return &kMlKem768;
    case Kem::MlKem1024:
    case Kem::MlKem1024P384: return &kMlKem1024;
    default: return nullptr;
  }
}

size_t aead_key_len(uint16_t aead) { return aead == 0x0001 ? 16 : 32; }

Bytes aead_open(uint16_t aead, const Bytes& key, const Bytes& nonce, const Bytes& aad, const Bytes& sealed) {
  if (sealed.size() < 16) throw Fail{};
  Bytes ct(sealed.begin(), sealed.end() - 16);
  Bytes tag(sealed.end() - 16, sealed.end());
  if (aead != 0x0003) return gcm_open(gcm_for(key.size()), key, nonce, aad.data(), aad.size(), ct, tag);
  std::unique_ptr<EVP_CIPHER_CTX, CipherCtxFree> ctx(EVP_CIPHER_CTX_new());
  Bytes out(ct.size() + 16);
  int len = 0;
  int total = 0;
  if (!ctx || EVP_DecryptInit_ex(ctx.get(), EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) != 1 ||
      EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1 ||
      (!aad.empty() && EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1) ||
      EVP_DecryptUpdate(ctx.get(), out.data(), &len, ct.data(), static_cast<int>(ct.size())) != 1) {
    throw Fail{};
  }
  total = len;
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, 16, tag.data()) != 1 ||
      EVP_DecryptFinal_ex(ctx.get(), out.data() + total, &len) != 1) {
    throw Fail{};
  }
  out.resize(static_cast<size_t>(total + len));
  return out;
}

}  // namespace

struct KeySet::Key {
  std::string kid;
  std::string kty;
  std::string crv;
  std::string alg;
  Pkey key;          // RSA, EC, X25519, X448, ML-KEM (the ML-KEM half of a hybrid)
  Pkey trad;         // a hybrid's traditional key (EC or X25519)
  Bytes trad_pub;    // its encoding in the hybrid public key
  Bytes pub;         // AKP pub
  std::string public_json;
  std::string private_json;  // RSA and EC: the private JWK, for the standard provider
  ~Key() {
    if (!private_json.empty()) OPENSSL_cleanse(&private_json[0], private_json.size());
  }
};

namespace {

// Hybrid KEMs (draft-ietf-hpke-pq; X-Wing, draft-connolly-cfrg-xwing-kem):
// SHAKE256(seed) gives ML-KEM's d || z and then the traditional private key.
void expand_hybrid(KeySet::Key& k, Kem kem, const Bytes& seed) {
  if (seed.size() != 32) throw Error("a hybrid HPKE private key is a 32-octet seed");
  size_t extra = kem == Kem::XWing ? 32 : kem == Kem::MlKem768P256 ? 128 : 48;
  Bytes expanded;
  try {
    expanded = shake256(seed, 64 + extra);
  } catch (const Fail&) {
    throw Error("SHAKE256 is not available");
  }
  const MlKem* ml = ml_kem_of(kem);
  k.key = ml_kem_from_seed(*ml, Bytes(expanded.begin(), expanded.begin() + 64));
  if (kem == Kem::XWing) {
    EVP_PKEY* x = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, expanded.data() + 64, 32);
    if (!x) throw Error("the X-Wing X25519 key could not be built");
    k.trad.reset(x);
    k.trad_pub = raw_public(x);
  } else {
    const char* group = ec_group(kem);
    size_t field = kem == Kem::MlKem768P256 ? 32 : 48;
    int nid = kem == Kem::MlKem768P256 ? NID_X9_62_prime256v1 : NID_secp384r1;
    EC_GROUP* g = EC_GROUP_new_by_curve_name(nid);
    BIGNUM* d = nullptr;
    // P-256: the first 32-octet window that is a valid scalar; P-384: the 48 octets.
    for (size_t off = 64; off + field <= expanded.size(); off += field) {
      BIGNUM* candidate = BN_bin2bn(expanded.data() + off, static_cast<int>(field), nullptr);
      if (candidate && !BN_is_zero(candidate) && BN_cmp(candidate, EC_GROUP_get0_order(g)) < 0) {
        d = candidate;
        break;
      }
      BN_clear_free(candidate);
    }
    EC_POINT* point = d ? EC_POINT_new(g) : nullptr;
    Bytes pub(1 + 2 * field);
    bool ok = point && EC_POINT_mul(g, point, d, nullptr, nullptr, nullptr) == 1 &&
              EC_POINT_point2oct(g, point, POINT_CONVERSION_UNCOMPRESSED, pub.data(), pub.size(), nullptr) == pub.size();
    EC_POINT_free(point);
    EC_GROUP_free(g);
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM* params = nullptr;
    if (ok && bld && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, group, 0) == 1 &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, d) == 1 &&
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub.data(), pub.size()) == 1) {
      params = OSSL_PARAM_BLD_to_param(bld);
    }
    OSSL_PARAM_BLD_free(bld);
    BN_clear_free(d);
    Ctx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    EVP_PKEY* key = nullptr;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_KEYPAIR, params) != 1) {
      OSSL_PARAM_free(params);
      throw Error("the hybrid KEM's EC key could not be derived");
    }
    OSSL_PARAM_free(params);
    k.trad.reset(key);
    k.trad_pub = pub;
  }
  cleanse(expanded);
}

Bytes hybrid_label(Kem kem) {
  if (kem == Kem::XWing) return Bytes{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};
  std::string label = kem == Kem::MlKem768P256 ? "MLKEM768-P256" : "MLKEM1024-P384";
  return Bytes(label.begin(), label.end());
}

Bytes hpke_pq_decap(const KeySet::Key& k, Kem kem, const Bytes& enc) {
  const MlKem* ml = ml_kem_of(kem);
  if (kem == Kem::MlKem512 || kem == Kem::MlKem768 || kem == Kem::MlKem1024) {
    if (enc.size() != ml->ct) throw Fail{};
    return kem_decap(k.key.get(), enc.data(), enc.size());
  }
  size_t trad_len = kem == Kem::XWing ? 32 : kem == Kem::MlKem768P256 ? 65 : 97;
  if (enc.size() != ml->ct + trad_len) throw Fail{};
  Bytes ss_pq = kem_decap(k.key.get(), enc.data(), ml->ct);
  Bytes ct_t(enc.begin() + static_cast<long>(ml->ct), enc.end());
  Pkey peer;
  if (kem == Kem::XWing) {
    peer.reset(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, ct_t.data(), ct_t.size()));
    if (!peer) throw Fail{};
  } else {
    peer = ec_public(ec_group(kem), ct_t);
  }
  Bytes ss_t = derive(k.trad.get(), peer.get());
  Bytes input = ss_pq;
  append(input, ss_t);
  append(input, ct_t);
  append(input, k.trad_pub);
  append(input, hybrid_label(kem));
  Bytes ss = sha3_256(input);
  cleanse(input);
  cleanse(ss_pq);
  cleanse(ss_t);
  return ss;
}

// RFC 9180 base mode with the one-stage SHAKE256 key schedule (draft-ietf-hpke-hpke,
// draft-ietf-hpke-pq), then Open with sequence number 0.
Bytes hpke_pq_open(const KeySet::Key& k, const Suite& suite, const Bytes& enc, const Bytes& info, const Bytes& aad,
                   const Bytes& sealed) {
  Bytes ss = hpke_pq_decap(k, suite.kem, enc);
  Bytes suite_id = {'H', 'P', 'K', 'E'};
  put_u16(suite_id, suite.kem_id);
  put_u16(suite_id, suite.kdf_id);
  put_u16(suite_id, suite.aead_id);
  size_t nk = aead_key_len(suite.aead_id);
  size_t nn = 12;
  size_t nh = 64;
  size_t length = nk + nn + nh;
  Bytes ikm;
  put_u16(ikm, 0);  // lengthPrefixed(psk = "")
  put_u16(ikm, ss.size());
  append(ikm, ss);
  append(ikm, std::string("HPKE-v1"));
  append(ikm, suite_id);
  put_u16(ikm, 6);
  append(ikm, std::string("secret"));
  put_u16(ikm, length);
  ikm.push_back(0x00);  // mode_base
  put_u16(ikm, 0);      // lengthPrefixed(psk_id = "")
  put_u16(ikm, info.size());
  append(ikm, info);
  Bytes secret = shake256(ikm, length);
  cleanse(ikm);
  cleanse(ss);
  Bytes key(secret.begin(), secret.begin() + static_cast<long>(nk));
  Bytes nonce(secret.begin() + static_cast<long>(nk), secret.begin() + static_cast<long>(nk + nn));
  cleanse(secret);
  Bytes out = aead_open(suite.aead_id, key, nonce, aad, sealed);
  cleanse(key);
  return out;
}

Bytes hpke_classical_open(const KeySet::Key& k, const Suite& suite, const Bytes& enc, const Bytes& info,
                          const Bytes& aad, const Bytes& sealed) {
  OSSL_HPKE_SUITE s = {suite.kem_id, suite.kdf_id, suite.aead_id};
  OSSL_HPKE_CTX* ctx = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, s, OSSL_HPKE_ROLE_RECEIVER, nullptr, nullptr);
  if (!ctx) throw Fail{};
  Bytes out(sealed.size());
  size_t out_len = out.size();
  bool ok = OSSL_HPKE_decap(ctx, enc.data(), enc.size(), k.key.get(), info.empty() ? nullptr : info.data(), info.size()) == 1 &&
            OSSL_HPKE_open(ctx, out.data(), &out_len, aad.empty() ? nullptr : aad.data(), aad.size(), sealed.data(),
                           sealed.size()) == 1;
  OSSL_HPKE_CTX_free(ctx);
  ERR_clear_error();
  if (!ok) throw Fail{};
  out.resize(out_len);
  return out;
}

Bytes hpke_open(const KeySet::Key& k, const Suite& suite, const Bytes& enc, const Bytes& info, const Bytes& aad,
                const Bytes& sealed) {
  if (classical(suite.kem)) return hpke_classical_open(k, suite, enc, info, aad, sealed);
  return hpke_pq_open(k, suite, enc, info, aad, sealed);
}

// ---- which key serves which alg ---------------------------------------------

bool same_hpke_kem(const std::string& a, const std::string& b) {
  const Suite* sa = suite_of(a, nullptr);
  const Suite* sb = suite_of(b, nullptr);
  return sa && sb && sa->number == sb->number;
}

bool fits(const KeySet::Key& k, const std::string& alg) {
  if (alg == "RSA-OAEP-256") return k.kty == "RSA" && (k.alg.empty() || k.alg == alg);
  if (alg.rfind("ECDH-ES", 0) == 0) return k.kty == "EC" && (k.alg.empty() || k.alg == alg);
  if (alg.rfind("ML-KEM-", 0) == 0) return k.kty == "AKP" && k.alg == alg;
  const Suite* suite = suite_of(alg, nullptr);
  if (!suite) return false;
  if (!k.alg.empty() && k.alg != alg && !same_hpke_kem(k.alg, alg)) return false;
  switch (suite->kem) {
    case Kem::P256:
    case Kem::P384:
    case Kem::P521: return k.kty == "EC" && k.crv == ec_group(suite->kem);
    case Kem::X25519: return k.kty == "OKP" && k.crv == "X25519";
    case Kem::X448: return k.kty == "OKP" && k.crv == "X448";
    default: return k.kty == "AKP" && !k.alg.empty();
  }
}

struct MlKemAlg {
  const char* alg;
  const MlKem* kem;
  size_t kek;  // 0: direct
};
const MlKemAlg kMlKemAlgs[] = {
    {"ML-KEM-512", &kMlKem512, 0},         {"ML-KEM-768", &kMlKem768, 0},          {"ML-KEM-1024", &kMlKem1024, 0},
    {"ML-KEM-512+A128KW", &kMlKem512, 16}, {"ML-KEM-768+A192KW", &kMlKem768, 24}, {"ML-KEM-1024+A256KW", &kMlKem1024, 32},
};
const MlKemAlg* ml_kem_alg(const std::string& alg) {
  for (const auto& a : kMlKemAlgs)
    if (alg == a.alg) return &a;
  return nullptr;
}

size_t ecdh_kw_len(const std::string& alg) {
  if (alg == "ECDH-ES+A128KW") return 16;
  if (alg == "ECDH-ES+A192KW") return 24;
  if (alg == "ECDH-ES+A256KW") return 32;
  return 0;
}

std::string public_json_of(const J& jwk) {
  J pub = J::obj();
  for (const char* name : {"kty", "crv", "x", "y", "n", "e", "pub"}) {
    const J* v = jwk.find(name);
    if (v && v->type == JType::String) pub.set(name, *v);
  }
  for (const char* name : {"kid", "use", "alg"}) {
    const J* v = jwk.find(name);
    if (v && v->type == JType::String) pub.set(name, *v);
  }
  if (!pub.find("use")) pub.set("use", J::str("enc"));
  return Stringify(pub);
}

std::unique_ptr<KeySet::Key> load_key(const J& jwk) {
  if (jwk.type != JType::Object) throw Error("an encryption key must be a JWK object");
  auto k = std::make_unique<KeySet::Key>();
  k->kid = text_of(jwk, "kid");
  k->kty = text_of(jwk, "kty");
  k->crv = text_of(jwk, "crv");
  k->alg = text_of(jwk, "alg");
  std::string use = text_of(jwk, "use");
  std::string name = k->kid.empty() ? std::string("an encryption key") : "the encryption key " + k->kid;
  if (!use.empty() && use != "enc") throw Error(name + " has use " + use + ", not enc");
  if (k->kty == "RSA") {
    const char* params[] = {OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_E, OSSL_PKEY_PARAM_RSA_D,
                            OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2, OSSL_PKEY_PARAM_RSA_EXPONENT1,
                            OSSL_PKEY_PARAM_RSA_EXPONENT2, OSSL_PKEY_PARAM_RSA_COEFFICIENT1};
    const char* members[] = {"n", "e", "d", "p", "q", "dp", "dq", "qi"};
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    std::vector<BIGNUM*> bns;
    bool ok = bld != nullptr;
    for (int i = 0; ok && i < 8; i++) {
      if (i >= 3 && text_of(jwk, members[i]).empty()) continue;
      Bytes raw = member(jwk, members[i]);
      BIGNUM* bn = BN_bin2bn(raw.data(), static_cast<int>(raw.size()), nullptr);
      cleanse(raw);
      bns.push_back(bn);
      ok = bn && OSSL_PARAM_BLD_push_BN(bld, params[i], bn) == 1;
    }
    OSSL_PARAM* p = ok ? OSSL_PARAM_BLD_to_param(bld) : nullptr;
    OSSL_PARAM_BLD_free(bld);
    for (BIGNUM* bn : bns) BN_clear_free(bn);
    Ctx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr));
    EVP_PKEY* key = nullptr;
    ok = p && ctx && EVP_PKEY_fromdata_init(ctx.get()) == 1 && EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_KEYPAIR, p) == 1;
    OSSL_PARAM_free(p);
    if (!ok) throw Error(name + " is not a readable RSA private key");
    k->key.reset(key);
    if (EVP_PKEY_get_bits(key) < 2048)
      throw Error(name + " is " + std::to_string(EVP_PKEY_get_bits(key)) + "-bit RSA; at least 2048 bits are required");
  } else if (k->kty == "EC") {
    const char* group = k->crv == "P-256" ? "P-256" : k->crv == "P-384" ? "P-384" : k->crv == "P-521" ? "P-521" : nullptr;
    if (!group) throw Error(name + " is on " + k->crv + "; ECDH-ES and HPKE take P-256, P-384 or P-521");
    Bytes d = member(jwk, "d");
    Bytes x = member(jwk, "x");
    Bytes y = member(jwk, "y");
    Bytes point = {0x04};
    append(point, x);
    append(point, y);
    BIGNUM* bn = BN_bin2bn(d.data(), static_cast<int>(d.size()), nullptr);
    cleanse(d);
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM* p = nullptr;
    if (bn && bld && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, group, 0) == 1 &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, bn) == 1 &&
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size()) == 1) {
      p = OSSL_PARAM_BLD_to_param(bld);
    }
    OSSL_PARAM_BLD_free(bld);
    BN_clear_free(bn);
    Ctx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    EVP_PKEY* key = nullptr;
    bool ok = p && ctx && EVP_PKEY_fromdata_init(ctx.get()) == 1 && EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_KEYPAIR, p) == 1;
    OSSL_PARAM_free(p);
    if (!ok) throw Error(name + " is not a readable EC private key");
    k->key.reset(key);
    Ctx check(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr));
    if (!check || EVP_PKEY_pairwise_check(check.get()) != 1) throw Error(name + ": x, y are not the public key of d");
  } else if (k->kty == "OKP") {
    int id = k->crv == "X25519" ? EVP_PKEY_X25519 : k->crv == "X448" ? EVP_PKEY_X448 : 0;
    if (!id) throw Error(name + " is an OKP key on " + k->crv + "; HPKE takes X25519 or X448");
    Bytes d = member(jwk, "d");
    EVP_PKEY* key = EVP_PKEY_new_raw_private_key(id, nullptr, d.data(), d.size());
    cleanse(d);
    if (!key) throw Error(name + " is not a readable " + k->crv + " private key");
    k->key.reset(key);
    if (!text_of(jwk, "x").empty() && b64url(raw_public(key)) != text_of(jwk, "x"))
      throw Error(name + ": x is not the public key of d");
  } else if (k->kty == "AKP") {
    if (k->alg.empty()) throw Error(name + " is an AKP key without alg");
    Bytes priv = member(jwk, "priv");
    if (const MlKemAlg* ml = ml_kem_alg(k->alg)) {
      k->key = ml_kem_from_seed(*ml->kem, priv);
      k->pub = raw_public(k->key.get());
    } else if (const Suite* suite = suite_of(k->alg, nullptr); suite && !classical(suite->kem)) {
      if (suite->kem == Kem::MlKem512 || suite->kem == Kem::MlKem768 || suite->kem == Kem::MlKem1024) {
        k->key = ml_kem_from_seed(*ml_kem_of(suite->kem), priv);
        k->pub = raw_public(k->key.get());
      } else {
        expand_hybrid(*k, suite->kem, priv);
        k->pub = raw_public(k->key.get());
        append(k->pub, k->trad_pub);
      }
    } else {
      throw Error(name + " has the AKP alg " + k->alg + ", which is not a JWE algorithm this library decrypts");
    }
    cleanse(priv);
    if (!text_of(jwk, "pub").empty() && b64url(k->pub) != text_of(jwk, "pub"))
      throw Error(name + ": pub is not the public key of priv");
  } else {
    throw Error(name + " has kty " + (k->kty.empty() ? std::string("(none)") : k->kty) + ", which cannot decrypt");
  }
  J full = jwk;
  if (k->kty == "AKP" && !full.find("pub")) full.set("pub", J::str(b64url(k->pub)));
  if (k->kty == "OKP" && !full.find("x")) full.set("x", J::str(b64url(raw_public(k->key.get()))));
  k->public_json = public_json_of(full);
  if (k->kty == "RSA" || k->kty == "EC") {
    // The members the key is, and nothing else (no alg, use or kid), for the
    // standard provider; each was read as canonical base64url above.
    std::string json = "{\"kty\":\"" + k->kty + "\"";
    if (k->kty == "EC") json += ",\"crv\":\"" + k->crv + "\"";
    for (const char* m : {"n", "e", "d", "p", "q", "dp", "dq", "qi", "x", "y"}) {
      std::string v = text_of(jwk, m);
      if (v.empty()) continue;
      Bytes check;
      if (!b64url_decode(v, check)) throw Error(name + ": " + m + " is not base64url");
      cleanse(check);
      json += ",\"" + std::string(m) + "\":\"" + v + "\"";
    }
    json += "}";
    k->private_json = std::move(json);
  }
  return k;
}

}  // namespace

KeySet::KeySet() = default;
KeySet::KeySet(KeySet&&) noexcept = default;
KeySet& KeySet::operator=(KeySet&&) noexcept = default;
KeySet::~KeySet() = default;

KeySet KeySet::FromJwks(const std::vector<J>& private_jwks) {
  jose_std::init();
  KeySet set;
  for (const J& jwk : private_jwks) set.keys_.push_back(load_key(jwk));
  return set;
}

bool KeySet::empty() const { return keys_.empty(); }
bool KeySet::Serves(const std::string& alg) const {
  for (const auto& k : keys_)
    if (fits(*k, alg)) return true;
  return false;
}
const std::vector<std::unique_ptr<KeySet::Key>>& KeySet::keys() const { return keys_; }

std::string KeySet::PublicJwks() const {
  std::string out = "{\"keys\":[";
  for (size_t i = 0; i < keys_.size(); i++) {
    if (i) out += ",";
    out += keys_[i]->public_json;
  }
  return out + "]}";
}

const std::vector<std::string>& algorithms() {
  static const std::vector<std::string> algs = [] {
    std::vector<std::string> out = {"RSA-OAEP-256",   "ECDH-ES",           "ECDH-ES+A128KW",     "ECDH-ES+A192KW",
                                    "ECDH-ES+A256KW", "ML-KEM-512",        "ML-KEM-768",         "ML-KEM-1024",
                                    "ML-KEM-512+A128KW", "ML-KEM-768+A192KW", "ML-KEM-1024+A256KW"};
    for (const auto& s : kSuites) out.push_back("HPKE-" + std::to_string(s.number));
    for (const auto& s : kSuites)
      if (s.number != 4 && s.number != 6) out.push_back("HPKE-" + std::to_string(s.number) + "-KE");
    return out;
  }();
  return algs;
}

std::vector<std::string> encryptions(bool allow_cbc) {
  std::vector<std::string> out;
  for (const auto& e : kEncs)
    if (!e.cbc || allow_cbc) out.push_back(e.name);
  return out;
}

bool is_post_quantum(const std::string& alg) {
  if (alg.rfind("ML-KEM-", 0) == 0) return true;
  const Suite* s = suite_of(alg, nullptr);
  return s && !classical(s->kem);
}

Decrypted Decrypt(const std::string& compact, const KeySet& keys, const Options& options) {
  // OpenSSL's caches are filled once, before the first decryption by either
  // provider (src/jose_std.cpp).
  jose_std::init();
  std::vector<std::string> parts;
  size_t start = 0;
  for (;;) {
    size_t dot = compact.find('.', start);
    parts.push_back(compact.substr(start, dot == std::string::npos ? std::string::npos : dot - start));
    if (dot == std::string::npos) break;
    start = dot + 1;
  }
  if (parts.size() != 5) throw Error("not a compact JWE (five parts)");
  Bytes header_raw;
  if (parts[0].empty() || !b64url_decode(parts[0], header_raw)) throw Error("the JWE protected header is not base64url");
  J header;
  try {
    header = Parse(std::string(header_raw.begin(), header_raw.end()));
  } catch (const std::exception&) {
    throw Error("the JWE protected header is not JSON");
  }
  if (header.type != JType::Object) throw Error("the JWE protected header is not a JSON object");
  if (json_names::has_duplicate(std::string(header_raw.begin(), header_raw.end())))
    throw Error("the JWE protected header names a member twice");
  Decrypted out;
  out.alg = text_of(header, "alg");
  out.enc = text_of(header, "enc");
  out.cty = text_of(header, "cty");
  const J* crit = header.find("crit");
  if (crit && crit->type != JType::Null) throw Error("the JWE has a crit header this library does not understand");
  if (header.find("zip")) throw Error("a compressed (zip) JWE is refused");
  bool known = false;
  for (const auto& a : algorithms())
    if (a == out.alg) known = true;
  if (!known) throw Error("the JWE alg " + (out.alg.empty() ? std::string("(none)") : out.alg) + " is not one this library decrypts");
  if (!options.required_alg.empty() && out.alg != options.required_alg)
    throw Error("the JWE alg is " + out.alg + ", and this client registered " + options.required_alg);
  bool ke = false;
  const Suite* suite = suite_of(out.alg, &ke);
  bool integrated = suite && !ke;
  const Enc* enc = nullptr;
  if (integrated) {
    if (header.find("enc")) throw Error("an Integrated HPKE JWE carries no enc");
  } else {
    enc = enc_named(out.enc);
    if (!enc) throw Error("the JWE enc " + (out.enc.empty() ? std::string("(none)") : out.enc) + " is not one this library decrypts");
    if (enc->cbc && !options.allow_cbc)
      throw Error("the JWE enc " + out.enc + " is CBC-HMAC, which this client refuses (allowCbcJwe is off)");
    if (!options.required_enc.empty() && out.enc != options.required_enc)
      throw Error("the JWE enc is " + out.enc + ", and this client registered " + options.required_enc);
  }
  Bytes encrypted_key, iv, ciphertext, tag;
  if (!b64url_decode(parts[1], encrypted_key) || !b64url_decode(parts[2], iv) || !b64url_decode(parts[3], ciphertext) ||
      !b64url_decode(parts[4], tag)) {
    throw Error(kDecryptFailed);
  }
  const std::string& aad = parts[0];
  Bytes aad_bytes(aad.begin(), aad.end());
  std::string kid = text_of(header, "kid");

  // The keys to try: the one the kid names if this set has it, else every key that fits.
  std::vector<const KeySet::Key*> candidates;
  bool kid_known = false;
  for (const auto& k : keys.keys())
    if (!kid.empty() && k->kid == kid && fits(*k, out.alg)) kid_known = true;
  for (const auto& k : keys.keys())
    if (fits(*k, out.alg) && (!kid_known || k->kid == kid)) candidates.push_back(k.get());
  if (candidates.empty()) throw Error("no encryption key of this client fits the JWE alg " + out.alg);

  for (const KeySet::Key* k : candidates) {
    Bytes cek;
    try {
      if (integrated) {
        if (!iv.empty() || !tag.empty()) throw Fail{};
        Bytes plain = hpke_open(*k, *suite, encrypted_key, Bytes(), aad_bytes, ciphertext);
        out.plaintext.assign(plain.begin(), plain.end());
        cleanse(plain);
        return out;
      }
      if (suite) {
        Bytes ek;
        if (!b64url_decode(text_of(header, "ek"), ek) || ek.empty()) throw Error("an HPKE-KE JWE needs the ek header");
        Bytes info;
        append(info, std::string("JOSE-HPKE rcpt"));
        info.push_back(0xFF);
        append(info, out.enc);
        info.push_back(0xFF);
        cek = hpke_open(*k, *suite, ek, info, Bytes(), encrypted_key);
      } else if (const MlKemAlg* ml = ml_kem_alg(out.alg)) {
        Bytes ek;
        if (!b64url_decode(text_of(header, "ek"), ek)) throw Error("an ML-KEM JWE needs the ek header");
        if (ek.size() != ml->kem->ct) throw Fail{};
        Bytes ss = kem_decap(k->key.get(), ek.data(), ek.size());
        std::string algorithm_id = ml->kek ? out.alg : out.enc;
        size_t len = ml->kek ? ml->kek : enc->cek;
        Bytes x;
        put_u32(x, static_cast<uint32_t>(algorithm_id.size()));
        append(x, algorithm_id);
        put_u32(x, static_cast<uint32_t>(len * 8));
        Bytes derived = kmac256(ss, x, len);
        cleanse(ss);
        if (ml->kek) {
          cek = aes_unwrap(derived, encrypted_key);
          cleanse(derived);
        } else {
          if (!encrypted_key.empty()) throw Fail{};
          cek = derived;
        }
      } else {
        // RSA-OAEP-256 and ECDH-ES(+A*KW): libjwt, the row's provider
        // (src/crypto_table.cpp). The checks of the header above, the key
        // choice and the epk shape below are this library's.
        if (!crypto::is_standard(crypto::Family::JweKey, out.alg) || !crypto::is_standard(crypto::Family::JweContent, out.enc) ||
            k->private_json.empty())
          throw Fail{};
        if (out.alg.rfind("ECDH-ES", 0) == 0) {
          const J* epk = header.find("epk");
          if (!epk || epk->type != JType::Object || text_of(*epk, "kty") != "EC" || text_of(*epk, "crv") != k->crv)
            throw Fail{};
          Bytes x, y;
          if (!b64url_decode(text_of(*epk, "x"), x) || !b64url_decode(text_of(*epk, "y"), y)) throw Fail{};
          size_t field = k->crv == "P-256" ? 32 : k->crv == "P-384" ? 48 : 66;
          if (x.size() != field || y.size() != field) throw Fail{};
          Bytes apu, apv;
          if (!b64url_decode(text_of(header, "apu"), apu) || !b64url_decode(text_of(header, "apv"), apv)) throw Fail{};
          if (!ecdh_kw_len(out.alg) && !encrypted_key.empty()) throw Fail{};
        }
        std::string plain;
        if (!jose_std::decrypt(compact, k->private_json, out.alg, out.enc, plain)) throw Fail{};
        out.plaintext = std::move(plain);
        return out;
      }
      Bytes plain = content_open(*enc, cek, iv, aad, ciphertext, tag);
      cleanse(cek);
      out.plaintext.assign(plain.begin(), plain.end());
      cleanse(plain);
      return out;
    } catch (const Fail&) {
      cleanse(cek);
      ERR_clear_error();
    }
  }
  throw Error(kDecryptFailed);
}

std::string GenerateKey(const std::string& alg, const std::string& kid) {
  bool known = false;
  for (const auto& a : algorithms())
    if (a == alg) known = true;
  if (!known) throw Error("no encryption key can be generated for " + alg);
  J jwk = J::obj();
  auto put = [&](const char* name, const Bytes& value) { jwk.set(name, J::str(b64url(value))); };
  auto bn = [&](EVP_PKEY* key, const char* param, const char* name, size_t pad) {
    BIGNUM* v = nullptr;
    if (EVP_PKEY_get_bn_param(key, param, &v) != 1) throw Error("key generation failed");
    Bytes out(pad ? pad : static_cast<size_t>(BN_num_bytes(v)));
    BN_bn2binpad(v, out.data(), static_cast<int>(out.size()));
    BN_clear_free(v);
    put(name, out);
    cleanse(out);
  };
  const Suite* suite = suite_of(alg, nullptr);
  const MlKemAlg* ml = ml_kem_alg(alg);
  if (alg == "RSA-OAEP-256") {
    EVP_PKEY* key = EVP_RSA_gen(3072);
    if (!key) throw Error("RSA key generation failed");
    Pkey hold(key);
    jwk.set("kty", J::str("RSA"));
    bn(key, OSSL_PKEY_PARAM_RSA_N, "n", 0);
    bn(key, OSSL_PKEY_PARAM_RSA_E, "e", 0);
    bn(key, OSSL_PKEY_PARAM_RSA_D, "d", 0);
    bn(key, OSSL_PKEY_PARAM_RSA_FACTOR1, "p", 0);
    bn(key, OSSL_PKEY_PARAM_RSA_FACTOR2, "q", 0);
    bn(key, OSSL_PKEY_PARAM_RSA_EXPONENT1, "dp", 0);
    bn(key, OSSL_PKEY_PARAM_RSA_EXPONENT2, "dq", 0);
    bn(key, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, "qi", 0);
  } else if (alg.rfind("ECDH-ES", 0) == 0 || (suite && (suite->kem == Kem::P256 || suite->kem == Kem::P384 || suite->kem == Kem::P521))) {
    const char* group = suite ? ec_group(suite->kem) : "P-256";
    size_t field = std::strcmp(group, "P-256") == 0 ? 32 : std::strcmp(group, "P-384") == 0 ? 48 : 66;
    EVP_PKEY* key = EVP_EC_gen(group);
    if (!key) throw Error("EC key generation failed");
    Pkey hold(key);
    Bytes point = ec_point(key);
    jwk.set("kty", J::str("EC"));
    jwk.set("crv", J::str(group));
    put("x", Bytes(point.begin() + 1, point.begin() + 1 + static_cast<long>(field)));
    put("y", Bytes(point.begin() + 1 + static_cast<long>(field), point.end()));
    bn(key, OSSL_PKEY_PARAM_PRIV_KEY, "d", field);
  } else if (suite && (suite->kem == Kem::X25519 || suite->kem == Kem::X448)) {
    bool x25519 = suite->kem == Kem::X25519;
    Ctx ctx(EVP_PKEY_CTX_new_id(x25519 ? EVP_PKEY_X25519 : EVP_PKEY_X448, nullptr));
    EVP_PKEY* key = nullptr;
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 || EVP_PKEY_keygen(ctx.get(), &key) != 1)
      throw Error("OKP key generation failed");
    Pkey hold(key);
    size_t len = 0;
    EVP_PKEY_get_raw_private_key(key, nullptr, &len);
    Bytes d(len);
    EVP_PKEY_get_raw_private_key(key, d.data(), &len);
    jwk.set("kty", J::str("OKP"));
    jwk.set("crv", J::str(x25519 ? "X25519" : "X448"));
    put("x", raw_public(key));
    put("d", d);
    cleanse(d);
  } else {
    // AKP: ML-KEM (64-octet seed) or a hybrid (32-octet seed).
    bool hybrid = suite && (suite->kem == Kem::XWing || suite->kem == Kem::MlKem768P256 || suite->kem == Kem::MlKem1024P384);
    Bytes seed(hybrid ? 32 : 64);
    if (RAND_bytes(seed.data(), static_cast<int>(seed.size())) != 1) throw Error("no randomness");
    KeySet::Key k;
    if (hybrid) {
      expand_hybrid(k, suite->kem, seed);
      k.pub = raw_public(k.key.get());
      append(k.pub, k.trad_pub);
    } else {
      k.key = ml_kem_from_seed(ml ? *ml->kem : *ml_kem_of(suite->kem), seed);
      k.pub = raw_public(k.key.get());
    }
    jwk.set("kty", J::str("AKP"));
    put("pub", k.pub);
    put("priv", seed);
    cleanse(seed);
  }
  jwk.set("use", J::str("enc"));
  jwk.set("alg", J::str(alg));
  if (!kid.empty()) jwk.set("kid", J::str(kid));
  return Stringify(jwk);
}

}  // namespace iya::jwe

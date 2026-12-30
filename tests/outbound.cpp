// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// What the library signs and decrypts for iya-sts:
// - every outbound JWE vector in tests/vectors/outbound/jwe (made by iya-sts's
//   encryption code) decrypts, and every wrong-key twin fails with the one error;
// - every signing algorithm signs a client assertion and a DPoP proof that a
//   verifier accepts, through the relying party against the stub provider;
// - JWE ID Tokens and UserInfo through the relying party;
// - the key defects (curve by OID, RSA minimum, X25519, Ed25519 assertions).
// With OUTBOUND_ARTIFACTS set to a directory, the assertions and proofs the
// relying party produced are written there in the input format of
// sig-interop-vectors/outbound/tools/sts-verify.mjs (iya-sts's own verifiers).

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <dirent.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "b64.hpp"
#include "crypto.hpp"
#include "iya/oidc.hpp"
#include "iya_oidc.h"
#include "json.hpp"
#include "jwe.hpp"
#include "sigalg.hpp"
#include "signer.hpp"
#include "stub.h"

#ifndef OUTBOUND_VECTORS_DIR
#error "OUTBOUND_VECTORS_DIR names tests/vectors/outbound"
#endif

namespace {

int failures = 0;

void check(bool ok, const std::string &what) {
  if (!ok) {
    failures++;
    std::cerr << "FAIL: " << what << "\n";
  }
}

std::string read_file(const std::string &path) {
  std::ifstream in(path, std::ios::binary);
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

struct JweVector {
  std::string file;
  iya::J body;
};

const std::vector<JweVector> &jwe_vectors() {
  static const std::vector<JweVector> all = [] {
    std::vector<JweVector> out;
    std::string dir = std::string(OUTBOUND_VECTORS_DIR) + "/jwe";
    DIR *d = opendir(dir.c_str());
    if (!d) return out;
    while (dirent *e = readdir(d)) {
      std::string name = e->d_name;
      if (name.size() < 6 || name.substr(name.size() - 5) != ".json") continue;
      out.push_back({name, iya::Parse(read_file(dir + "/" + name))});
    }
    closedir(d);
    return out;
  }();
  return all;
}

std::string text(const iya::J &obj, const char *name) {
  const iya::J *v = obj.find(name);
  return v && v->type == iya::JType::String ? v->s : std::string();
}

iya::jwe::Decrypted open_vector(const JweVector &v, bool allow_cbc) {
  iya::jwe::KeySet keys = iya::jwe::KeySet::FromJwks({*v.body.find("recipient_private_jwk")});
  iya::jwe::Options options;
  options.allow_cbc = allow_cbc;
  return iya::jwe::Decrypt(text(v.body, "jwe"), keys, options);
}

// "decrypts", or for CBC (which product mode opens only with crypto.allowCbcJwe)
// expect_by_mode: this library decrypts it with allowCbcJwe.
std::string expect_of(const iya::J &body) {
  std::string expect = text(body, "expect");
  if (expect.empty() && body.find("expect_by_mode")) return "decrypts";
  return expect;
}

std::set<std::string> passing_algs;
std::set<std::string> passing_encs;

void TestEveryJweVectorDecrypts() {
  int ran = 0;
  for (const auto &v : jwe_vectors()) {
    if (expect_of(v.body) != "decrypts") continue;
    ran++;
    try {
      auto got = open_vector(v, true);
      check(got.plaintext == text(v.body, "plaintext"), v.file + " decrypted to another plaintext");
      if (got.plaintext == text(v.body, "plaintext")) {
        passing_algs.insert(got.alg);
        if (!got.enc.empty()) passing_encs.insert(got.enc);
      }
    } catch (const std::exception &e) {
      check(false, v.file + " should decrypt: " + e.what());
    }
  }
  check(ran >= 66, "fewer than 66 valid JWE vectors were found: " + std::to_string(ran));
}

void TestEveryWrongKeyVectorFailsWithTheOneError() {
  int ran = 0;
  for (const auto &v : jwe_vectors()) {
    if (expect_of(v.body) != "fails") continue;
    ran++;
    try {
      open_vector(v, true);
      check(false, v.file + " decrypted with the wrong key");
    } catch (const iya::jwe::Error &e) {
      check(std::string(e.what()) == iya::jwe::kDecryptFailed, v.file + " failed with " + e.what());
    }
  }
  check(ran > 0, "no wrong-key JWE vectors were found");
}

// The nested vector: an ML-DSA-65 ID Token inside an X-Wing JWE.
void TestNestedVectorInnerJwsVerifies() {
  int ran = 0;
  for (const auto &v : jwe_vectors()) {
    if (v.file.find("nested") == std::string::npos || expect_of(v.body) != "decrypts") continue;
    ran++;
    auto got = open_vector(v, false);
    check(got.cty == "JWT", v.file + " cty");
    std::string inner = got.plaintext;
    size_t last = inner.rfind('.');
    std::string jwks = "{\"keys\":[" + iya::Stringify(*v.body.find("as_signing_jwk")) + "]}";
    try {
      std::string payload = iya::VerifyCompactJWSPayload(inner, jwks);
      check(payload.find("outbound-client") != std::string::npos, v.file + " inner payload");
    } catch (const std::exception &e) {
      check(false, v.file + " inner JWS: " + e.what());
    }
    std::string altered = inner.substr(0, last + 1) + (inner[last + 1] == 'A' ? "B" : "A") + inner.substr(last + 2);
    try {
      iya::VerifyCompactJWSPayload(altered, jwks);
      check(false, v.file + " an altered inner signature verified");
    } catch (const iya::OidcError &) {
    }
  }
  check(ran > 0, "no nested JWE vector was found");
}

void TestCbcNeedsTheOptIn() {
  int ran = 0;
  for (const auto &v : jwe_vectors()) {
    std::string enc = text(v.body, "enc");
    if (enc.find("CBC") == std::string::npos || expect_of(v.body) != "decrypts") continue;
    ran++;
    try {
      open_vector(v, false);
      check(false, v.file + " decrypted without allowCbcJwe");
    } catch (const iya::jwe::Error &e) {
      check(std::string(e.what()).find("allowCbcJwe") != std::string::npos, v.file + ": " + e.what());
    }
  }
  check(ran > 0, "no CBC vector was found");
}

// A JWE whose header asks for compression, or names an enc for Integrated HPKE, is refused.
void TestZipAndMalformedHeadersAreRefused() {
  for (const auto &v : jwe_vectors()) {
    if (v.file != "RSA-OAEP-256__A256GCM.json") continue;
    std::string jwe = text(v.body, "jwe");
    std::string rest = jwe.substr(jwe.find('.'));
    std::string zip = iya::B64URLEncode(std::string("{\"alg\":\"RSA-OAEP-256\",\"enc\":\"A256GCM\",\"zip\":\"DEF\"}"));
    iya::jwe::KeySet keys = iya::jwe::KeySet::FromJwks({*v.body.find("recipient_private_jwk")});
    try {
      iya::jwe::Decrypt(zip + rest, keys, {});
      check(false, "a zip JWE was opened");
    } catch (const iya::jwe::Error &e) {
      check(std::string(e.what()).find("zip") != std::string::npos, e.what());
    }
    std::string rsa15 = iya::B64URLEncode(std::string("{\"alg\":\"RSA1_5\",\"enc\":\"A256GCM\"}"));
    try {
      iya::jwe::Decrypt(rsa15 + rest, keys, {});
      check(false, "RSA1_5 was opened");
    } catch (const iya::jwe::Error &) {
    }
    // The header is the AAD: a header changed by one member fails with the one error.
    std::string other = iya::B64URLEncode(std::string("{\"alg\":\"RSA-OAEP-256\",\"enc\":\"A256GCM\",\"kid\":\"x\"}"));
    try {
      iya::jwe::Decrypt(other + rest, keys, {});
      check(false, "an altered header was opened");
    } catch (const iya::jwe::Error &e) {
      check(std::string(e.what()) == iya::jwe::kDecryptFailed, e.what());
    }
  }
}

// Guard: every alg and enc this library decrypts has a vector that decrypted.
void TestEveryDecryptedAlgorithmHasAPassingVector() {
  if (passing_algs.empty()) TestEveryJweVectorDecrypts();
  for (const auto &alg : iya::jwe::algorithms()) check(passing_algs.count(alg) == 1, "no passing JWE vector for " + alg);
  for (const auto &enc : iya::jwe::encryptions(true)) check(passing_encs.count(enc) == 1, "no passing JWE vector for enc " + enc);
}

// Every generated encryption key reads back, and its public JWK carries no private member.
void TestGeneratedEncryptionKeysRoundTrip() {
  for (const auto &alg : iya::EncryptionAlgorithms()) {
    try {
      std::string jwk = iya::GenerateEncryptionKey(alg, "k-" + alg);
      auto keys = iya::jwe::KeySet::FromJwks({iya::Parse(jwk)});
      check(keys.Serves(alg), alg + ": the generated key does not serve its alg");
      std::string pub = keys.PublicJwks();
      check(pub.find("\"d\"") == std::string::npos && pub.find("\"priv\"") == std::string::npos &&
                pub.find("\"p\"") == std::string::npos,
            alg + ": the public JWKS has a private member");
      check(pub.find("\"use\":\"enc\"") != std::string::npos, alg + ": use enc");
    } catch (const std::exception &e) {
      check(false, alg + ": " + e.what());
    }
  }
}

iya::sigalg::Jwk jwk_of(const std::string &json) { return iya::SigalgJwk(iya::Parse(json)); }

std::set<std::string> signed_ok;

// Every algorithm offered signs, through a private JWK read back, and verifies.
void TestEveryOfferedAlgorithmSignsAndVerifies() {
  std::vector<std::pair<std::string, std::string>> cases;
  for (const auto &alg : iya::SigningAlgorithms()) cases.push_back({alg, alg});
  cases.push_back({"EdDSA", "Ed448"});
  for (const auto &c : cases) {
    try {
      // A JWS signing input: {"alg":"<alg>"} and {"sub":"x"}.
      std::string header = "{\"alg\":\"" + c.first + "\"}";
      const std::string input = iya::B64URLEncode(header) + ".eyJzdWIiOiJ4In0";
      iya::sigalg::Signer made = iya::sigalg::Signer::Generate(c.second);
      std::string kid;
      iya::sigalg::Signer signer = iya::LoadSigner(made.private_jwk_json("kid-1"), "the key", &kid);
      check(kid == "kid-1", c.second + " kid");
      check(signer.can_sign(c.first), c.second + " cannot sign " + c.first);
      auto sig = signer.sign(c.first, input.data(), input.size());
      bool ok = iya::sigalg::verify_jws(c.first, jwk_of(signer.public_jwk_json()), input, sig.data(), sig.size());
      check(ok, c.second + " signature does not verify");
      std::string altered = input + "x";
      check(!iya::sigalg::verify_jws(c.first, jwk_of(signer.public_jwk_json()), altered, sig.data(), sig.size()),
            c.second + " verified altered input");
      check(signer.thumbprint() == made.thumbprint(), c.second + " thumbprint changed through the JWK");
      if (ok) signed_ok.insert(c.first);
    } catch (const std::exception &e) {
      check(false, c.second + ": " + e.what());
    }
  }
  for (const auto &alg : iya::SigningAlgorithms()) check(signed_ok.count(alg) == 1, "no passing sign+verify for " + alg);
}

std::string pem_of(EVP_PKEY *key) {
  BIO *bio = BIO_new(BIO_s_mem());
  PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr);
  char *data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  std::string out(data, static_cast<size_t>(len));
  BIO_free(bio);
  return out;
}

EVP_PKEY *keygen(const char *type, const char *group = nullptr) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, type, nullptr);
  EVP_PKEY *key = nullptr;
  EVP_PKEY_keygen_init(ctx);
  if (group) {
    OSSL_PARAM params[2] = {OSSL_PARAM_construct_utf8_string("group", const_cast<char *>(group), 0),
                            OSSL_PARAM_construct_end()};
    EVP_PKEY_CTX_set_params(ctx, params);
  }
  EVP_PKEY_keygen(ctx, &key);
  EVP_PKEY_CTX_free(ctx);
  return key;
}

// A 1024-bit RSA key read from a fixture (tests/vectors/outbound/rsa-1024-test-key.pem),
// so the tests that check it is refused make no weak key.
EVP_PKEY *small_rsa() {
  std::string pem = read_file(std::string(OUTBOUND_VECTORS_DIR) + "/rsa-1024-test-key.pem");
  BIO *bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
  EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  return key;
}

std::string refusal(const std::string &pem) {
  try {
    iya::LoadSigner(pem, "the private key");
    return "";
  } catch (const iya::OidcError &e) {
    return e.what();
  }
}

// PKCS#8 for ML-DSA and SLH-DSA; the curve by its OID; X25519 and short RSA refused.
void TestPemKeysAreClassifiedByWhatTheyAre() {
  for (const char *name : {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s"}) {
    EVP_PKEY *key = keygen(name);
    std::string pem = pem_of(key);
    EVP_PKEY_free(key);
    try {
      auto signer = iya::LoadSigner(pem, "the key");
      check(signer.default_algorithm() == name, std::string(name) + " PKCS#8 signs " + signer.default_algorithm());
    } catch (const std::exception &e) {
      check(false, std::string(name) + " PKCS#8: " + e.what());
    }
  }
  EVP_PKEY *k1 = keygen("EC", "secp256k1");
  auto k1_signer = iya::LoadSigner(pem_of(k1), "the key");
  EVP_PKEY_free(k1);
  check(k1_signer.algorithms() == std::vector<std::string>{"ES256K"}, "secp256k1 must sign ES256K only");
  check(!k1_signer.can_sign("ES256"), "a secp256k1 key must not sign ES256");
  EVP_PKEY *bp = keygen("EC", "brainpoolP256r1");
  std::string why = refusal(pem_of(bp));
  EVP_PKEY_free(bp);
  check(why.find("brainpoolP256r1") != std::string::npos, "brainpoolP256r1 must be refused by name: " + why);
  EVP_PKEY *x = keygen("X25519");
  why = refusal(pem_of(x));
  EVP_PKEY_free(x);
  check(why.find("key-agreement") != std::string::npos, "X25519 must be refused as a signing key: " + why);
  EVP_PKEY *x448 = keygen("X448");
  why = refusal(pem_of(x448));
  EVP_PKEY_free(x448);
  check(why.find("key-agreement") != std::string::npos, "X448 must be refused as a signing key: " + why);
  EVP_PKEY *small = small_rsa();
  why = refusal(pem_of(small));
  EVP_PKEY_free(small);
  check(why.find("2048") != std::string::npos, "a 1024-bit RSA key must be refused: " + why);
  try {
    iya::sigalg::PrivateJwk jwk;
    jwk.kty = "OKP";
    jwk.crv = "X25519";
    jwk.d = "AAAA";
    iya::sigalg::Signer::FromJwk(jwk);
    check(false, "an X25519 JWK loaded as a signing key");
  } catch (const iya::sigalg::KeyError &) {
  }
}

// --- the relying party against the stub provider ---------------------------

std::string pct_decode(const std::string &in) {
  std::string out;
  for (size_t i = 0; i < in.size(); i++) {
    if (in[i] == '%' && i + 2 < in.size()) {
      out.push_back(static_cast<char>(std::strtol(in.substr(i + 1, 2).c_str(), nullptr, 16)));
      i += 2;
    } else {
      out.push_back(in[i] == '+' ? ' ' : in[i]);
    }
  }
  return out;
}

iya::Login sign_in(iya::RelyingParty &rp) {
  iya::Transaction txn = rp.Authorize();
  int status = 0;
  char location[8192] = {0};
  if (iya_test_manual(txn.url.c_str(), &status, location, sizeof location) != 0 || !location[0])
    throw std::runtime_error("the stub did not redirect");
  std::map<std::string, std::string> query;
  std::string loc = location;
  std::string q = loc.substr(loc.find('?') + 1);
  size_t start = 0;
  while (start < q.size()) {
    size_t amp = q.find('&', start);
    std::string pair = q.substr(start, amp == std::string::npos ? std::string::npos : amp - start);
    size_t eq = pair.find('=');
    query[pct_decode(pair.substr(0, eq))] = eq == std::string::npos ? "" : pct_decode(pair.substr(eq + 1));
    if (amp == std::string::npos) break;
    start = amp + 1;
  }
  return rp.Complete(query, txn);
}

std::string json_array(const std::vector<std::string> &list) {
  iya::J arr = iya::J::arr();
  for (const auto &s : list) arr.a.push_back(iya::J::str(s));
  return iya::Stringify(arr);
}

std::string config_with(iya_test_provider *stub, const iya::J &overrides) {
  char *raw = iya_test_provider_config(stub, iya::Stringify(overrides).c_str());
  std::string out = raw;
  iya_oidc_string_free(raw);
  return out;
}

std::string artifacts_dir() {
  const char *dir = std::getenv("OUTBOUND_ARTIFACTS");
  return dir && *dir ? dir : "";
}

void write_artifact(const std::string &name, const iya::J &doc) {
  std::string dir = artifacts_dir();
  if (dir.empty()) return;
  std::ofstream out(dir + "/" + name + ".json");
  out << iya::Stringify(doc);
}

// iya-sts accepts ES256K in product mode only where the realm lists it
// (keys.signingAlgorithms / keys.acceptedSigningAlgorithms); everything else always.
void set_expect(iya::J &doc, const std::string &alg) {
  if (alg != "ES256K") {
    doc.set("expect", iya::J::str("accepted"));
    return;
  }
  iya::J by = iya::J::obj();
  by.set("development", iya::J::str("accepted"));
  by.set("product", iya::J::str("refused"));
  doc.set("expect_by_mode", by);
}

long long iat_of(const std::string &jws) {
  size_t a = jws.find('.');
  size_t b = jws.find('.', a + 1);
  auto raw = iya::B64URLDecode(jws.substr(a + 1, b - a - 1), "payload");
  iya::J claims = iya::Parse(std::string(raw.begin(), raw.end()));
  return claims.find("iat") ? claims.find("iat")->i : 0;
}

iya::J header_of(const std::string &jws) {
  auto raw = iya::B64URLDecode(jws.substr(0, jws.find('.')), "header");
  return iya::Parse(std::string(raw.begin(), raw.end()));
}

// For each signing algorithm: a private_key_jwt client assertion and a DPoP proof
// made by the relying party on a client-credentials request, both accepted by the
// stub's verifier (any algorithm, through the registered or header key).
void TestTheRelyingPartySignsWithEveryAlgorithm() {
  iya_test_provider *stub = iya_test_provider_start();
  std::string url = iya_test_provider_url(stub);
  std::vector<std::string> algs = iya::SigningAlgorithms();
  iya_test_provider_set_dpop_algs(stub, json_array(algs).c_str());
  iya_test_provider_set_assertion_algs(stub, json_array(algs).c_str());
  std::vector<std::pair<std::string, std::string>> cases;
  for (const auto &alg : algs) cases.push_back({alg, alg});
  cases.push_back({"EdDSA", "Ed448"});
  for (const auto &c : cases) {
    const std::string &alg = c.first;
    const std::string label = c.second == "Ed448" ? "EdDSA-ed448" : alg == "EdDSA" ? "EdDSA-ed25519" : alg;
    try {
      iya::sigalg::Signer client = iya::sigalg::Signer::Generate(c.second);
      std::string kid = "client-" + label;
      std::string pub = client.public_jwk_json("", kid, "sig");
      iya_test_provider_set_client_jwks(stub, ("{\"keys\":[" + pub + "]}").c_str());
      iya::J over = iya::J::obj();
      over.set("tokenEndpointAuthMethod", iya::J::str("private_key_jwt"));
      over.set("clientSecret", iya::J());
      over.set("privateKeyAlg", iya::J::str(alg));
      over.set("dpopAlg", iya::J::str(alg));
      over.set("privateKey", iya::J::str(client.private_jwk_json(kid)));
      over.set("dpop", iya::J::str(c.second == "Ed448" ? "never" : "always"));
      if (c.second != "Ed448") over.set("dpopKey", iya::J::str(iya::sigalg::Signer::Generate(c.second).private_jwk_json()));
      auto rp = iya::RelyingParty::Create(config_with(stub, over));
      iya::Access token = rp->ClientCredentials("ssf.manage");
      check(!token.access_token.empty(), label + ": no access token");
      std::string assertion = iya_test_provider_note(stub, "token.assertion");
      check(std::string(iya_test_provider_note(stub, "token.assertion.alg")) == alg, label + ": assertion alg");
      check(std::string(iya_test_provider_note(stub, "token.assertion.kid")) == kid, label + ": assertion kid");
      iya::J ca = iya::J::obj();
      ca.set("kind", iya::J::str("client_assertion"));
      ca.set("alg", iya::J::str(alg));
      ca.set("description", iya::J::str("oidc-caep-risc-c private_key_jwt client assertion, " + label));
      ca.set("now", iya::J::integer(iat_of(assertion)));
      ca.set("method", iya::J::str("private_key_jwt"));
      ca.set("client_id", iya::J::str(rp->client_id()));
      ca.set("client_jwks", iya::Parse("{\"keys\":[" + pub + "]}"));
      iya::J auds = iya::J::arr();
      auds.a.push_back(iya::J::str(url));
      auds.a.push_back(iya::J::str(url + "/token"));
      ca.set("audiences", auds);
      ca.set("assertion", iya::J::str(assertion));
      set_expect(ca, alg);
      write_artifact("client-assertion--" + label, ca);
      if (c.second == "Ed448") continue;
      check(rp->dpop(), label + ": DPoP is off");
      check(std::string(iya_test_provider_note(stub, "token.client_credentials.proof")) == "valid",
            label + ": the DPoP proof was not accepted: " + iya_test_provider_note(stub, "token.client_credentials.proof"));
      std::string proof = iya_test_provider_note(stub, "proof.raw");
      check(std::string(iya_test_provider_note(stub, "proof.alg")) == alg, label + ": proof alg");
      check(header_of(proof).find("jwk")->find("priv") == nullptr, label + ": the proof's jwk carries priv");
      iya::J dp = iya::J::obj();
      dp.set("kind", iya::J::str("dpop"));
      dp.set("alg", iya::J::str(alg));
      dp.set("description", iya::J::str("oidc-caep-risc-c DPoP proof, " + label));
      dp.set("now", iya::J::integer(iat_of(proof)));
      dp.set("htm", iya::J::str("POST"));
      dp.set("htu", iya::J::str(url + "/token"));
      dp.set("proof", iya::J::str(proof));
      set_expect(dp, alg);
      write_artifact("dpop--" + label, dp);
    } catch (const std::exception &e) {
      check(false, label + ": " + e.what());
    }
  }
  iya_test_provider_free(stub);
}

std::string create_error(iya_test_provider *stub, const iya::J &over) {
  try {
    iya::RelyingParty::Create(config_with(stub, over));
    return "";
  } catch (const iya::OidcError &e) {
    return e.code + ": " + e.what();
  }
}

// The alg option is checked against the key and against what the provider advertises.
void TestTheAlgorithmOptionsAreChecked() {
  iya_test_provider *stub = iya_test_provider_start();
  iya::sigalg::Signer ec = iya::sigalg::Signer::Generate("ES256");
  iya::J over = iya::J::obj();
  over.set("tokenEndpointAuthMethod", iya::J::str("private_key_jwt"));
  over.set("clientSecret", iya::J());
  over.set("privateKey", iya::J::str(ec.private_jwk_json()));
  over.set("privateKeyAlg", iya::J::str("RS256"));
  std::string why = create_error(stub, over);
  check(why.find("does not fit the private key") != std::string::npos, "RS256 with an EC key: " + why);
  over.set("privateKeyAlg", iya::J::str("HS256"));
  why = create_error(stub, over);
  check(why.find("does not fit") != std::string::npos, "HS256 for private_key_jwt: " + why);
  over.set("privateKeyAlg", iya::J());
  iya_test_provider_set_assertion_algs(stub, "[\"RS256\",\"ML-DSA-65\"]");
  why = create_error(stub, over);
  check(why.find("discovery") == 0 && why.find("token_endpoint_auth_signing_alg_values_supported") != std::string::npos,
        "an unadvertised assertion alg: " + why);
  iya_test_provider_set_assertion_algs(stub, nullptr);
  // DPoP: Ed448 is refused until iya-sts#2708; dpopAlg must fit the key and be advertised.
  over = iya::J::obj();
  over.set("dpop", iya::J::str("always"));
  over.set("dpopKey", iya::J::str(iya::sigalg::Signer::Generate("Ed448").private_jwk_json()));
  iya_test_provider_set_dpop_algs(stub, "[\"EdDSA\",\"ES256\"]");
  why = create_error(stub, over);
  check(why.find("iya-sts#2708") != std::string::npos, "an Ed448 DPoP key: " + why);
  over.set("dpopKey", iya::J::str(ec.private_jwk_json()));
  over.set("dpopAlg", iya::J::str("ML-DSA-65"));
  why = create_error(stub, over);
  check(why.find("does not fit the DPoP key") != std::string::npos, "dpopAlg against the key: " + why);
  over.set("dpopKey", iya::J());
  why = create_error(stub, over);
  check(why.find("does not advertise ML-DSA-65") != std::string::npos, "dpopAlg not advertised: " + why);
  // auto with an unadvertised algorithm sends no proof.
  over.set("dpop", iya::J::str("auto"));
  auto rp = iya::RelyingParty::Create(config_with(stub, over));
  check(!rp->dpop(), "dpop auto with an unadvertised dpopAlg");
  iya_test_provider_free(stub);
}

// The defect: privateKeyAlg EdDSA with an Ed25519 key loaded and then every token
// request failed. Now the assertion is signed and accepted.
void TestAnEd25519ClientAssertionIsSigned() {
  iya_test_provider *stub = iya_test_provider_start();
  EVP_PKEY *key = keygen("ED25519");
  std::string pem = pem_of(key);
  EVP_PKEY_free(key);
  std::string pub = iya::PublicSigningJwk(pem, "ed");
  iya_test_provider_set_client_jwks(stub, ("{\"keys\":[" + pub + "]}").c_str());
  iya::J over = iya::J::obj();
  over.set("tokenEndpointAuthMethod", iya::J::str("private_key_jwt"));
  over.set("clientSecret", iya::J());
  over.set("privateKey", iya::J::str(pem));
  over.set("privateKeyAlg", iya::J::str("EdDSA"));
  over.set("privateKeyKid", iya::J::str("ed"));
  try {
    auto rp = iya::RelyingParty::Create(config_with(stub, over));
    iya::Login login = sign_in(*rp);
    check(login.subject == "user-1", "Ed25519 private_key_jwt sign-in");
    check(std::string(iya_test_provider_note(stub, "token.assertion.alg")) == "EdDSA", "assertion alg EdDSA");
    std::string jwks = rp->ClientJwks();
    check(jwks.find("\"kid\":\"ed\"") != std::string::npos && jwks.find("\"d\"") == std::string::npos, jwks);
  } catch (const std::exception &e) {
    check(false, std::string("Ed25519 client assertion: ") + e.what());
  }
  iya_test_provider_free(stub);
}

// JWE ID Tokens and UserInfo through the relying party, for an RSA and an ML-KEM key.
void TestEncryptedIdTokenAndUserInfo() {
  for (const char *alg : {"ML-KEM-768", "RSA-OAEP-256"}) {
    iya_test_provider *stub = iya_test_provider_start();
    std::string priv = iya::GenerateEncryptionKey(alg, std::string("enc-") + alg);
    std::string other = iya::GenerateEncryptionKey("HPKE-10-KE", "enc-xwing");
    iya::J keys = iya::J::arr();
    keys.a.push_back(iya::Parse(other));
    keys.a.push_back(iya::Parse(priv));
    iya::J pub = iya::Parse(iya::jwe::KeySet::FromJwks({iya::Parse(priv)}).PublicJwks()).find("keys")->a[0];
    iya_test_provider_set_encryption(stub, alg, alg, iya::Stringify(pub).c_str(), 0);
    iya::J over = iya::J::obj();
    over.set("encryptionKeys", keys);
    over.set("idTokenEncryptedResponseAlg", iya::J::str(alg));
    over.set("userinfoEncryptedResponseAlg", iya::J::str(alg));
    try {
      auto rp = iya::RelyingParty::Create(config_with(stub, over));
      iya::Login login = sign_in(*rp);
      check(login.subject == "user-1", std::string(alg) + ": encrypted ID token sign-in");
      check(std::count(login.id_token.begin(), login.id_token.end(), '.') == 2,
            std::string(alg) + ": the kept id_token is the inner signed token");
      check(rp->UserInfoSubject(login.access_token, login.subject) == "user-1", std::string(alg) + ": UserInfo");
      std::string jwks = rp->ClientJwks();
      check(jwks.find("enc-xwing") != std::string::npos && jwks.find("\"priv\"") == std::string::npos, jwks);
      // An unsigned inner token is refused.
      iya_test_provider_set_encryption(stub, alg, "", iya::Stringify(pub).c_str(), 1);
      try {
        sign_in(*rp);
        check(false, std::string(alg) + ": an encrypted, unsigned ID token was accepted");
      } catch (const iya::OidcError &e) {
        check(std::string(e.what()).find("not signed") != std::string::npos, e.what());
      }
      // Registered for encryption, and the provider sends a plain token: refused.
      iya_test_provider_set_encryption(stub, "", "", nullptr, 0);
      try {
        sign_in(*rp);
        check(false, std::string(alg) + ": a plain ID token was accepted though encryption is registered");
      } catch (const iya::OidcError &e) {
        check(std::string(e.what()).find("not encrypted") != std::string::npos, e.what());
      }
    } catch (const std::exception &e) {
      check(false, std::string(alg) + ": " + e.what());
    }
    iya_test_provider_free(stub);
  }
  // Without encryptionKeys a JWE ID token is refused, not passed on.
  iya_test_provider *stub = iya_test_provider_start();
  std::string priv = iya::GenerateEncryptionKey("ML-KEM-768", "k");
  iya::J pub = iya::Parse(iya::jwe::KeySet::FromJwks({iya::Parse(priv)}).PublicJwks()).find("keys")->a[0];
  iya_test_provider_set_encryption(stub, "ML-KEM-768", "", iya::Stringify(pub).c_str(), 0);
  try {
    auto rp = iya::RelyingParty::Create(config_with(stub, iya::J::obj()));
    sign_in(*rp);
    check(false, "a JWE ID token was accepted with no encryptionKeys");
  } catch (const iya::OidcError &e) {
    check(std::string(e.what()).find("encryptionKeys") != std::string::npos, e.what());
  }
  iya_test_provider_free(stub);
}

void TestEncryptionOptionsAreChecked() {
  iya_test_provider *stub = iya_test_provider_start();
  iya::J keys = iya::J::arr();
  keys.a.push_back(iya::Parse(iya::GenerateEncryptionKey("ML-KEM-768", "k")));
  iya::J over = iya::J::obj();
  over.set("encryptionKeys", keys);
  over.set("idTokenEncryptedResponseAlg", iya::J::str("ML-KEM-1024"));
  check(create_error(stub, over).find("no key in encryptionKeys fits") != std::string::npos, "a pin with no key");
  over.set("idTokenEncryptedResponseAlg", iya::J::str("ML-KEM-768"));
  over.set("idTokenEncryptedResponseEnc", iya::J::str("A128CBC-HS256"));
  check(create_error(stub, over).find("allowCbcJwe") != std::string::npos, "CBC without the opt-in");
  over.set("allowCbcJwe", iya::J::boolean(true));
  check(create_error(stub, over).empty(), "CBC with the opt-in: " + create_error(stub, over));
  over.set("idTokenEncryptedResponseAlg", iya::J::str("RSA1_5"));
  check(create_error(stub, over).find("not a JWE algorithm") != std::string::npos, "RSA1_5");
  iya::J small = iya::J::arr();
  EVP_PKEY *rsa = small_rsa();
  BIGNUM *n = nullptr;
  BIGNUM *e = nullptr;
  BIGNUM *d = nullptr;
  EVP_PKEY_get_bn_param(rsa, "n", &n);
  EVP_PKEY_get_bn_param(rsa, "e", &e);
  EVP_PKEY_get_bn_param(rsa, "d", &d);
  auto b64 = [](BIGNUM *bn) {
    std::vector<unsigned char> raw(static_cast<size_t>(BN_num_bytes(bn)));
    BN_bn2bin(bn, raw.data());
    return iya::B64URLEncode(raw.data(), raw.size());
  };
  iya::J weak = iya::J::obj();
  weak.set("kty", iya::J::str("RSA"));
  weak.set("n", iya::J::str(b64(n)));
  weak.set("e", iya::J::str(b64(e)));
  weak.set("d", iya::J::str(b64(d)));
  BN_free(n);
  BN_free(e);
  BN_free(d);
  EVP_PKEY_free(rsa);
  small.a.push_back(weak);
  iya::J over2 = iya::J::obj();
  over2.set("encryptionKeys", small);
  check(create_error(stub, over2).find("2048") != std::string::npos, "a 1024-bit RSA decryption key");
  iya_test_provider_free(stub);
}

const std::map<std::string, std::function<void()>> kTests = {
    {"TestEveryJweVectorDecrypts", TestEveryJweVectorDecrypts},
    {"TestEveryWrongKeyVectorFailsWithTheOneError", TestEveryWrongKeyVectorFailsWithTheOneError},
    {"TestNestedVectorInnerJwsVerifies", TestNestedVectorInnerJwsVerifies},
    {"TestCbcNeedsTheOptIn", TestCbcNeedsTheOptIn},
    {"TestZipAndMalformedHeadersAreRefused", TestZipAndMalformedHeadersAreRefused},
    {"TestEveryDecryptedAlgorithmHasAPassingVector", TestEveryDecryptedAlgorithmHasAPassingVector},
    {"TestGeneratedEncryptionKeysRoundTrip", TestGeneratedEncryptionKeysRoundTrip},
    {"TestEveryOfferedAlgorithmSignsAndVerifies", TestEveryOfferedAlgorithmSignsAndVerifies},
    {"TestPemKeysAreClassifiedByWhatTheyAre", TestPemKeysAreClassifiedByWhatTheyAre},
    {"TestTheRelyingPartySignsWithEveryAlgorithm", TestTheRelyingPartySignsWithEveryAlgorithm},
    {"TestTheAlgorithmOptionsAreChecked", TestTheAlgorithmOptionsAreChecked},
    {"TestAnEd25519ClientAssertionIsSigned", TestAnEd25519ClientAssertionIsSigned},
    {"TestEncryptedIdTokenAndUserInfo", TestEncryptedIdTokenAndUserInfo},
    {"TestEncryptionOptionsAreChecked", TestEncryptionOptionsAreChecked},
};

}  // namespace

int main(int argc, char **argv) {
  if (argc != 2 || !kTests.count(argv[1])) {
    std::cerr << "usage: oidc_outbound <test>\n";
    for (const auto &kv : kTests) std::cerr << "  " << kv.first << "\n";
    return 2;
  }
  kTests.at(argv[1])();
  if (failures) return 1;
  std::cout << "ok " << argv[1] << "\n";
  return 0;
}

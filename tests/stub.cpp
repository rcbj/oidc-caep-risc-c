// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "stub.h"

#include "iya/oidc.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <chrono>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "b64.hpp"
#include "crypto.hpp"
#include "jwe_seal.hpp"
#include "sigalg.hpp"
#include "http.hpp"
#include "json.hpp"
#include "util.hpp"

namespace {

const char *kClient = "oidc-caep-risc-c-demo";
const char *kSecret = "test-secret";
const char *kScopes = "openid profile email offline_access ssf.read ssf.manage";

std::string DupString(const std::string &s) { return s; }

char *DupC(const std::string &s) {
  char *out = new char[s.size() + 1];
  std::memcpy(out, s.data(), s.size());
  out[s.size()] = '\0';
  return out;
}

std::string Lower(std::string s) {
  for (char &c : s) {
    unsigned char u = static_cast<unsigned char>(c);
    if (u >= 'A' && u <= 'Z') c = static_cast<char>(u - 'A' + 'a');
  }
  return s;
}

std::string PctDecode(const std::string &in) {
  std::string out;
  for (size_t i = 0; i < in.size(); i++) {
    if (in[i] == '+') {
      out.push_back(' ');
      continue;
    }
    if (in[i] == '%' && i + 2 < in.size() && std::isxdigit(static_cast<unsigned char>(in[i + 1])) &&
        std::isxdigit(static_cast<unsigned char>(in[i + 2]))) {
      int v = 0;
      std::sscanf(in.c_str() + i + 1, "%2x", &v);
      out.push_back(static_cast<char>(v));
      i += 2;
      continue;
    }
    out.push_back(in[i]);
  }
  return out;
}

std::map<std::string, std::string> Form(const std::string &body) {
  std::map<std::string, std::string> out;
  size_t i = 0;
  while (i < body.size()) {
    auto amp = body.find('&', i);
    std::string pair = body.substr(i, amp == std::string::npos ? std::string::npos : amp - i);
    auto eq = pair.find('=');
    std::string key = PctDecode(eq == std::string::npos ? pair : pair.substr(0, eq));
    std::string val = PctDecode(eq == std::string::npos ? std::string() : pair.substr(eq + 1));
    if (!out.count(key)) out[key] = val;
    if (amp == std::string::npos) break;
    i = amp + 1;
  }
  return out;
}

bool WriteAll(int fd, const std::string &data) {
  size_t off = 0;
  while (off < data.size()) {
    ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
    if (n < 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

struct Req {
  std::string method;
  std::string path;
  std::string query;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;
  std::string header(const std::string &name) const {
    std::string want = Lower(name);
    for (const auto &kv : headers)
      if (Lower(kv.first) == want) return kv.second;
    return {};
  }
};

bool ReadReq(int fd, Req &req) {
  std::string buf;
  while (buf.find("\r\n\r\n") == std::string::npos) {
    char tmp[4096];
    ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
    if (n <= 0) return false;
    buf.append(tmp, tmp + n);
    if (buf.size() > 1024 * 1024) return false;
  }
  auto head_end = buf.find("\r\n\r\n");
  std::string head = buf.substr(0, head_end);
  std::string rest = buf.substr(head_end + 4);
  auto line_end = head.find("\r\n");
  std::string start = line_end == std::string::npos ? head : head.substr(0, line_end);
  auto sp1 = start.find(' ');
  auto sp2 = sp1 == std::string::npos ? std::string::npos : start.find(' ', sp1 + 1);
  if (sp1 == std::string::npos) return false;
  req.method = start.substr(0, sp1);
  std::string target = sp2 == std::string::npos ? start.substr(sp1 + 1) : start.substr(sp1 + 1, sp2 - sp1 - 1);
  auto q = target.find('?');
  if (q == std::string::npos) {
    req.path = target;
  } else {
    req.path = target.substr(0, q);
    req.query = target.substr(q + 1);
  }
  size_t at = line_end == std::string::npos ? head.size() : line_end + 2;
  size_t content_len = 0;
  while (at < head.size()) {
    auto next = head.find("\r\n", at);
    if (next == std::string::npos) next = head.size();
    if (next == at) break;
    std::string line = head.substr(at, next - at);
    auto colon = line.find(':');
    if (colon != std::string::npos) {
      std::string name = line.substr(0, colon);
      std::string value = line.substr(colon + 1);
      while (!value.empty() && (value[0] == ' ' || value[0] == '\t')) value.erase(value.begin());
      req.headers.emplace_back(name, value);
      if (Lower(name) == "content-length") content_len = static_cast<size_t>(std::strtoul(value.c_str(), nullptr, 10));
    }
    if (next == head.size()) break;
    at = next + 2;
  }
  while (rest.size() < content_len) {
    char tmp[4096];
    ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
    if (n <= 0) return false;
    rest.append(tmp, tmp + n);
  }
  req.body = rest.substr(0, content_len);
  return true;
}

void Respond(int fd, int status, const std::string &body, const std::string &type, const std::string &extra) {
  std::string reason = "OK";
  if (status == 201) reason = "Created";
  else if (status == 204) reason = "No Content";
  else if (status == 302) reason = "Found";
  else if (status == 400) reason = "Bad Request";
  else if (status == 401) reason = "Unauthorized";
  else if (status == 404) reason = "Not Found";
  else if (status == 431) reason = "Request Header Fields Too Large";
  std::string msg = "HTTP/1.1 " + std::to_string(status) + " " + reason + "\r\n";
  if (!type.empty()) msg += "Content-Type: " + type + "\r\n";
  msg += "Content-Length: " + std::to_string(body.size()) + "\r\n";
  msg += "Connection: close\r\n";
  if (!extra.empty()) msg += extra;
  msg += "\r\n";
  msg += body;
  WriteAll(fd, msg);
}

void RespondJSON(int fd, int status, const iya::J &doc) { Respond(fd, status, iya::Stringify(doc), "application/json", ""); }

struct HttpServer {
  int fd = -1;
  std::thread thread;
  // Read by the server thread while Close sets it.
  std::atomic<bool> stop{false};
  std::string url;
  std::function<void(int, const Req &)> on;

  bool Listen() {
    fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof addr) != 0) return false;
    if (listen(fd, 16) != 0) return false;
    socklen_t len = sizeof addr;
    getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len);
    url = "http://127.0.0.1:" + std::to_string(ntohs(addr.sin_port));
    return true;
  }

  void Start() {
    thread = std::thread([this] {
      while (!stop) {
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1, 200);
        if (pr <= 0) continue;
        int client = accept(fd, nullptr, nullptr);
        if (client < 0) continue;
        int one = 1;
        setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        Req req;
        if (ReadReq(client, req) && on) on(client, req);
        ::close(client);
      }
    });
  }

  // The thread notices stop within one poll timeout; the socket is closed only
  // after it has gone, so it never reads fd while this writes it.
  void Close() {
    stop = true;
    if (thread.joinable()) thread.join();
    if (fd >= 0) {
      ::close(fd);
      fd = -1;
    }
  }
};

EVP_PKEY *GenerateRSA() {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
  if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0) return nullptr;
  EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);
  EVP_PKEY *key = nullptr;
  if (EVP_PKEY_generate(ctx, &key) <= 0) key = nullptr;
  EVP_PKEY_CTX_free(ctx);
  return key;
}

std::string BnB64(const BIGNUM *bn) {
  int len = BN_num_bytes(bn);
  std::vector<unsigned char> buf(static_cast<size_t>(len));
  BN_bn2bin(bn, buf.data());
  return iya::B64URLEncode(buf.data(), buf.size());
}

iya::J PublicJWK(EVP_PKEY *key, const char *kid) {
  BIGNUM *n = nullptr;
  BIGNUM *e = nullptr;
  EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_N, &n);
  EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &e);
  iya::J j = iya::J::obj();
  j.set("kty", iya::J::str("RSA"));
  j.set("n", iya::J::str(BnB64(n)));
  j.set("e", iya::J::str(BnB64(e)));
  j.set("kid", iya::J::str(kid));
  j.set("alg", iya::J::str("RS256"));
  j.set("use", iya::J::str("sig"));
  BN_free(n);
  BN_free(e);
  return j;
}

std::string PemOf(EVP_PKEY *key) {
  BIO *bio = BIO_new(BIO_s_mem());
  PEM_write_bio_PKCS8PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr);
  char *data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  std::string out(data, data + static_cast<size_t>(len));
  BIO_free(bio);
  return out;
}

std::string SignRS256(EVP_PKEY *key, const iya::J &header, const iya::J &payload, bool corrupt) {
  std::string h = iya::B64URLEncode(iya::Stringify(header));
  std::string p = iya::B64URLEncode(iya::Stringify(payload));
  std::string input = h + "." + p;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, key);
  EVP_DigestSignUpdate(ctx, input.data(), input.size());
  size_t siglen = 0;
  EVP_DigestSignFinal(ctx, nullptr, &siglen);
  std::vector<unsigned char> sig(siglen);
  EVP_DigestSignFinal(ctx, sig.data(), &siglen);
  sig.resize(siglen);
  EVP_MD_CTX_free(ctx);
  std::string encoded = iya::B64URLEncode(sig.data(), sig.size());
  if (corrupt && !encoded.empty()) encoded[0] = encoded[0] == 'A' ? 'B' : 'A';
  return input + "." + encoded;
}

bool VerifyAssertion(const std::string &assertion, EVP_PKEY *key, const std::string &audience) {
  std::vector<std::string> parts;
  size_t start = 0;
  while (start <= assertion.size()) {
    auto at = assertion.find('.', start);
    if (at == std::string::npos) {
      parts.push_back(assertion.substr(start));
      break;
    }
    parts.push_back(assertion.substr(start, at - start));
    start = at + 1;
  }
  if (parts.size() != 3) return false;
  std::vector<uint8_t> hb;
  std::vector<uint8_t> pb;
  std::vector<uint8_t> sig;
  try {
    hb = iya::B64URLDecode(parts[0], "header");
    pb = iya::B64URLDecode(parts[1], "payload");
    sig = iya::B64URLDecode(parts[2], "signature");
  } catch (const std::exception &) {
    return false;
  }
  iya::J header;
  iya::J payload;
  try {
    header = iya::Parse(std::string(hb.begin(), hb.end()));
    payload = iya::Parse(std::string(pb.begin(), pb.end()));
  } catch (const std::exception &) {
    return false;
  }
  if (iya::Sprint(header.find("alg")) != "RS256") return false;
  std::string input = parts[0] + "." + parts[1];
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  bool ok = EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, key) == 1 &&
            EVP_DigestVerifyUpdate(ctx, input.data(), input.size()) == 1 &&
            EVP_DigestVerifyFinal(ctx, sig.data(), sig.size()) == 1;
  EVP_MD_CTX_free(ctx);
  if (!ok) return false;
  if (iya::Sprint(payload.find("iss")) != kClient || iya::Sprint(payload.find("sub")) != kClient) return false;
  const iya::J *aud = payload.find("aud");
  if (aud && aud->type == iya::JType::String) return aud->s == audience;
  if (aud && aud->type == iya::JType::Array) {
    for (const iya::J &item : aud->a)
      if (iya::Sprint(item) == audience) return true;
  }
  return false;
}

std::string RandomB64(size_t n) {
  std::vector<unsigned char> buf(n);
  RAND_bytes(buf.data(), static_cast<int>(n));
  return iya::B64URLEncode(buf.data(), buf.size());
}

std::string Sha256B64(const std::string &value) {
  unsigned char sum[32];
  unsigned int n = 0;
  EVP_Digest(value.data(), value.size(), sum, &n, EVP_sha256(), nullptr);
  return iya::B64URLEncode(sum, n);
}

// What a DPoP proof (RFC 9449 section 4.3) said, as the stub servers check it.
struct ProofCheck {
  bool ok = false;
  std::string alg;
  std::string why;
  std::string jkt;
  std::string nonce;
  std::string htu;
};

ProofCheck CheckProof(const std::string &proof, const std::string &method, const std::string &htu,
                      const std::string &access_token) {
  ProofCheck out;
  std::vector<std::string> parts;
  size_t start = 0;
  while (start <= proof.size()) {
    auto at = proof.find('.', start);
    if (at == std::string::npos) {
      parts.push_back(proof.substr(start));
      break;
    }
    parts.push_back(proof.substr(start, at - start));
    start = at + 1;
  }
  if (proof.empty() || parts.size() != 3) {
    out.why = "no proof";
    return out;
  }
  iya::J header;
  iya::J claims;
  std::vector<uint8_t> sig;
  try {
    auto hb = iya::B64URLDecode(parts[0], "header");
    auto pb = iya::B64URLDecode(parts[1], "payload");
    sig = iya::B64URLDecode(parts[2], "signature");
    header = iya::Parse(std::string(hb.begin(), hb.end()));
    claims = iya::Parse(std::string(pb.begin(), pb.end()));
  } catch (const std::exception &) {
    out.why = "not a JWS";
    return out;
  }
  if (iya::Sprint(header.find("typ")) != "dpop+jwt") {
    out.why = "typ";
    return out;
  }
  // Any asymmetric JWS algorithm (RFC 9449 section 4.3), the key from the header.
  out.alg = iya::Sprint(header.find("alg"));
  if (!iya::sigalg::jws_supported(out.alg) || out.alg == "Ed25519") {
    out.why = "alg";
    return out;
  }
  const iya::J *jwk = header.find("jwk");
  if (!jwk || jwk->type != iya::JType::Object || jwk->has("d") || jwk->has("priv")) {
    out.why = "jwk";
    return out;
  }
  std::string input = parts[0] + "." + parts[1];
  bool good = false;
  try {
    good = iya::sigalg::verify_jws(out.alg, iya::SigalgJwk(*jwk), input, sig.data(), sig.size());
  } catch (const std::exception &) {
    good = false;
  }
  if (!good) {
    out.why = "signature";
    return out;
  }
  out.htu = iya::Sprint(claims.find("htu"));
  out.nonce = iya::Sprint(claims.find("nonce"));
  if (iya::Sprint(claims.find("htm")) != method) {
    out.why = "htm";
    return out;
  }
  if (out.htu != htu) {
    out.why = "htu " + out.htu;
    return out;
  }
  if (iya::Sprint(claims.find("jti")).empty()) {
    out.why = "jti";
    return out;
  }
  double iat = 0;
  if (!iya::AsFloat(claims.find("iat"), iat) || iat < std::time(nullptr) - 60 || iat > std::time(nullptr) + 60) {
    out.why = "iat";
    return out;
  }
  if (!access_token.empty() && iya::Sprint(claims.find("ath")) != Sha256B64(access_token)) {
    out.why = "ath";
    return out;
  }
  if (access_token.empty() && claims.has("ath")) {
    out.why = "ath on a token request";
    return out;
  }
  // RFC 7638, written out here rather than taken from the library under test.
  std::string kty = iya::Sprint(jwk->find("kty"));
  auto m = [&](const char *name) { return std::string("\"") + name + "\":\"" + iya::Sprint(jwk->find(name)) + "\""; };
  std::string members;
  if (kty == "EC") members = "{" + m("crv") + "," + m("kty") + "," + m("x") + "," + m("y") + "}";
  else if (kty == "OKP") members = "{" + m("crv") + "," + m("kty") + "," + m("x") + "}";
  else if (kty == "RSA") members = "{" + m("e") + "," + m("kty") + "," + m("n") + "}";
  else members = "{" + m("alg") + "," + m("kty") + "," + m("pub") + "}";
  out.jkt = Sha256B64(members);
  out.ok = true;
  return out;
}

struct Keys {
  EVP_PKEY *main_key = nullptr;
  EVP_PKEY *other_key = nullptr;
  iya::J jwk;
  Keys() {
    main_key = GenerateRSA();
    other_key = GenerateRSA();
    jwk = PublicJWK(main_key, "k1");
  }
};

Keys &SSFKeys() {
  static Keys keys;
  return keys;
}

struct Row {
  std::string sub;
  std::string email;
  std::string sid;
  std::string nonce;
  std::string redirect;
  std::string challenge;
  std::string jkt;
};

struct Provider {
  HttpServer server;
  std::mutex mu;
  EVP_PKEY *sign_key = nullptr;
  EVP_PKEY *client_key = nullptr;
  std::string client_pem;
  iya::J jwk;
  bool par = false;
  bool corrupt = false;
  std::string aud = kClient;
  bool has_exp = false;
  long long exp = 0;
  bool bad_at_hash = false;
  // 0: no DPoP metadata; 1: ES256 advertised; 2: only RS256 advertised.
  int dpop = 0;
  bool dpop_nonce = false;
  std::string nonce = "n-" + RandomB64(9);
  bool require_par = false;
  int omit = 0;
  std::string acr;
  std::string force_type;
  long long iat_offset = 0;
  int expires_in = 300;
  // Pads access tokens with filler to this many characters (0: not padded).
  size_t access_token_length = 0;
  // When not 0, UserInfo reads the request and answers this status.
  int userinfo_status = 0;
  // Each authorization signs in a new person (user-d1, user-d2, ...).
  bool distinct_users = false;
  int next_user = 0;
  iya::J algs_override;
  // dpop_signing_alg_values_supported / token_endpoint_auth_signing_alg_values_supported
  // when set; the client's registered public keys (any algorithm) when set.
  iya::J dpop_algs_override;
  iya::J assertion_algs;
  iya::J client_jwks;
  // JWE to the client: "" none; else RSA-OAEP-256 or ML-KEM-768 with A256GCM.
  std::string id_token_enc_alg;
  std::string userinfo_enc_alg;
  iya::J enc_recipient;
  bool unsigned_inner = false;
  std::map<std::string, std::string> notes;
  std::map<std::string, std::string> bound;
  std::map<std::string, Row> codes;
  std::map<std::string, Row> refresh;
  std::map<std::string, std::string> access;
  std::map<std::string, std::map<std::string, std::string>> pushed;

  iya::J Metadata() {
    iya::J doc = iya::J::obj();
    doc.set("issuer", iya::J::str(server.url));
    doc.set("authorization_endpoint", iya::J::str(server.url + "/authorize"));
    doc.set("token_endpoint", iya::J::str(server.url + "/token"));
    doc.set("jwks_uri", iya::J::str(server.url + "/jwks"));
    doc.set("userinfo_endpoint", iya::J::str(server.url + "/userinfo"));
    doc.set("end_session_endpoint", iya::J::str(server.url + "/end-session"));
    iya::J code = iya::J::arr();
    code.a.push_back(iya::J::str("code"));
    doc.set("response_types_supported", code);
    iya::J subjects = iya::J::arr();
    subjects.a.push_back(iya::J::str("public"));
    doc.set("subject_types_supported", subjects);
    iya::J algs = iya::J::arr();
    algs.a.push_back(iya::J::str("RS256"));
    {
      std::lock_guard<std::mutex> lock(mu);
      if (algs_override.type == iya::JType::Array) algs = algs_override;
    }
    doc.set("id_token_signing_alg_values_supported", algs);
    iya::J methods = iya::J::arr();
    methods.a.push_back(iya::J::str("client_secret_basic"));
    methods.a.push_back(iya::J::str("client_secret_post"));
    methods.a.push_back(iya::J::str("private_key_jwt"));
    doc.set("token_endpoint_auth_methods_supported", methods);
    iya::J challenges = iya::J::arr();
    challenges.a.push_back(iya::J::str("S256"));
    doc.set("code_challenge_methods_supported", challenges);
    doc.set("authorization_response_iss_parameter_supported", iya::J::boolean(true));
    iya::J scopes = iya::J::arr();
    for (const auto &part : iya::Fields(kScopes)) scopes.a.push_back(iya::J::str(part));
    doc.set("scopes_supported", scopes);
    bool use_par = false;
    bool required = false;
    int dpop_mode = 0;
    {
      std::lock_guard<std::mutex> lock(mu);
      use_par = par;
      required = require_par;
      dpop_mode = dpop;
    }
    if (use_par) doc.set("pushed_authorization_request_endpoint", iya::J::str(server.url + "/par"));
    if (required) doc.set("require_pushed_authorization_requests", iya::J::boolean(true));
    if (dpop_mode) {
      iya::J dpop_algs = iya::J::arr();
      if (dpop_mode == 1) dpop_algs.a.push_back(iya::J::str("ES256"));
      dpop_algs.a.push_back(iya::J::str("RS256"));
      doc.set("dpop_signing_alg_values_supported", dpop_algs);
    }
    {
      std::lock_guard<std::mutex> lock(mu);
      if (dpop_algs_override.type == iya::JType::Array) doc.set("dpop_signing_alg_values_supported", dpop_algs_override);
      if (assertion_algs.type == iya::JType::Array)
        doc.set("token_endpoint_auth_signing_alg_values_supported", assertion_algs);
      if (!id_token_enc_alg.empty() || !userinfo_enc_alg.empty()) {
        iya::J algs_enc = iya::J::arr();
        for (const char *a : {"RSA-OAEP-256", "ML-KEM-768", "HPKE-10-KE"}) algs_enc.a.push_back(iya::J::str(a));
        iya::J encs = iya::J::arr();
        encs.a.push_back(iya::J::str("A256GCM"));
        doc.set("id_token_encryption_alg_values_supported", algs_enc);
        doc.set("id_token_encryption_enc_values_supported", encs);
        doc.set("userinfo_encryption_alg_values_supported", algs_enc);
        doc.set("userinfo_encryption_enc_values_supported", encs);
      }
    }
    return doc;
  }

  bool Authorized(const Req &req) {
    std::string header = req.header("Authorization");
    if (header.size() > 6 && Lower(header.substr(0, 6)) == "basic ") {
      std::string raw = header.substr(6);
      try {
        auto decoded = iya::B64StdDecode(raw);
        return std::string(decoded.begin(), decoded.end()) == std::string(kClient) + ":" + kSecret;
      } catch (const std::exception &) {
        return false;
      }
    }
    auto form = Form(req.body);
    if (!form["client_secret"].empty()) return form["client_id"] == kClient && form["client_secret"] == kSecret;
    if (form["client_assertion"].empty()) return false;
    iya::J registered;
    {
      std::lock_guard<std::mutex> lock(mu);
      registered = client_jwks;
    }
    if (registered.type != iya::JType::Array) return VerifyAssertion(form["client_assertion"], client_key, server.url);
    Note("token.assertion", form["client_assertion"]);
    // Any asymmetric algorithm, with a registered key (the kid, when sent, picks it).
    std::string assertion = form["client_assertion"];
    size_t a = assertion.find('.');
    size_t b = a == std::string::npos ? a : assertion.find('.', a + 1);
    if (b == std::string::npos) return false;
    try {
      auto hb = iya::B64URLDecode(assertion.substr(0, a), "header");
      auto pb = iya::B64URLDecode(assertion.substr(a + 1, b - a - 1), "payload");
      auto sig = iya::B64URLDecode(assertion.substr(b + 1), "signature");
      iya::J header = iya::Parse(std::string(hb.begin(), hb.end()));
      iya::J payload = iya::Parse(std::string(pb.begin(), pb.end()));
      std::string alg = iya::Sprint(header.find("alg"));
      std::string kid = iya::Sprint(header.find("kid"));
      Note("token.assertion.alg", alg);
      Note("token.assertion.kid", kid);
      if (iya::Sprint(payload.find("iss")) != kClient || iya::Sprint(payload.find("sub")) != kClient ||
          iya::Sprint(payload.find("aud")) != server.url)
        return false;
      for (const iya::J &key : registered.a) {
        iya::sigalg::Jwk jwk = iya::SigalgJwk(key);
        if (!iya::sigalg::jwk_applies(alg, kid, jwk)) continue;
        if (iya::sigalg::verify_jws(alg, jwk, assertion.substr(0, b), sig.data(), sig.size())) return true;
      }
    } catch (const std::exception &) {
    }
    return false;
  }

  void Note(const std::string &name, const std::string &value) {
    std::lock_guard<std::mutex> lock(mu);
    notes[name] = value;
  }

  void Count(const std::string &name) {
    std::lock_guard<std::mutex> lock(mu);
    notes[name] = std::to_string(std::atoi(notes[name].c_str()) + 1);
  }

  // The DPoP proof on a request to the PAR or token endpoint. False when the stub
  // has already answered (a bad proof, or a nonce it asks for).
  bool AuthServerProof(int fd, const Req &req, const std::string &where, ProofCheck &check) {
    std::string proof = req.header("DPoP");
    if (proof.empty()) {
      Note(where + ".proof", "none");
      return true;
    }
    check = CheckProof(proof, "POST", server.url + req.path, "");
    Note("proof.htu", check.htu);
    if (!check.ok) {
      Note(where + ".proof", "bad: " + check.why);
      iya::J err = iya::J::obj();
      err.set("error", iya::J::str("invalid_dpop_proof"));
      err.set("error_description", iya::J::str(check.why));
      RespondJSON(fd, 400, err);
      return false;
    }
    bool want_nonce = false;
    std::string current;
    {
      std::lock_guard<std::mutex> lock(mu);
      want_nonce = dpop_nonce;
      current = nonce;
    }
    if (want_nonce && check.nonce != current) {
      Count(where + ".nonce_challenges");
      iya::J err = iya::J::obj();
      err.set("error", iya::J::str("use_dpop_nonce"));
      Respond(fd, 400, iya::Stringify(err), "application/json", "DPoP-Nonce: " + current + "\r\n");
      return false;
    }
    Note(where + ".proof", "valid");
    Note(where + ".jkt", check.jkt);
    Note("proof.raw", proof);
    Note("proof.alg", check.alg);
    if (!check.nonce.empty()) Note(where + ".nonce", check.nonce);
    return true;
  }

  // The ID token or UserInfo JWT encrypted as the test asked (signed, then
  // encrypted, cty JWT); unsigned_inner encrypts the bare claims instead.
  std::string Encrypt(const std::string &signed_token, const iya::J &claims, bool userinfo) {
    std::string alg;
    iya::J recipient;
    bool bare = false;
    {
      std::lock_guard<std::mutex> lock(mu);
      alg = userinfo ? userinfo_enc_alg : id_token_enc_alg;
      recipient = enc_recipient;
      bare = unsigned_inner;
    }
    if (alg.empty()) return signed_token;
    if (bare) return jwe_seal::Seal(alg, recipient, iya::Stringify(claims), "");
    return jwe_seal::Seal(alg, recipient, signed_token, "JWT");
  }

  iya::J TokenFor(const Row &row) {
    std::string access_token = RandomB64(16);
    std::string refresh_token = RandomB64(16);
    long long now = static_cast<long long>(std::time(nullptr));
    long long exp_at = now + 300;
    long long iat = now;
    bool bad = false;
    bool flip = false;
    int omitted = 0;
    std::string acr_claim;
    int lifetime = 300;
    std::string audience = kClient;
    {
      std::lock_guard<std::mutex> lock(mu);
      audience = aud;
      if (has_exp) {
        exp_at = exp;
        iat = exp;
      }
      iat += iat_offset;
      bad = bad_at_hash;
      flip = corrupt;
      omitted = omit;
      acr_claim = acr;
      lifetime = expires_in;
      if (access_token.size() < access_token_length) access_token.resize(access_token_length, 'x');
      aud = kClient;
      corrupt = false;
      bad_at_hash = false;
      has_exp = false;
      omit = 0;
      iat_offset = 0;
    }
    std::string at_hash = bad ? "aaaa" : iya::HashClaim(access_token, "RS256");
    iya::J payload = iya::J::obj();
    payload.set("iss", iya::J::str(server.url));
    payload.set("sub", iya::J::str(row.sub));
    payload.set("aud", iya::J::str(audience));
    payload.set("exp", iya::J::integer(exp_at));
    payload.set("iat", iya::J::integer(iat));
    payload.set("nonce", iya::J::str(row.nonce));
    payload.set("email", iya::J::str(row.email));
    // A login hint naming "unverified" signs in with an address the provider has not verified.
    // "unverified" in the sub: false; "strverified": the string "true",
    // which is not the boolean true.
    if (row.sub.find("strverified") != std::string::npos)
      payload.set("email_verified", iya::J::str("true"));
    else
      payload.set("email_verified", iya::J::boolean(row.sub.find("unverified") == std::string::npos));
    payload.set("name", iya::J::str("Demo User"));
    payload.set("preferred_username", iya::J::str(row.sub));
    payload.set("sid", iya::J::str(row.sid));
    if (!(omitted & 2)) payload.set("at_hash", iya::J::str(at_hash));
    if (!acr_claim.empty()) payload.set("acr", iya::J::str(acr_claim));
    iya::J header = iya::J::obj();
    header.set("alg", iya::J::str("RS256"));
    header.set("kid", iya::J::str("op"));
    if (!(omitted & 1)) header.set("typ", iya::J::str("JWT"));
    std::string token = SignRS256(sign_key, header, payload, flip);
    token = Encrypt(token, payload, false);
    {
      std::lock_guard<std::mutex> lock(mu);
      refresh[refresh_token] = row;
      access[access_token] = iya::Stringify(payload);
    }
    iya::J out = iya::J::obj();
    out.set("access_token", iya::J::str(access_token));
    out.set("token_type", iya::J::str("Bearer"));
    out.set("expires_in", iya::J::integer(lifetime));
    out.set("refresh_token", iya::J::str(refresh_token));
    out.set("id_token", iya::J::str(token));
    out.set("scope", iya::J::str(kScopes));
    return out;
  }

  void Serve(int fd, const Req &req) {
    if (req.path == "/.well-known/openid-configuration") {
      RespondJSON(fd, 200, Metadata());
      return;
    }
    if (req.path == "/jwks") {
      Count("jwks.fetched");
      iya::J doc = iya::J::obj();
      iya::J keys = iya::J::arr();
      keys.a.push_back(jwk);
      doc.set("keys", keys);
      RespondJSON(fd, 200, doc);
      return;
    }
    if (req.path == "/userinfo") {
      std::string header = req.header("Authorization");
      std::string token = header;
      std::string scheme;
      Count("userinfo.calls");
      Note("userinfo.authorization", header);
      Note("userinfo.dpop", req.header("DPoP"));
      int refuse = 0;
      {
        std::lock_guard<std::mutex> lock(mu);
        refuse = userinfo_status;
      }
      if (refuse) {
        iya::J err = iya::J::obj();
        err.set("error", iya::J::str("refused"));
        RespondJSON(fd, refuse, err);
        return;
      }
      if (Lower(token).rfind("bearer ", 0) == 0) {
        scheme = "Bearer";
        token = token.substr(7);
      } else if (Lower(token).rfind("dpop ", 0) == 0) {
        scheme = "DPoP";
        token = token.substr(5);
      }
      while (!token.empty() && token[0] == ' ') token.erase(token.begin());
      Note("userinfo.scheme", scheme);
      std::string claims;
      std::string jkt;
      {
        std::lock_guard<std::mutex> lock(mu);
        auto it = access.find(token);
        if (it != access.end()) claims = it->second;
        auto bt = bound.find(token);
        if (bt != bound.end()) jkt = bt->second;
      }
      if (!jkt.empty()) {
        // A DPoP-bound token: the DPoP scheme, and a proof by the bound key with ath.
        ProofCheck check = CheckProof(req.header("DPoP"), req.method, server.url + req.path, token);
        Note("userinfo.proof", check.ok ? (check.jkt == jkt ? "valid" : "wrong key") : "bad: " + check.why);
        if (scheme != "DPoP" || !check.ok || check.jkt != jkt) claims.clear();
      }
      if (claims.empty()) {
        iya::J err = iya::J::obj();
        err.set("error", iya::J::str("invalid_token"));
        RespondJSON(fd, 401, err);
        return;
      }
      std::string ui_alg;
      {
        std::lock_guard<std::mutex> lock(mu);
        ui_alg = userinfo_enc_alg;
      }
      if (!ui_alg.empty()) {
        // A signed, then encrypted UserInfo response (OpenID Connect Core 5.3.2).
        iya::J body = iya::Parse(claims);
        body.erase("nonce");
        iya::J header = iya::J::obj();
        header.set("alg", iya::J::str("RS256"));
        header.set("kid", iya::J::str("op"));
        Respond(fd, 200, Encrypt(SignRS256(sign_key, header, body, false), body, true), "application/jwt", "");
        return;
      }
      Respond(fd, 200, claims, "application/json", "");
      return;
    }
    if (req.path == "/par" && req.method == "POST") {
      if (!Authorized(req)) {
        iya::J err = iya::J::obj();
        err.set("error", iya::J::str("invalid_client"));
        RespondJSON(fd, 401, err);
        return;
      }
      ProofCheck check;
      if (!AuthServerProof(fd, req, "par", check)) return;
      auto values = Form(req.body);
      Note("par.dpop_jkt", values["dpop_jkt"]);
      std::string request_uri = "urn:par:" + RandomB64(8);
      {
        std::lock_guard<std::mutex> lock(mu);
        pushed[request_uri] = values;
      }
      iya::J doc = iya::J::obj();
      doc.set("request_uri", iya::J::str(request_uri));
      doc.set("expires_in", iya::J::integer(60));
      RespondJSON(fd, 201, doc);
      return;
    }
    if (req.path == "/authorize") {
      auto values = Form(req.query);
      std::string stored = values["request_uri"];
      if (!stored.empty()) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = pushed.find(stored);
        if (it == pushed.end()) {
          iya::J err = iya::J::obj();
          err.set("error", iya::J::str("invalid_request"));
          RespondJSON(fd, 400, err);
          return;
        }
        values = it->second;
      }
      if (values["code_challenge_method"] != "S256" || values["code_challenge"].empty()) {
        iya::J err = iya::J::obj();
        err.set("error", iya::J::str("invalid_request"));
        RespondJSON(fd, 400, err);
        return;
      }
      Note("authorize.dpop_jkt", values["dpop_jkt"]);
      Note("authorize.acr_values", values["acr_values"]);
      Note("authorize.pushed", stored.empty() ? "no" : "yes");
      Row row;
      row.jkt = values["dpop_jkt"];
      row.sub = "user-1";
      row.email = "user-1@example.com";
      row.sid = "sid-1";
      // A login_hint names the person who signs in (the concurrency tests sign
      // several people in at once); without one it is user-1.
      std::string who = values["login_hint"];
      {
        std::lock_guard<std::mutex> lock(mu);
        if (who.empty() && distinct_users) who = "user-d" + std::to_string(++next_user);
      }
      if (!who.empty()) {
        row.sub = who;
        row.email = who + "@example.com";
        row.sid = "sid-" + who;
      }
      row.nonce = values["nonce"];
      row.redirect = values["redirect_uri"];
      row.challenge = values["code_challenge"];
      std::string code = RandomB64(16);
      {
        std::lock_guard<std::mutex> lock(mu);
        codes[code] = row;
      }
      std::string query = "code=" + iya::QueryEscape(code) + "&state=" + iya::QueryEscape(values["state"]) +
                          "&iss=" + iya::QueryEscape(server.url);
      std::string dest = row.redirect;
      dest += (dest.find('?') == std::string::npos ? "?" : "&");
      dest += query;
      Respond(fd, 302, "", "", "Location: " + dest + "\r\n");
      return;
    }
    if (req.path == "/token" && req.method == "POST") {
      if (!Authorized(req)) {
        iya::J err = iya::J::obj();
        err.set("error", iya::J::str("invalid_client"));
        err.set("error_description", iya::J::str("client authentication failed"));
        RespondJSON(fd, 401, err);
        return;
      }
      auto params = Form(req.body);
      std::string grant = params["grant_type"];
      Count("token.calls");
      ProofCheck check;
      if (!AuthServerProof(fd, req, "token." + grant, check)) return;
      // RFC 9449 section 5: a valid proof gets a DPoP-bound token, unless the test
      // forces the token_type the stub answers.
      auto finish = [&](iya::J doc) {
        std::string type = check.ok ? "DPoP" : "Bearer";
        {
          std::lock_guard<std::mutex> lock(mu);
          if (!force_type.empty()) type = force_type;
          force_type.clear();
          if (check.ok) bound[iya::Sprint(doc.find("access_token"))] = check.jkt;
        }
        doc.set("token_type", iya::J::str(type));
        RespondJSON(fd, 200, doc);
      };
      if (grant == "client_credentials") {
        iya::J doc = iya::J::obj();
        doc.set("access_token", iya::J::str("cc-token"));
        doc.set("token_type", iya::J::str("Bearer"));
        doc.set("expires_in", iya::J::integer(120));
        doc.set("scope", iya::J::str(params["scope"]));
        finish(doc);
        return;
      }
      if (params["grant_type"] == "refresh_token") {
        Row row;
        bool found = false;
        {
          std::lock_guard<std::mutex> lock(mu);
          auto it = refresh.find(params["refresh_token"]);
          if (it != refresh.end()) {
            row = it->second;
            found = true;
          }
        }
        if (!found) {
          iya::J err = iya::J::obj();
          err.set("error", iya::J::str("invalid_grant"));
          RespondJSON(fd, 400, err);
          return;
        }
        iya::J minted = TokenFor(row);
        std::string access_token = iya::Sprint(minted.find("access_token"));
        std::string claims;
        {
          std::lock_guard<std::mutex> lock(mu);
          claims = access[access_token];
        }
        iya::J body = iya::Parse(claims);
        body.erase("nonce");
        iya::J header = iya::J::obj();
        header.set("alg", iya::J::str("RS256"));
        header.set("kid", iya::J::str("op"));
        header.set("typ", iya::J::str("JWT"));
        minted.set("id_token", iya::J::str(SignRS256(sign_key, header, body, false)));
        Count("token.refresh_token.issued");
        finish(minted);
        return;
      }
      std::string code = params["code"];
      Row row;
      bool found = false;
      {
        std::lock_guard<std::mutex> lock(mu);
        auto it = codes.find(code);
        if (it != codes.end()) {
          row = it->second;
          found = true;
        }
      }
      if (found && !row.jkt.empty() && row.jkt != check.jkt) {
        // RFC 9449 section 10: the code is bound to the dpop_jkt of the authorization request.
        iya::J err = iya::J::obj();
        err.set("error", iya::J::str("invalid_dpop_proof"));
        err.set("error_description", iya::J::str("the proof key is not the dpop_jkt key"));
        RespondJSON(fd, 400, err);
        return;
      }
      if (!found || params["redirect_uri"] != row.redirect ||
          iya::CodeChallengeS256(params["code_verifier"]) != row.challenge) {
        iya::J err = iya::J::obj();
        err.set("error", iya::J::str("invalid_grant"));
        if (found && iya::CodeChallengeS256(params["code_verifier"]) != row.challenge)
          err.set("error_description", iya::J::str("pkce"));
        RespondJSON(fd, 400, err);
        return;
      }
      {
        std::lock_guard<std::mutex> lock(mu);
        codes.erase(code);
      }
      finish(TokenFor(row));
      return;
    }
    iya::J err = iya::J::obj();
    err.set("error", iya::J::str("not_found"));
    RespondJSON(fd, 404, err);
  }
};

struct Transmitter {
  HttpServer server;
  std::mutex mu;
  std::vector<std::string> order;
  std::map<std::string, std::string> queue;
  std::vector<std::string> acked;
  std::map<std::string, std::string> errs;
  long long iat_offset = 0;
  int created = 0;
  std::string authorization;
  std::string verify_state;
  int verify_status = 0;
  std::string hold;
  bool dpop_nonce = false;
  std::string nonce = "tx-" + RandomB64(9);
  int proofs = 0;
  int challenges = 0;
  std::string proof_why;
  int polls = 0;
  // Add and Remove Subject, off unless a test turns them on.
  bool subjects_on = false;
  int subject_delay_ms = 0;
  std::set<std::string> subjects;
  int subject_calls = 0;

  std::string PollBody() {
    iya::J sets = iya::J::obj();
    for (const auto &jti : order) {
      auto it = queue.find(jti);
      if (it == queue.end()) continue;
      sets.set(jti, iya::J::str(it->second));
    }
    iya::J root = iya::J::obj();
    root.set("sets", sets);
    root.set("moreAvailable", iya::J::boolean(false));
    return iya::Stringify(root);
  }

  void Serve(int fd, const Req &req) {
    std::string auth = req.header("Authorization");
    {
      std::lock_guard<std::mutex> lock(mu);
      authorization = auth;
    }
    bool dpop_ok = false;
    if (auth.rfind("DPoP ", 0) == 0) {
      // The provider's client-credentials token, DPoP-bound: a proof with ath, and the
      // transmitter's nonce when it asks for one.
      std::string token = auth.substr(5);
      ProofCheck check = CheckProof(req.header("DPoP"), req.method, server.url + req.path, token);
      bool want = false;
      std::string current;
      {
        std::lock_guard<std::mutex> lock(mu);
        want = dpop_nonce;
        current = nonce;
        proof_why = check.ok ? "valid" : check.why;
      }
      if (check.ok && want && check.nonce != current) {
        {
          std::lock_guard<std::mutex> lock(mu);
          challenges++;
        }
        Respond(fd, 401, "", "",
                "WWW-Authenticate: DPoP error=\"use_dpop_nonce\", error_description=\"nonce\"\r\nDPoP-Nonce: " +
                    current + "\r\n");
        return;
      }
      if (check.ok && token == "cc-token") {
        dpop_ok = true;
        std::lock_guard<std::mutex> lock(mu);
        proofs++;
      }
    }
    if (auth != "Bearer app-token" && !dpop_ok && req.path != "/.well-known/ssf-configuration" &&
        req.path.rfind("/jwks", 0) != 0) {
      iya::J err = iya::J::obj();
      err.set("error", iya::J::str("invalid_token"));
      RespondJSON(fd, 401, err);
      return;
    }
    if (req.path == "/.well-known/ssf-configuration") {
      iya::J doc = iya::J::obj();
      doc.set("issuer", iya::J::str(server.url));
      doc.set("jwks_uri", iya::J::str(server.url + "/jwks"));
      doc.set("configuration_endpoint", iya::J::str(server.url + "/ssf/stream"));
      doc.set("verification_endpoint", iya::J::str(server.url + "/ssf/verify"));
      bool with_subjects = false;
      {
        std::lock_guard<std::mutex> lock(mu);
        with_subjects = subjects_on;
      }
      if (with_subjects) {
        doc.set("add_subject_endpoint", iya::J::str(server.url + "/ssf/subjects:add"));
        doc.set("remove_subject_endpoint", iya::J::str(server.url + "/ssf/subjects:remove"));
      }
      iya::J methods = iya::J::arr();
      methods.a.push_back(iya::J::str("urn:ietf:rfc:8936"));
      doc.set("delivery_methods_supported", methods);
      RespondJSON(fd, 200, doc);
      return;
    }
    if (req.path == "/jwks") {
      iya::J doc = iya::J::obj();
      iya::J keys = iya::J::arr();
      keys.a.push_back(SSFKeys().jwk);
      doc.set("keys", keys);
      RespondJSON(fd, 200, doc);
      return;
    }
    if (req.path == "/ssf/stream" && req.method == "GET") {
      Respond(fd, 200, "[]", "application/json", "");
      return;
    }
    if (req.path == "/ssf/stream" && req.method == "POST") {
      iya::J doc = iya::Parse(req.body.empty() ? "{}" : req.body);
      int n = 0;
      std::string method;
      {
        std::lock_guard<std::mutex> lock(mu);
        created++;
        n = created;
      }
      const iya::J *delivery = doc.find("delivery");
      if (delivery) method = iya::Sprint(delivery->find("method"));
      iya::J stream = iya::J::obj();
      stream.set("stream_id", iya::J::str("s" + std::to_string(n)));
      stream.set("iss", iya::J::str(server.url));
      stream.set("aud", iya::J::str("my-app"));
      iya::J del = iya::J::obj();
      del.set("method", iya::J::str(method));
      del.set("endpoint_url", iya::J::str(server.url + "/ssf/poll/s" + std::to_string(n)));
      stream.set("delivery", del);
      if (const iya::J *events = doc.find("events_requested")) {
        stream.set("events_requested", *events);
        stream.set("events_delivered", *events);
      }
      RespondJSON(fd, 201, stream);
      return;
    }
    if (req.path == "/ssf/subjects:add" || req.path == "/ssf/subjects:remove") {
      iya::J doc = iya::Parse(req.body.empty() ? "{}" : req.body);
      const iya::J *subject = doc.find("subject");
      std::string name;
      if (subject && subject->type == iya::JType::Object) {
        name = iya::Sprint(subject->find("sub"));
        if (name.empty()) name = iya::Sprint(subject->find("email"));
        if (name.empty()) name = iya::Sprint(subject->find("id"));
      }
      int delay = 0;
      {
        std::lock_guard<std::mutex> lock(mu);
        delay = subject_delay_ms;
      }
      // A slow transmitter widens the window between a decision and its call.
      if (delay > 0) std::this_thread::sleep_for(std::chrono::milliseconds(delay));
      {
        std::lock_guard<std::mutex> lock(mu);
        subject_calls++;
        if (req.path == "/ssf/subjects:add") subjects.insert(name);
        else subjects.erase(name);
      }
      Respond(fd, 204, "", "", "");
      return;
    }
    if (req.path == "/ssf/verify") {
      iya::J doc = iya::Parse(req.body.empty() ? "{}" : req.body);
      std::string state = iya::Sprint(doc.find("state"));
      {
        std::lock_guard<std::mutex> lock(mu);
        verify_state = state;
        verify_status = 204;
      }
      Respond(fd, 204, "", "", "");
      return;
    }
    if (req.path.rfind("/ssf/poll/", 0) == 0) {
      iya::J doc = iya::Parse(req.body.empty() ? "{}" : req.body);
      {
        std::lock_guard<std::mutex> lock(mu);
        polls++;
        if (const iya::J *ack = doc.find("ack"); ack && ack->type == iya::JType::Array) {
          for (const iya::J &item : ack->a) {
            acked.push_back(iya::Sprint(item));
            queue.erase(iya::Sprint(item));
          }
        }
        if (const iya::J *set_errs = doc.find("setErrs"); set_errs && set_errs->type == iya::JType::Object) {
          for (const auto &kv : set_errs->o) {
            errs[kv.first] = iya::Sprint(kv.second.find("err"));
            queue.erase(kv.first);
          }
        }
      }
      std::string raw;
      {
        std::lock_guard<std::mutex> lock(mu);
        raw = PollBody();
      }
      Respond(fd, 200, raw, "application/json", "");
      return;
    }
    iya::J err = iya::J::obj();
    err.set("error", iya::J::str("not_found"));
    RespondJSON(fd, 404, err);
  }
};

iya::J BaseConfig(const std::string &url) {
  iya::J doc = iya::J::obj();
  doc.set("metadataUrl", iya::J::str(url + "/.well-known/openid-configuration"));
  doc.set("clientId", iya::J::str(kClient));
  doc.set("clientSecret", iya::J::str(kSecret));
  doc.set("tokenEndpointAuthMethod", iya::J::str("client_secret_basic"));
  doc.set("redirectUri", iya::J::str("http://127.0.0.1/callback"));
  doc.set("postLogoutRedirectUri", iya::J::str("http://127.0.0.1/"));
  doc.set("scopes", iya::J::str(kScopes));
  doc.set("privateKeyAlg", iya::J::str("RS256"));
  doc.set("par", iya::J::str("auto"));
  doc.set("clockToleranceSec", iya::J::integer(30));
  doc.set("maxIdTokenAgeSec", iya::J::integer(600));
  doc.set("allowInsecure", iya::J::boolean(true));
  return doc;
}

const iya::J *Walk(const iya::J &root, const std::string &path) {
  const iya::J *cur = &root;
  size_t i = 0;
  while (i <= path.size()) {
    auto dot = path.find('.', i);
    std::string key = path.substr(i, dot == std::string::npos ? std::string::npos : dot - i);
    if (!cur || cur->type != iya::JType::Object) return nullptr;
    cur = cur->find(key);
    if (!cur) return nullptr;
    if (dot == std::string::npos) break;
    i = dot + 1;
  }
  return cur;
}

}  // namespace

extern "C" {

iya_test_provider *iya_test_provider_start(void) {
  auto *provider = new Provider();
  provider->sign_key = GenerateRSA();
  provider->client_key = GenerateRSA();
  provider->client_pem = PemOf(provider->client_key);
  provider->jwk = PublicJWK(provider->sign_key, "op");
  if (!provider->server.Listen()) {
    delete provider;
    return nullptr;
  }
  provider->server.on = [provider](int fd, const Req &req) { provider->Serve(fd, req); };
  provider->server.Start();
  return reinterpret_cast<iya_test_provider *>(provider);
}

void iya_test_provider_free(iya_test_provider *provider) {
  if (!provider) return;
  auto *p = reinterpret_cast<Provider *>(provider);
  p->server.Close();
  EVP_PKEY_free(p->sign_key);
  EVP_PKEY_free(p->client_key);
  delete p;
}

const char *iya_test_provider_url(iya_test_provider *provider) {
  return reinterpret_cast<Provider *>(provider)->server.url.c_str();
}

char *iya_test_provider_config(iya_test_provider *provider, const char *overrides_json) {
  auto *p = reinterpret_cast<Provider *>(provider);
  iya::J doc = BaseConfig(p->server.url);
  if (overrides_json && overrides_json[0]) {
    iya::J over = iya::Parse(overrides_json);
    for (const auto &kv : over.o) {
      if (kv.second.type == iya::JType::Null) doc.erase(kv.first);
      else doc.set(kv.first, kv.second);
    }
  }
  return DupC(iya::Stringify(doc));
}

char *iya_test_provider_config_jwt(iya_test_provider *provider) {
  auto *p = reinterpret_cast<Provider *>(provider);
  iya::J doc = BaseConfig(p->server.url);
  doc.set("tokenEndpointAuthMethod", iya::J::str("private_key_jwt"));
  doc.erase("clientSecret");
  doc.set("privateKeyPem", iya::J::str(p->client_pem));
  return DupC(iya::Stringify(doc));
}

void iya_test_provider_set_distinct_users(iya_test_provider *provider, int on) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->distinct_users = on != 0;
}

void iya_test_provider_set_par(iya_test_provider *provider, int on) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->par = on != 0;
}

void iya_test_provider_set_corrupt(iya_test_provider *provider, int on) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->corrupt = on != 0;
}

void iya_test_provider_set_aud(iya_test_provider *provider, const char *aud) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->aud = aud ? aud : "";
}

void iya_test_provider_set_exp(iya_test_provider *provider, long long exp) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->has_exp = true;
  p->exp = exp;
}

void iya_test_provider_set_bad_at_hash(iya_test_provider *provider, int on) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->bad_at_hash = on != 0;
}

void iya_test_provider_set_dpop(iya_test_provider *provider, int mode) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->dpop = mode;
}

void iya_test_provider_set_dpop_nonce(iya_test_provider *provider, int on) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->dpop_nonce = on != 0;
}

void iya_test_provider_set_require_par(iya_test_provider *provider, int on) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->require_par = on != 0;
}

void iya_test_provider_set_omit(iya_test_provider *provider, int what) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->omit = what;
}

void iya_test_provider_set_acr(iya_test_provider *provider, const char *acr) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->acr = acr ? acr : "";
}

void iya_test_provider_set_token_type(iya_test_provider *provider, const char *type) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->force_type = type ? type : "";
}

void iya_test_provider_set_iat_offset(iya_test_provider *provider, long long offset) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->iat_offset = offset;
}

void iya_test_provider_set_expires_in(iya_test_provider *provider, int seconds) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->expires_in = seconds;
}

void iya_test_provider_set_access_token_length(iya_test_provider *provider, size_t length) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->access_token_length = length;
}

void iya_test_provider_set_userinfo_status(iya_test_provider *provider, int status) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->userinfo_status = status;
}

void iya_test_provider_set_algs(iya_test_provider *provider, const char *json_array) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->algs_override = json_array && json_array[0] ? iya::Parse(json_array) : iya::J();
}

void iya_test_provider_revoke_refresh(iya_test_provider *provider) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->refresh.clear();
}

void iya_test_provider_set_dpop_algs(iya_test_provider *provider, const char *json_array) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->dpop_algs_override = json_array ? iya::Parse(json_array) : iya::J();
}

void iya_test_provider_set_assertion_algs(iya_test_provider *provider, const char *json_array) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->assertion_algs = json_array ? iya::Parse(json_array) : iya::J();
}

void iya_test_provider_set_client_jwks(iya_test_provider *provider, const char *jwks_json) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->client_jwks = iya::J();
  if (jwks_json) {
    iya::J doc = iya::Parse(jwks_json);
    if (const iya::J *keys = doc.find("keys")) p->client_jwks = *keys;
  }
}

void iya_test_provider_set_encryption(iya_test_provider *provider, const char *id_token_alg, const char *userinfo_alg,
                                      const char *recipient_jwk_json, int unsigned_inner) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  p->id_token_enc_alg = id_token_alg ? id_token_alg : "";
  p->userinfo_enc_alg = userinfo_alg ? userinfo_alg : "";
  p->enc_recipient = recipient_jwk_json ? iya::Parse(recipient_jwk_json) : iya::J();
  p->unsigned_inner = unsigned_inner != 0;
}

const char *iya_test_provider_note(iya_test_provider *provider, const char *name) {
  auto *p = reinterpret_cast<Provider *>(provider);
  std::lock_guard<std::mutex> lock(p->mu);
  auto it = p->notes.find(name ? name : "");
  p->notes["__hold"] = it == p->notes.end() ? "" : it->second;
  return p->notes["__hold"].c_str();
}

char *iya_test_provider_metadata(iya_test_provider *provider) {
  auto *p = reinterpret_cast<Provider *>(provider);
  return DupC(iya::Stringify(p->Metadata()));
}

int iya_test_manual(const char *url, int *status, char *location, size_t location_len) {
  try {
    iya::HttpResult res = iya::Send(url ? url : "", "GET", {}, nullptr, "", "protocol");
    if (status) *status = res.status;
    std::string loc = res.header("Location");
    if (location && location_len) std::snprintf(location, location_len, "%s", loc.c_str());
    return 0;
  } catch (const std::exception &) {
    return -1;
  }
}

iya_test_tx *iya_test_tx_start(void) {
  SSFKeys();
  auto *tx = new Transmitter();
  if (!tx->server.Listen()) {
    delete tx;
    return nullptr;
  }
  tx->server.on = [tx](int fd, const Req &req) { tx->Serve(fd, req); };
  tx->server.Start();
  return reinterpret_cast<iya_test_tx *>(tx);
}

void iya_test_tx_free(iya_test_tx *tx) {
  if (!tx) return;
  auto *t = reinterpret_cast<Transmitter *>(tx);
  t->server.Close();
  delete t;
}

const char *iya_test_tx_url(iya_test_tx *tx) { return reinterpret_cast<Transmitter *>(tx)->server.url.c_str(); }

void iya_test_tx_set_subjects(iya_test_tx *tx, int on, int delay_ms) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  t->subjects_on = on != 0;
  t->subject_delay_ms = delay_ms;
}

int iya_test_tx_has_subject(iya_test_tx *tx, const char *name) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  return t->subjects.count(name ? name : "") ? 1 : 0;
}

int iya_test_tx_subject_calls(iya_test_tx *tx) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  return t->subject_calls;
}

int iya_test_tx_polls(iya_test_tx *tx) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  return t->polls;
}

int iya_test_tx_created(iya_test_tx *tx) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  return t->created;
}

const char *iya_test_tx_authorization(iya_test_tx *tx) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  t->hold = t->authorization;
  return t->hold.c_str();
}

char *iya_test_tx_deliver(iya_test_tx *tx, const char *event_type, const char *sub_json, const char *extra_json,
                          int other_key) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  unsigned char buf[16];
  RAND_bytes(buf, sizeof buf);
  char jti[48];
  std::snprintf(jti, sizeof jti, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", buf[0], buf[1],
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11], buf[12], buf[13],
                buf[14], buf[15]);
  iya::J event = iya::J::obj();
  event.set("event_timestamp", iya::J::integer(1));
  if (extra_json && extra_json[0]) {
    iya::J extra = iya::Parse(extra_json);
    if (extra.type == iya::JType::Object) {
      for (const auto &kv : extra.o) event.set(kv.first, kv.second);
    }
  }
  iya::J events = iya::J::obj();
  events.set(event_type ? event_type : "", event);
  iya::J payload = iya::J::obj();
  payload.set("iss", iya::J::str(t->server.url));
  payload.set("aud", iya::J::str("my-app"));
  payload.set("jti", iya::J::str(jti));
  long long iat_offset = 0;
  {
    std::lock_guard<std::mutex> lock(t->mu);
    iat_offset = t->iat_offset;
  }
  payload.set("iat", iya::J::integer(static_cast<long long>(std::time(nullptr)) + iat_offset));
  payload.set("sub_id", iya::Parse(sub_json ? sub_json : "{}"));
  payload.set("events", events);
  iya::J header = iya::J::obj();
  header.set("alg", iya::J::str("RS256"));
  header.set("kid", iya::J::str("k1"));
  header.set("typ", iya::J::str("secevent+jwt"));
  EVP_PKEY *key = other_key ? SSFKeys().other_key : SSFKeys().main_key;
  std::string token = SignRS256(key, header, payload, false);
  {
    std::lock_guard<std::mutex> lock(t->mu);
    t->queue[jti] = token;
    t->order.emplace_back(jti);
  }
  return DupC(jti);
}

void iya_test_tx_set_dpop_nonce(iya_test_tx *tx, int on) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  t->dpop_nonce = on != 0;
}

int iya_test_tx_dpop_proofs(iya_test_tx *tx) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  return t->proofs;
}

int iya_test_tx_dpop_challenges(iya_test_tx *tx) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  return t->challenges;
}

int iya_test_tx_ack_count(iya_test_tx *tx) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  return static_cast<int>(t->acked.size());
}

const char *iya_test_tx_ack_at(iya_test_tx *tx, int index) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  if (index < 0 || index >= static_cast<int>(t->acked.size())) return "";
  t->hold = t->acked[static_cast<size_t>(index)];
  return t->hold.c_str();
}

void iya_test_tx_set_iat_offset(iya_test_tx *tx, long long seconds) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  t->iat_offset = seconds;
}

const char *iya_test_tx_err(iya_test_tx *tx, const char *jti) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  auto it = t->errs.find(jti ? jti : "");
  t->hold = it == t->errs.end() ? "" : it->second;
  return t->hold.c_str();
}

const char *iya_test_tx_verify_state(iya_test_tx *tx) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  t->hold = t->verify_state;
  return t->hold.c_str();
}

int iya_test_tx_verify_status(iya_test_tx *tx) {
  auto *t = reinterpret_cast<Transmitter *>(tx);
  std::lock_guard<std::mutex> lock(t->mu);
  return t->verify_status;
}

char *iya_test_sign_set(const char *payload_json, const char *header_json, int which_key) {
  iya::J payload = iya::Parse(payload_json ? payload_json : "{}");
  iya::J header;
  if (header_json && header_json[0]) {
    header = iya::Parse(header_json);
  } else {
    header = iya::J::obj();
    header.set("alg", iya::J::str("RS256"));
    header.set("kid", iya::J::str("k1"));
    header.set("typ", iya::J::str("secevent+jwt"));
  }
  EVP_PKEY *key = which_key ? SSFKeys().other_key : SSFKeys().main_key;
  return DupC(SignRS256(key, header, payload, false));
}

char *iya_test_ssf_jwks(void) {
  iya::J doc = iya::J::obj();
  iya::J keys = iya::J::arr();
  keys.a.push_back(SSFKeys().jwk);
  doc.set("keys", keys);
  return DupC(iya::Stringify(doc));
}

int iya_test_lookup(const char *json, const char *path, char *out, size_t out_len, int *kind) {
  if (kind) *kind = 0;
  if (out && out_len) out[0] = '\0';
  if (!json || !path) return 0;
  iya::J doc;
  try {
    doc = iya::Parse(json);
  } catch (const std::exception &) {
    return -1;
  }
  const iya::J *cur = Walk(doc, path);
  if (!cur) return 0;
  if (cur->type == iya::JType::Null) {
    if (kind) *kind = 1;
    return 0;
  }
  if (cur->type == iya::JType::Bool) {
    if (kind) *kind = cur->b ? 3 : 2;
    return 0;
  }
  std::string text;
  int k = 5;
  if (cur->type == iya::JType::Int) {
    text = std::to_string(cur->i);
    k = 4;
  } else if (cur->type == iya::JType::Float) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.16g", cur->d);
    text = buf;
    k = 4;
  } else if (cur->type == iya::JType::String) {
    text = cur->s;
    k = 5;
  } else {
    text = iya::Stringify(*cur);
    k = 5;
  }
  if (kind) *kind = k;
  if (out && out_len) std::snprintf(out, out_len, "%s", text.c_str());
  return 0;
}

}  // extern "C"

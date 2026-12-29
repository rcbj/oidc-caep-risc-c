// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The embedded PEP is wiring. These tests refuse a bad section, keep a PEP key
// distinct from the relying party's keys, fail closed, and drive Add Subject,
// Remove Subject and a reused-stream PATCH against a loopback transmitter.
// Nothing here is skipped, and nothing binds 3000, 8081 or 18481-18495.

#include "iya/oidc.hpp"
#include "iya_oidc.h"

#include "crypto.hpp"
#include "json.hpp"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_failed = 0;

void Fail(const std::string &what) {
  std::fprintf(stderr, "FAIL %s\n", what.c_str());
  g_failed++;
}

void Expect(bool ok, const std::string &what) {
  if (!ok) Fail(what);
}

void ExpectEq(const std::string &got, const std::string &want, const std::string &what) {
  if (got == want) return;
  Fail(what + " (got " + got + ")");
}

std::string PrivatePem() {
  EVP_PKEY *key = iya::GenerateP256();
  if (!key) throw std::runtime_error("no p256 key");
  BIO *bio = BIO_new(BIO_s_mem());
  if (!bio || PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
    if (bio) BIO_free(bio);
    iya::FreeKey(key);
    throw std::runtime_error("pem write failed");
  }
  char *data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  std::string pem(data, data + len);
  BIO_free(bio);
  iya::FreeKey(key);
  return pem;
}

std::string SelfSignedCert() {
  EVP_PKEY *key = iya::GenerateP256();
  X509 *cert = X509_new();
  if (!key || !cert) throw std::runtime_error("cert alloc failed");
  ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
  X509_gmtime_adj(X509_get_notBefore(cert), 0);
  X509_gmtime_adj(X509_get_notAfter(cert), 3600);
  if (X509_set_pubkey(cert, key) != 1) throw std::runtime_error("cert pubkey failed");
  X509_NAME *name = X509_get_subject_name(cert);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("pep-test"), -1, -1, 0);
  X509_set_issuer_name(cert, name);
  if (X509_sign(cert, key, EVP_sha256()) == 0) throw std::runtime_error("cert sign failed");
  BIO *bio = BIO_new(BIO_s_mem());
  if (!bio || PEM_write_bio_X509(bio, cert) != 1) throw std::runtime_error("cert pem failed");
  char *data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  std::string pem(data, data + len);
  BIO_free(bio);
  X509_free(cert);
  iya::FreeKey(key);
  return pem;
}

std::string TempKey(const std::string &pem) {
  char path[] = "/tmp/oidc-pep-key-XXXXXX";
  int fd = mkstemp(path);
  if (fd < 0) throw std::runtime_error("mkstemp failed");
  if (fchmod(fd, 0600) != 0) {
    close(fd);
    throw std::runtime_error("fchmod failed");
  }
  std::string body = pem;
  if (body.empty() || body.back() != '\n') body.push_back('\n');
  size_t off = 0;
  while (off < body.size()) {
    ssize_t n = write(fd, body.data() + off, body.size() - off);
    if (n < 0) {
      close(fd);
      throw std::runtime_error("write failed");
    }
    off += static_cast<size_t>(n);
  }
  close(fd);
  return path;
}

iya::J Metadata(bool dpop) {
  iya::J meta = iya::J::obj();
  meta.set("issuer", iya::J::str("http://127.0.0.1:1"));
  meta.set("authorization_endpoint", iya::J::str("http://127.0.0.1:1/authorize"));
  meta.set("token_endpoint", iya::J::str("http://127.0.0.1:1/token"));
  meta.set("jwks_uri", iya::J::str("http://127.0.0.1:1/jwks"));
  iya::J code = iya::J::arr();
  code.a.push_back(iya::J::str("code"));
  meta.set("response_types_supported", code);
  iya::J subjects = iya::J::arr();
  subjects.a.push_back(iya::J::str("public"));
  meta.set("subject_types_supported", subjects);
  iya::J algs = iya::J::arr();
  algs.a.push_back(iya::J::str("RS256"));
  meta.set("id_token_signing_alg_values_supported", algs);
  if (dpop) {
    iya::J dpop_algs = iya::J::arr();
    dpop_algs.a.push_back(iya::J::str("ES256"));
    meta.set("dpop_signing_alg_values_supported", dpop_algs);
  }
  return meta;
}

iya::J Base(bool dpop) {
  iya::J doc = iya::J::obj();
  doc.set("clientId", iya::J::str("demo-client"));
  doc.set("clientSecret", iya::J::str("client-secret"));
  doc.set("redirectUri", iya::J::str("http://127.0.0.1:9/callback"));
  doc.set("issuer", iya::J::str("http://127.0.0.1:1"));
  doc.set("allowInsecure", iya::J::boolean(true));
  doc.set("dpop", iya::J::str(dpop ? "auto" : "never"));
  doc.set("metadata", Metadata(dpop));
  return doc;
}

std::string Thrown(const std::function<void()> &fn) {
  try {
    fn();
  } catch (const iya::OidcError &e) {
    return e.what();
  } catch (const std::exception &e) {
    return e.what();
  }
  return {};
}

iya::J StatusOf(iya::RelyingParty &rp) {
  iya::J doc = iya::Parse(rp.PepStatusJSON());
  if (doc.type != iya::JType::Object) throw std::runtime_error("status is not an object");
  return doc;
}

std::string Field(const iya::J &doc, const char *key) {
  const iya::J *v = doc.find(key);
  if (!v) return {};
  if (v->type == iya::JType::String) return v->s;
  if (v->type == iya::JType::Bool) return v->b ? "true" : "false";
  if (v->type == iya::JType::Int) return std::to_string(v->i);
  return {};
}

bool ForbiddenPort(int port) {
  if (port == 3000 || port == 8081) return true;
  return port >= 18481 && port <= 18495;
}

struct Hit {
  std::string method;
  std::string path;
  std::string body;
};

class Transmitter {
 public:
  enum class Mode { Create, Reuse, RefusePatch };

  explicit Transmitter(Mode mode) : mode_(mode), stop_(false), fd_(-1), port_(0) {}

  void Start() {
    for (int attempt = 0; attempt < 8; attempt++) {
      fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
      if (fd_ < 0) throw std::runtime_error("socket failed");
      int one = 1;
      setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
      sockaddr_in addr{};
      addr.sin_family = AF_INET;
      addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      addr.sin_port = htons(0);
      if (bind(fd_, reinterpret_cast<sockaddr *>(&addr), sizeof addr) != 0 || listen(fd_, 64) != 0) {
        ::close(fd_);
        throw std::runtime_error("bind failed");
      }
      sockaddr_in bound{};
      socklen_t len = sizeof bound;
      if (getsockname(fd_, reinterpret_cast<sockaddr *>(&bound), &len) != 0) {
        ::close(fd_);
        throw std::runtime_error("getsockname failed");
      }
      port_ = ntohs(bound.sin_port);
      if (!ForbiddenPort(port_)) break;
      ::close(fd_);
      fd_ = -1;
      port_ = 0;
    }
    if (fd_ < 0 || ForbiddenPort(port_)) throw std::runtime_error("no usable loopback port");
    thread_ = std::thread([this] { Loop(); });
  }

  void Stop() {
    stop_.store(true);
    if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
    if (thread_.joinable()) thread_.join();
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
  }

  ~Transmitter() { Stop(); }

  // Consulted first: true when it answered (status and body set).
  std::function<bool(const Hit &, int &, std::string &)> custom;

  int port() const { return port_; }
  std::string origin() const { return "http://127.0.0.1:" + std::to_string(port_); }

  std::vector<Hit> Hits() const {
    std::lock_guard<std::mutex> lock(mu_);
    return hits_;
  }

 private:
  void Loop() {
    while (!stop_.load()) {
      int client = ::accept(fd_, nullptr, nullptr);
      if (client < 0) {
        if (stop_.load()) break;
        continue;
      }
      Handle(client);
      ::close(client);
    }
  }

  void Handle(int client) {
    std::string buf;
    while (buf.find("\r\n\r\n") == std::string::npos) {
      char tmp[4096];
      ssize_t n = ::recv(client, tmp, sizeof tmp, 0);
      if (n <= 0) return;
      buf.append(tmp, tmp + n);
      if (buf.size() > 1024 * 1024) return;
    }
    auto head_end = buf.find("\r\n\r\n");
    std::string head = buf.substr(0, head_end);
    std::string rest = buf.substr(head_end + 4);
    auto line_end = head.find("\r\n");
    std::string start = head.substr(0, line_end);
    auto sp1 = start.find(' ');
    auto sp2 = start.find(' ', sp1 == std::string::npos ? 0 : sp1 + 1);
    if (sp1 == std::string::npos) return;
    Hit hit;
    hit.method = start.substr(0, sp1);
    std::string target = sp2 == std::string::npos ? start.substr(sp1 + 1) : start.substr(sp1 + 1, sp2 - sp1 - 1);
    auto q = target.find('?');
    hit.path = q == std::string::npos ? target : target.substr(0, q);
    size_t content_len = 0;
    size_t at = line_end + 2;
    while (at < head.size()) {
      auto next = head.find("\r\n", at);
      if (next == std::string::npos) next = head.size();
      std::string line = head.substr(at, next - at);
      auto colon = line.find(':');
      if (colon != std::string::npos) {
        std::string name = line.substr(0, colon);
        for (char &c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        std::string value = line.substr(colon + 1);
        while (!value.empty() && (value[0] == ' ' || value[0] == '\t')) value.erase(value.begin());
        if (name == "content-length") content_len = static_cast<size_t>(std::strtoul(value.c_str(), nullptr, 10));
      }
      if (next == head.size()) break;
      at = next + 2;
    }
    while (rest.size() < content_len) {
      char tmp[4096];
      ssize_t n = ::recv(client, tmp, sizeof tmp, 0);
      if (n <= 0) return;
      rest.append(tmp, tmp + n);
    }
    hit.body = rest.substr(0, content_len);
    {
      std::lock_guard<std::mutex> lock(mu_);
      hits_.push_back(hit);
    }
    Reply(client, hit);
  }

  void Reply(int client, const Hit &hit) {
    int status = 200;
    std::string body;
    std::string reason = "OK";
    std::string delivery =
        std::string("{\"method\":\"urn:ietf:rfc:8936\",\"endpoint_url\":\"") + origin() + "/poll\"}";
    if (custom && custom(hit, status, body)) {
      reason = status < 300 ? "OK" : "Refused";
    } else if (hit.path == "/.well-known/ssf-configuration") {
      body = std::string("{\"issuer\":\"") + origin() + "\",\"jwks_uri\":\"" + origin() +
             "/jwks\",\"configuration_endpoint\":\"" + origin() + "/ssf/stream\",\"add_subject_endpoint\":\"" +
             origin() + "/add\",\"remove_subject_endpoint\":\"" + origin() +
             "/remove\",\"delivery_methods_supported\":[\"urn:ietf:rfc:8936\"]}";
    } else if (hit.path == "/jwks") {
      body = "{\"keys\":[]}";
    } else if (hit.path == "/poll") {
      body = "{\"sets\":{},\"moreAvailable\":false}";
    } else if (hit.path == "/add" || hit.path == "/remove") {
      status = 204;
      reason = "No Content";
    } else if (hit.path == "/ssf/stream" && hit.method == "GET") {
      if (mode_ == Mode::Create) {
        body = "[]";
      } else {
        body = std::string("{\"stream_id\":\"s1\",\"delivery\":") + delivery +
               ",\"events_requested\":[\"https://schemas.openid.net/secevent/caep/event-type/session-revoked\"]}";
      }
    } else if (hit.path == "/ssf/stream" && hit.method == "POST") {
      status = 201;
      reason = "Created";
      body = std::string("{\"stream_id\":\"s1\",\"delivery\":") + delivery +
             ",\"events_requested\":[\"urn:iya:sts:secevent:event-type:pep-policies-changed\"]}";
    } else if (hit.path == "/ssf/stream" && hit.method == "PATCH") {
      if (mode_ == Mode::RefusePatch) {
        status = 403;
        reason = "Forbidden";
        body = "{\"error\":\"refused\"}";
      } else {
        body = std::string("{\"stream_id\":\"s1\",\"delivery\":") + delivery +
               ",\"events_requested\":[\"https://schemas.openid.net/secevent/caep/event-type/session-revoked\","
               "\"urn:iya:sts:secevent:event-type:pep-policies-changed\"]}";
      }
    } else {
      status = 404;
      reason = "Not Found";
      body = "{}";
    }
    std::ostringstream msg;
    msg << "HTTP/1.1 " << status << " " << reason << "\r\n";
    msg << "Content-Type: application/json\r\n";
    msg << "Connection: close\r\n";
    msg << "Content-Length: " << body.size() << "\r\n\r\n";
    msg << body;
    std::string out = msg.str();
    size_t off = 0;
    while (off < out.size()) {
      ssize_t n = ::send(client, out.data() + off, out.size() - off, MSG_NOSIGNAL);
      if (n <= 0) return;
      off += static_cast<size_t>(n);
    }
  }

  Mode mode_;
  std::atomic<bool> stop_;
  int fd_;
  int port_;
  std::thread thread_;
  mutable std::mutex mu_;
  std::vector<Hit> hits_;
};

iya::J PepSection(const std::string &key_path, bool fast) {
  iya::J pep = iya::J::obj();
  pep.set("name", iya::J::str("pep-demo"));
  pep.set("assertionKey", iya::J::str(key_path));
  pep.set("pdpUrl", iya::J::str("http://127.0.0.1:1"));
  if (fast) pep.set("timeoutMs", iya::J::integer(200));
  return pep;
}

void TestResolve() {
  iya::J bad = Base(false);
  bad.set("pep", iya::J::arr());
  std::string message = Thrown([&] { iya::RelyingParty::Create(iya::Stringify(bad)); });
  Expect(message.find("pep must be an object") != std::string::npos, "non-object pep");

  iya::J ssf_bad = Base(false);
  ssf_bad.set("signals", iya::J::boolean(false));
  ssf_bad.set("ssf", iya::J::arr());
  message = Thrown([&] { iya::ResolveConfigJSON(iya::Stringify(ssf_bad), ""); });
  Expect(message.find("ssf must be an object") != std::string::npos, "non-object ssf");

  iya::J flag = Base(false);
  flag.set("signals", iya::J::boolean(false));
  iya::J ssf = iya::J::obj();
  ssf.set("addSubjects", iya::J::str("yes"));
  flag.set("ssf", ssf);
  message = Thrown([&] { iya::ResolveConfigJSON(iya::Stringify(flag), ""); });
  Expect(message.find("ssf.addSubjects must be true or false") != std::string::npos, "addSubjects type");

  iya::J kept = Base(false);
  iya::J block = iya::J::obj();
  block.set("transmitter", iya::J::str("http://127.0.0.1:1"));
  block.set("addSubjects", iya::J::boolean(false));
  block.set("pollIntervalMs", iya::J::integer(0));
  kept.set("ssf", block);
  iya::J section = iya::J::obj();
  section.set("name", iya::J::str("pep-demo"));
  section.set("assertionKey", iya::J::str("/tmp/pep-key.pem"));
  section.set("permitCacheMs", iya::J::integer(0));
  kept.set("pep", section);
  std::string resolved = iya::ResolveConfigJSON(iya::Stringify(kept), "");
  Expect(resolved.find("\"signals\"") == std::string::npos, "resolved omits signals");
  Expect(resolved.find("ssf.read") != std::string::npos, "resolved keeps ssf.read");
  iya::J parsed = iya::Parse(resolved);
  const iya::J *out_ssf = parsed.find("ssf");
  Expect(out_ssf && out_ssf->type == iya::JType::Object, "ssf kept");
  Expect(out_ssf && out_ssf->find("addSubjects") && out_ssf->find("addSubjects")->type == iya::JType::Bool &&
             !out_ssf->find("addSubjects")->b,
         "addSubjects false kept");
  Expect(out_ssf && !out_ssf->find("pollIntervalMs"), "pollIntervalMs 0 is not truthy");
  const iya::J *out_pep = parsed.find("pep");
  Expect(out_pep && out_pep->find("permitCacheMs") && out_pep->find("permitCacheMs")->type == iya::JType::Int &&
             out_pep->find("permitCacheMs")->i == 0,
         "permitCacheMs 0 stays 0");
  Expect(out_pep && Field(*out_pep, "assertionKey") == "/tmp/pep-key.pem", "assertionKey stays a path");

  iya::J dropped = Base(false);
  dropped.set("signals", iya::J::boolean(false));
  dropped.set("ssf", block);
  resolved = iya::ResolveConfigJSON(iya::Stringify(dropped), "");
  parsed = iya::Parse(resolved);
  Expect(!parsed.find("ssf"), "ssf dropped when signals are off");
}

void TestRefusals(const std::string &pep_key, const std::string &other_key) {
  iya::J unknown = Base(false);
  iya::J section = PepSection(pep_key, true);
  section.set("nope", iya::J::str("x"));
  unknown.set("pep", section);
  unknown.set("signals", iya::J::boolean(false));
  std::string message = Thrown([&] { iya::RelyingParty::Create(iya::Stringify(unknown)); });
  Expect(message.find("pep.nope is not a setting") != std::string::npos, "unknown member");

  iya::J nameless = Base(false);
  nameless.set("signals", iya::J::boolean(false));
  iya::J no_name = iya::J::obj();
  no_name.set("assertionKey", iya::J::str(pep_key));
  no_name.set("pdpUrl", iya::J::str("http://127.0.0.1:1"));
  nameless.set("pep", no_name);
  message = Thrown([&] { iya::RelyingParty::Create(iya::Stringify(nameless)); });
  Expect(message.find("pep.name must be 1 to 128") != std::string::npos, "missing name");

  iya::J keyless = Base(false);
  keyless.set("signals", iya::J::boolean(false));
  iya::J no_key = iya::J::obj();
  no_key.set("name", iya::J::str("pep-demo"));
  no_key.set("pdpUrl", iya::J::str("http://127.0.0.1:1"));
  keyless.set("pep", no_key);
  message = Thrown([&] { iya::RelyingParty::Create(iya::Stringify(keyless)); });
  Expect(message.find("pep.assertionKey must name the PEP's private key file") != std::string::npos, "missing key");

  std::string shared = PrivatePem();
  std::string shared_path = TempKey(shared);
  iya::J clash = Base(false);
  clash.set("signals", iya::J::boolean(false));
  clash.set("privateKey", iya::J::str(shared));
  clash.set("privateKeyAlg", iya::J::str("ES256"));
  clash.set("pep", PepSection(shared_path, true));
  message = Thrown([&] { iya::RelyingParty::Create(iya::Stringify(clash)); });
  ExpectEq(message, "pep.assertionKey is the private_key_jwt key; the PEP needs a key of its own", "rp key clash");

  iya::J dpop = Base(true);
  dpop.set("signals", iya::J::boolean(false));
  dpop.set("dpopKey", iya::J::str(shared));
  dpop.set("pep", PepSection(shared_path, true));
  message = Thrown([&] { iya::RelyingParty::Create(iya::Stringify(dpop)); });
  ExpectEq(message, "pep.assertionKey is the DPoP key; the PEP needs a key of its own", "dpop key clash");
  ::unlink(shared_path.c_str());
  (void)other_key;
}

void TestStartAndDecide(const std::string &pep_key, const std::string &cert) {
  iya::J cfg = Base(false);
  cfg.set("tlsCa", iya::J::str(cert));
  iya::J section = iya::J::obj();
  section.set("name", iya::J::str("pep-demo"));
  section.set("assertionKey", iya::J::str(pep_key));
  section.set("permitCacheMs", iya::J::integer(0));
  cfg.set("pep", section);
  auto rp = iya::RelyingParty::Create(iya::Stringify(cfg));
  Expect(rp->has_pep(), "pep starts");
  Expect(rp->PepWantsEvents(), "local wants events");
  Expect(rp->PepUsesSignals(), "signals inherited on");
  ExpectEq(rp->PepApplication(), "demo-client", "application defaults to clientId");
  iya::J status = StatusOf(*rp);
  ExpectEq(Field(status, "mode"), "local", "mode local");
  ExpectEq(Field(status, "application"), "demo-client", "status application");
  ExpectEq(Field(status, "clientId"), "sts-remote-pep", "default client id");
  ExpectEq(Field(status, "pdpUrl"), "http://127.0.0.1:1", "pdpUrl from issuer");
  ExpectEq(Field(status, "eventStream"), "down", "signals on starts down");
  ExpectEq(Field(status, "signals"), "true", "inherited signals");
  ExpectEq(Field(status, "pollIntervalMs"), "15000", "default poll");
  ExpectEq(Field(status, "fallbackPollMs"), "300000", "default fallback");
  ExpectEq(Field(status, "heartbeatIntervalMs"), "30000", "default heartbeat");
  ExpectEq(Field(status, "decisionRecords"), "true", "default records");
  ExpectEq(Field(status, "permitCacheMs"), "0", "permit cache stays 0");
  ExpectEq(Field(status, "timeoutMs"), "10000", "default timeout");
  ExpectEq(Field(status, "protocolVersion"), "1", "protocol version");
  ExpectEq(Field(status, "tlsCaSet"), "true", "tlsCa inherited");
  Expect(rp->PepStatusJSON().find("assertionKey") == std::string::npos, "status has no assertion key");
  Expect(!status.find("tlsCa"), "status has no PEM");

  iya::Login who;
  iya::PepDecision decision = rp->Decide(who, "read", "order", "42");
  ExpectEq(decision.kind, "deny", "missing session kind");
  ExpectEq(decision.why, "no signed-in session", "missing session why");
  Expect(decision.http_status == 403 && !decision.permit, "missing session is 403");

  who.subject = "person-1";
  who.claims_json = "{\"sub\":\"person-1\"}";
  decision = rp->Decide(who, "read", "order", "42");
  ExpectEq(decision.kind, "unavailable", "no policy kind");
  ExpectEq(decision.why, "no policy is held yet", "no policy why");
  Expect(decision.http_status == 403 && !decision.permit, "no policy is 403");

  iya::J quiet = Base(false);
  quiet.set("signals", iya::J::boolean(false));
  iya::J off = PepSection(pep_key, true);
  off.set("signals", iya::J::boolean(false));
  quiet.set("pep", off);
  auto polling = iya::RelyingParty::Create(iya::Stringify(quiet));
  ExpectEq(Field(StatusOf(*polling), "eventStream"), "none", "signals false polls");
  Expect(!polling->PepUsesSignals(), "pep signals false");
  Expect(polling->PepWantsEvents(), "local still wants the event");
}

void TestNoPep() {
  iya::J cfg = Base(false);
  cfg.set("signals", iya::J::boolean(false));
  auto rp = iya::RelyingParty::Create(iya::Stringify(cfg));
  Expect(!rp->has_pep(), "no section");
  Expect(!rp->PepWantsEvents(), "no events without a pep");
  iya::PepDecision decision = rp->Decide(iya::Login{}, "read", "order", "42");
  ExpectEq(decision.kind, "unavailable", "no pep kind");
  ExpectEq(decision.why, "no pep section is configured", "no pep why");
  Expect(decision.http_status == 403 && !decision.permit, "no pep is 403");

  iya_oidc_error err{};
  iya_oidc_rp *handle = nullptr;
  int rc = iya_oidc_create(iya::Stringify(cfg).c_str(), &handle, &err);
  Expect(rc == IYA_OIDC_OK && handle, "c create");
  iya_oidc_decision out{};
  rc = iya_oidc_decide(handle, nullptr, "read", "order", "42", nullptr, &out, &err);
  Expect(rc == IYA_OIDC_OK, "c decide");
  ExpectEq(out.kind, "unavailable", "c kind");
  ExpectEq(out.why, "no pep section is configured", "c why");
  Expect(out.http_status == 403 && out.permit == 0, "c status");
  iya_oidc_rp_free(handle);
}

bool HasEvent(const std::vector<std::string> &events, const std::string &want) {
  for (const auto &one : events)
    if (one == want) return true;
  return false;
}

int CountFormat(const std::vector<Hit> &hits, const std::string &path, const std::string &format) {
  int n = 0;
  for (const auto &hit : hits) {
    if (hit.method != "POST" || hit.path != path) continue;
    try {
      iya::J doc = iya::Parse(hit.body);
      const iya::J *subject = doc.find("subject");
      if (!subject || iya::Sprint(subject->find("format")) != format) continue;
      n++;
    } catch (const std::exception &) {
    }
  }
  return n;
}

bool VerifiedIssSub(const std::vector<Hit> &hits, const std::string &issuer, const std::string &person) {
  for (const auto &hit : hits) {
    if (hit.method != "POST" || hit.path != "/add") continue;
    try {
      iya::J doc = iya::Parse(hit.body);
      const iya::J *verified = doc.find("verified");
      const iya::J *subject = doc.find("subject");
      if (!verified || verified->type != iya::JType::Bool || !verified->b || !subject) continue;
      if (iya::Sprint(subject->find("format")) == "iss_sub" && iya::Sprint(subject->find("iss")) == issuer &&
          iya::Sprint(subject->find("sub")) == person)
        return true;
    } catch (const std::exception &) {
    }
  }
  return false;
}

bool EmailAdded(const std::vector<Hit> &hits, const std::string &email) {
  for (const auto &hit : hits) {
    if (hit.method != "POST" || hit.path != "/add") continue;
    try {
      iya::J doc = iya::Parse(hit.body);
      const iya::J *subject = doc.find("subject");
      if (!subject) continue;
      if (iya::Sprint(subject->find("format")) == "email" && iya::Sprint(subject->find("email")) == email) return true;
    } catch (const std::exception &) {
    }
  }
  return false;
}

int CountMethod(const std::vector<Hit> &hits, const std::string &method, const std::string &path) {
  int n = 0;
  for (const auto &hit : hits)
    if (hit.method == method && hit.path == path) n++;
  return n;
}

bool PatchMentionsPolicy(const std::vector<Hit> &hits) {
  const std::string event = "urn:iya:sts:secevent:event-type:pep-policies-changed";
  for (const auto &hit : hits) {
    if (hit.method == "PATCH" && hit.path == "/ssf/stream" && hit.body.find(event) != std::string::npos) return true;
  }
  return false;
}

std::unique_ptr<iya::RelyingParty> PartyFor(const std::string &pep_key, const std::string &transmitter, bool signals,
                                            bool add_subjects) {
  iya::J cfg = Base(false);
  if (!signals) cfg.set("signals", iya::J::boolean(false));
  iya::J ssf = iya::J::obj();
  ssf.set("transmitter", iya::J::str(transmitter));
  ssf.set("pollIntervalMs", iya::J::integer(60000));
  if (!add_subjects) ssf.set("addSubjects", iya::J::boolean(false));
  cfg.set("ssf", ssf);
  iya::J section = PepSection(pep_key, true);
  if (!signals) section.set("signals", iya::J::boolean(false));
  cfg.set("pep", section);
  return iya::RelyingParty::Create(iya::Stringify(cfg));
}

void TestReceiver(const std::string &pep_key) {
  iya::J bare = Base(false);
  bare.set("signals", iya::J::boolean(false));
  auto plain = iya::RelyingParty::Create(iya::Stringify(bare));
  auto none = iya::SignalsReceiver::New("http://127.0.0.1:9", [](const std::vector<std::string> &, const iya::SignalEvent &) {},
                                        iya::SignalsOptionsFor(*plain));
  Expect(none->events_requested().size() == 10, "ten default events");
  Expect(!HasEvent(none->events_requested(), "urn:iya:sts:secevent:event-type:pep-policies-changed"), "no pep event");

  Transmitter created(Transmitter::Mode::Create);
  created.Start();
  auto rp = PartyFor(pep_key, created.origin(), true, true);
  iya::SignalsReceiver::Options opts;
  opts.relying_party = rp.get();
  opts.poll_interval_ms = 60000;
  auto receiver = iya::SignalsReceiver::New(
      created.origin(), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, opts);
  Expect(receiver->events_requested().size() == 11, "policy event added");
  Expect(HasEvent(receiver->events_requested(), "urn:iya:sts:secevent:event-type:pep-policies-changed"), "policy uri");
  receiver->Track("local-1", "person-1", "person@example.com", "");
  receiver->Start();
  ExpectEq(Field(StatusOf(*rp), "eventStream"), "requested", "create reports requested");
  auto hits = created.Hits();
  Expect(VerifiedIssSub(hits, created.origin(), "person-1"), "iss_sub added");
  Expect(CountFormat(hits, "/add", "opaque") == 1, "application added once");
  receiver->Untrack("local-1");
  hits = created.Hits();
  Expect(CountFormat(hits, "/remove", "iss_sub") == 1, "person removed");
  Expect(CountFormat(hits, "/remove", "opaque") == 0, "application stays");
  receiver->Stop();
  receiver.reset();
  rp.reset();
  created.Stop();

  Transmitter reused(Transmitter::Mode::Reuse);
  reused.Start();
  auto again = PartyFor(pep_key, reused.origin(), true, true);
  opts.relying_party = again.get();
  auto patched = iya::SignalsReceiver::New(
      reused.origin(), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, opts);
  patched->Start();
  Expect(PatchMentionsPolicy(reused.Hits()), "reused stream is patched");
  ExpectEq(patched->stream_id(), "s1", "reused stream id");
  ExpectEq(Field(StatusOf(*again), "eventStream"), "requested", "patched stream is requested");
  patched->Stop();
  patched.reset();
  again.reset();
  reused.Stop();

  Transmitter refused(Transmitter::Mode::RefusePatch);
  refused.Start();
  auto third = PartyFor(pep_key, refused.origin(), true, true);
  opts.relying_party = third.get();
  auto still = iya::SignalsReceiver::New(
      refused.origin(), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, opts);
  still->Start();
  Expect(CountMethod(refused.Hits(), "PATCH", "/ssf/stream") >= 1, "refused patch was sent");
  ExpectEq(still->stream_id(), "s1", "refused patch still starts");
  ExpectEq(Field(StatusOf(*third), "eventStream"), "excluded", "missing event is excluded");
  still->Stop();
  still.reset();
  third.reset();
  refused.Stop();

  Transmitter quiet(Transmitter::Mode::Create);
  quiet.Start();
  auto off = PartyFor(pep_key, quiet.origin(), false, true);
  opts.relying_party = off.get();
  auto polling = iya::SignalsReceiver::New(
      quiet.origin(), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, opts);
  Expect(HasEvent(polling->events_requested(), "urn:iya:sts:secevent:event-type:pep-policies-changed"),
         "event requested when pep signals are off");
  polling->Start();
  // As oidc-caep-risc-rust (ssf.rs): the stream's state is reported whenever
  // the PEP wants events, whatever its signals flag says.
  ExpectEq(Field(StatusOf(*off), "eventStream"), "requested", "pep signals false still reports the stream");
  polling->Stop();
  polling.reset();
  off.reset();
  quiet.Stop();

  Transmitter subjects(Transmitter::Mode::Create);
  subjects.Start();
  auto no_add = PartyFor(pep_key, subjects.origin(), true, false);
  Expect(!no_add->add_subjects(), "addSubjects false");
  opts.relying_party = no_add.get();
  auto held = iya::SignalsReceiver::New(
      subjects.origin(), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, opts);
  held->Track("local-2", "", "Ada@Example.com", "");
  held->Start();
  Expect(CountMethod(subjects.Hits(), "POST", "/add") == 0, "subjects turned off");
  held->Stop();
  held.reset();
  no_add.reset();
  subjects.Stop();

  Transmitter optioned(Transmitter::Mode::Create);
  optioned.Start();
  auto adds = PartyFor(pep_key, optioned.origin(), true, true);
  iya::SignalsReceiver::Options off_opts = opts;
  off_opts.relying_party = adds.get();
  off_opts.add_subjects = false;
  auto quiet_rx = iya::SignalsReceiver::New(
      optioned.origin(), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, off_opts);
  quiet_rx->Track("local-4", "person-4", "", "");
  quiet_rx->Start();
  Expect(CountMethod(optioned.Hits(), "POST", "/add") == 0, "Options.add_subjects false sends no Add Subject");
  quiet_rx->Stop();
  quiet_rx.reset();
  adds.reset();
  optioned.Stop();

  Transmitter mail(Transmitter::Mode::Create);
  mail.Start();
  auto mailed = PartyFor(pep_key, mail.origin(), true, true);
  opts.relying_party = mailed.get();
  auto email = iya::SignalsReceiver::New(
      mail.origin(), [](const std::vector<std::string> &, const iya::SignalEvent &) {}, opts);
  email->Track("local-3", "", "Ada@Example.com", "");
  email->Start();
  Expect(EmailAdded(mail.Hits(), "ada@example.com"), "email is the fallback");
  email->Stop();
  email.reset();
  mailed.reset();
  mail.Stop();

  iya::J with_pep = Base(false);
  with_pep.set("signals", iya::J::boolean(false));
  with_pep.set("pep", PepSection(pep_key, true));
  auto c_rp = iya::RelyingParty::Create(iya::Stringify(with_pep));
  std::string raw = iya::Stringify(with_pep);
  iya_oidc_error err{};
  iya_oidc_rp *handle = nullptr;
  int rc = iya_oidc_create(raw.c_str(), &handle, &err);
  Expect(rc == IYA_OIDC_OK && handle, std::string("c pep create ") + err.message);
  iya_oidc_decision out{};
  rc = iya_oidc_decide(handle, nullptr, "read", "order", "42", nullptr, &out, &err);
  Expect(rc == IYA_OIDC_OK, "c pep decide");
  ExpectEq(out.kind, "deny", "c missing session");
  ExpectEq(out.why, "no signed-in session", "c missing session why");
  Expect(out.http_status == 403 && out.permit == 0, "c missing session status");
  iya_oidc_rp_free(handle);
  (void)c_rp;
}

// A central PDP: the token, registration, heartbeat, catalogue and records
// endpoints, and /access/v1/evaluation answering from a queue.
struct Pdp {
  std::mutex mu;
  std::vector<std::string> answers;
  std::vector<std::string> asked;

  void Arm(Transmitter &server) {
    server.custom = [this](const Hit &hit, int &status, std::string &body) {
      if (hit.path == "/oauth2/token") {
        body = "{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}";
        return true;
      }
      if (hit.path == "/xacml/pep/register") {
        status = 201;
        body = "{\"registered\":true}";
        return true;
      }
      if (hit.path == "/xacml/pep/heartbeat") {
        body = "{\"acknowledged\":true,\"current\":true}";
        return true;
      }
      if (hit.path == "/xacml/pep/authzen-catalogue") {
        body = "{\"syncToken\":\"c1\",\"rows\":[],\"settings\":{\"obligationsProfile\":true}}";
        return true;
      }
      if (hit.path == "/admin-api/pep-audit") {
        body = "{\"acknowledged\":0}";
        return true;
      }
      if (hit.path == "/access/v1/evaluation") {
        std::lock_guard<std::mutex> lock(mu);
        asked.push_back(hit.body);
        if (answers.empty()) {
          status = 500;
          body = "{\"error\":\"server_error\"}";
        } else {
          body = answers.front();
          answers.erase(answers.begin());
        }
        return true;
      }
      return false;
    };
  }

  size_t Asked() {
    std::lock_guard<std::mutex> lock(mu);
    return asked.size();
  }

  std::string Last() {
    std::lock_guard<std::mutex> lock(mu);
    return asked.empty() ? std::string() : asked.back();
  }

  void Queue(const std::string &answer) {
    std::lock_guard<std::mutex> lock(mu);
    answers.push_back(answer);
  }
};

const char *kPermitWithObligations =
    "{\"decision\":true,\"context\":{\"obligations\":[{\"id\":\"o1\",\"type\":\"step-up\",\"properties\":"
    "{\"acr_value\":\"phr\"}}],\"advice\":[{\"id\":\"urn:example:advice:banner\",\"attributes\":[{\"id\":"
    "\"urn:example:text\",\"value\":\"be careful\"}]}]}}";

iya::J CentralConfig(const std::string &pep_key, const std::string &pdp) {
  iya::J cfg = Base(false);
  cfg.set("signals", iya::J::boolean(false));
  iya::J section = iya::J::obj();
  section.set("name", iya::J::str("pep-demo"));
  section.set("assertionKey", iya::J::str(pep_key));
  section.set("pdpUrl", iya::J::str(pdp));
  section.set("mode", iya::J::str("central"));
  section.set("timeoutMs", iya::J::integer(3000));
  iya::J supported = iya::J::arr();
  supported.a.push_back(iya::J::str("step-up"));
  section.set("supportedObligations", supported);
  cfg.set("pep", section);
  return cfg;
}

const iya::J *Path(const iya::J &doc, const char *a, const char *b) {
  const iya::J *first = doc.find(a);
  if (!first || first->type != iya::JType::Object) return nullptr;
  return first->find(b);
}

// One session in a C session store, for iya_oidc_decide_session.
std::string g_c_session;
std::string g_c_key;

int CGet(void *, const char *id, char **out) {
  // The store is keyed by iya_oidc_session_store_key, never the id.
  if (std::string(id) != g_c_key || g_c_session.empty()) return 0;
  *out = static_cast<char *>(std::malloc(g_c_session.size() + 1));
  std::memcpy(*out, g_c_session.c_str(), g_c_session.size() + 1);
  return 1;
}

void CPut(void *, const char *, const char *) {}
void CRemove(void *, const char *) {}

void TestObligationsAdviceAndAccess(const std::string &pep_key) {
  Transmitter server(Transmitter::Mode::Create);
  Pdp pdp;
  pdp.Arm(server);
  server.Start();
  auto rp = iya::RelyingParty::Create(iya::Stringify(CentralConfig(pep_key, server.origin())));

  iya::Login who;
  who.subject = "person-1";
  who.claims_json = "{\"sub\":\"person-1\",\"username\":\"alice\"}";
  iya::PepAccess access;
  access.action = "read";
  access.resource_type = "order";
  access.resource_id = "42";
  access.action_properties_json = "{\"method\":\"GET\"}";
  access.resource_properties_json = "{\"owner\":\"alice\"}";
  access.context_json = "{\"ip\":\"10.0.0.1\",\"application\":\"not-mine\"}";

  pdp.Queue(kPermitWithObligations);
  iya::PepDecision permit = rp->Decide(who, access);
  ExpectEq(permit.kind, "permit", "central permit (" + permit.why + ")");
  Expect(permit.http_status == 200 && permit.permit, "a Permit is 200");
  Expect(permit.obligations.size() == 1, "one obligation");
  if (permit.obligations.size() == 1) {
    ExpectEq(permit.obligations[0].id, "o1", "obligation id");
    ExpectEq(permit.obligations[0].type, "step-up", "obligation type");
    ExpectEq(Field(iya::Parse(permit.obligations[0].properties_json), "acr_value"), "phr", "obligation property");
  }
  Expect(permit.advice.size() == 1, "one advice");
  if (permit.advice.size() == 1) {
    ExpectEq(permit.advice[0].id, "urn:example:advice:banner", "advice id");
    ExpectEq(Field(iya::Parse(permit.advice[0].properties_json), "urn:example:text"), "be careful", "advice property");
  }
  iya::J body = iya::Parse(pdp.Last());
  const iya::J *action_props = Path(body, "action", "properties");
  Expect(action_props && Field(*action_props, "method") == "GET", "action properties sent: " + pdp.Last());
  const iya::J *resource_props = Path(body, "resource", "properties");
  Expect(resource_props && Field(*resource_props, "owner") == "alice", "resource properties sent");
  const iya::J *context = body.find("context");
  Expect(context && Field(*context, "ip") == "10.0.0.1", "context sent");
  Expect(context && Field(*context, "application") == "demo-client", "the PEP's application overwrites the caller's");
  ExpectEq(Field(*body.find("subject"), "id"), "alice", "subject id is the username");

  pdp.Queue("{\"decision\":false,\"context\":{\"reason_admin\":{\"en\":\"not the owner\"}}}");
  iya::PepDecision deny = rp->Decide(who, access);
  ExpectEq(deny.kind, "deny", "central deny");
  Expect(deny.obligations.empty() && deny.advice.empty() && deny.http_status == 403, "a Deny carries nothing");

  iya::PepAccess bad = access;
  bad.context_json = "[1]";
  std::string message = Thrown([&] { rp->Decide(who, bad); });
  ExpectEq(message, "access.context_json must be a JSON object", "a context that is not an object");

  // decide_session: the cached sign-in is asked about; an unknown or ended
  // one is a Deny and the PDP is not asked.
  auto store = std::make_shared<iya::MemorySessionStore>();
  iya::SessionTokens tokens;
  tokens.subject = "person-1";
  tokens.claims_json = "{\"sub\":\"person-1\",\"preferred_username\":\"bob\"}";
  tokens.access_token = "at";
  rp->SetSessionStore(store);
  rp->PutSession("s-1", tokens);
  size_t before = pdp.Asked();
  iya::PepDecision gone = rp->DecideSession("s-unknown", access);
  ExpectEq(gone.kind, "deny", "unknown session is a deny");
  ExpectEq(gone.why, "no signed-in session", "unknown session why");
  Expect(pdp.Asked() == before, "an unknown session is not asked about");
  pdp.Queue(kPermitWithObligations);
  iya::PepDecision kept = rp->DecideSession("s-1", access);
  ExpectEq(kept.kind, "permit", "cached session asked");
  Expect(kept.obligations.size() == 1, "session decision carries the obligation");
  ExpectEq(Field(*iya::Parse(pdp.Last()).find("subject"), "id"), "bob", "session subject from preferred_username");
  store->Remove(rp->SessionStoreKey("s-1"));
  before = pdp.Asked();
  ExpectEq(rp->DecideSession("s-1", access).kind, "deny", "an ended session is a deny");
  Expect(pdp.Asked() == before, "an ended session is not asked about");

  iya::J status = StatusOf(*rp);
  ExpectEq(Field(status, "mode"), "central", "status mode");
  Expect(status.find("pulls") && status.find("eventsReceived") && status.find("undischargeable") &&
             status.find("uptimeMs") && status.find("syncToken"),
         "status carries the package's counters and times");

  // The C API over the same PDP.
  Expect(iya_oidc_pep_built() == 1, "this build has the PEP");
  std::string raw = iya::Stringify(CentralConfig(pep_key, server.origin()));
  iya_oidc_error err{};
  iya_oidc_rp *handle = nullptr;
  int rc = iya_oidc_create(raw.c_str(), &handle, &err);
  Expect(rc == IYA_OIDC_OK && handle, std::string("c create ") + err.message);
  g_c_session = "{\"subject\":\"person-1\",\"claims_json\":\"{\\\"sub\\\":\\\"person-1\\\",\\\"username\\\":\\\"carol\\\"}\"}";
  iya_oidc_session_store c_store{nullptr, CGet, CPut, CRemove};
  Expect(iya_oidc_set_session_store(handle, &c_store, &err) == IYA_OIDC_OK, "c session store");
  char *c_key = iya_oidc_session_store_key(handle, "c-session");
  g_c_key = c_key ? c_key : "";
  iya_oidc_string_free(c_key);
  iya_oidc_access c_access{"read", "order", "42", "{\"method\":\"GET\"}", nullptr, "{\"ip\":\"10.0.0.2\"}"};
  iya_oidc_decision out{};
  pdp.Queue(kPermitWithObligations);
  rc = iya_oidc_decide_session(handle, "c-session", &c_access, nullptr, &out, &err);
  Expect(rc == IYA_OIDC_OK, std::string("c decide_session ") + err.message);
  ExpectEq(out.kind, "permit", "c session permit");
  Expect(out.http_status == 200 && out.permit == 1, "c permit is 200");
  Expect(out.obligations_json && iya::Parse(out.obligations_json).a.size() == 1, "c obligations_json");
  if (out.obligations_json) {
    iya::J list = iya::Parse(out.obligations_json);
    ExpectEq(Field(list.a[0], "type"), "step-up", "c obligation type");
    ExpectEq(Field(*list.a[0].find("properties"), "acr_value"), "phr", "c obligation properties");
  }
  Expect(out.advice_json && iya::Parse(out.advice_json).a.size() == 1, "c advice_json");
  iya::J c_body = iya::Parse(pdp.Last());
  ExpectEq(Field(*c_body.find("subject"), "id"), "carol", "c session subject");
  ExpectEq(Field(*c_body.find("context"), "ip"), "10.0.0.2", "c context sent");
  iya_oidc_decision_free(&out);
  Expect(!out.obligations_json && !out.advice_json, "decision_free clears");
  iya_oidc_decision_free(&out);

  before = pdp.Asked();
  rc = iya_oidc_decide_session(handle, "nobody", &c_access, nullptr, &out, &err);
  Expect(rc == IYA_OIDC_OK, "c unknown session");
  ExpectEq(out.kind, "deny", "c unknown session is deny");
  Expect(out.obligations_json && std::string(out.obligations_json) == "[]", "c deny has no obligations");
  Expect(pdp.Asked() == before, "c unknown session not asked about");
  iya_oidc_decision_free(&out);

  pdp.Queue("{\"decision\":false}");
  rc = iya_oidc_decide_access(handle, nullptr, &c_access, nullptr, &out, &err);
  Expect(rc == IYA_OIDC_OK, "c decide_access");
  ExpectEq(out.kind, "deny", "c no login is deny");
  iya_oidc_decision_free(&out);

  iya_oidc_access c_bad{"read", "order", "42", "not json", nullptr, nullptr};
  rc = iya_oidc_decide_access(handle, nullptr, &c_bad, nullptr, &out, &err);
  Expect(rc == IYA_OIDC_ERR_CONFIG, "c bad access json is config");
  Expect(std::string(err.message).find("action_properties_json") != std::string::npos, "c bad access names it");
  Expect(out.permit == 0 && !out.obligations_json, "c failure leaves no permit");
  rc = iya_oidc_decide_access(handle, nullptr, nullptr, nullptr, &out, &err);
  Expect(rc == IYA_OIDC_ERR_CONFIG, "c access required");

  // The old form still answers, and leaves the lists NULL.
  rc = iya_oidc_decide(handle, nullptr, "read", "order", "42", nullptr, &out, &err);
  Expect(rc == IYA_OIDC_OK && std::string(out.kind) == "deny" && !out.obligations_json && !out.advice_json,
         "c decide keeps its shape");

  char *status_json = nullptr;
  rc = iya_oidc_pep_status(handle, &status_json, &err);
  Expect(rc == IYA_OIDC_OK && status_json, "c pep_status");
  if (status_json) {
    iya::J c_status = iya::Parse(status_json);
    ExpectEq(Field(c_status, "mode"), "central", "c status mode");
    ExpectEq(Field(c_status, "name"), "pep-demo", "c status name");
    Expect(std::string(status_json).find("BEGIN") == std::string::npos, "c status holds no PEM");
    iya_oidc_string_free(status_json);
  }

  // Receiver options.
  iya_oidc_receiver_options options;
  std::memset(&options, 0x5a, sizeof options);
  iya_oidc_receiver_options_init(&options);
  Expect(options.add_subjects == 1 && !options.transmitter && !options.pep_of && options.poll_interval_ms == 0,
         "options_init defaults");
  options.transmitter = "http://127.0.0.1:9";
  options.pep_of = handle;
  options.tls_cert = "cert.pem";
  iya_oidc_receiver *rx = nullptr;
  rc = iya_oidc_receiver_create(&options, nullptr, nullptr, &rx, &err);
  Expect(rc == IYA_OIDC_ERR_CONFIG && !rx, "tls_cert is refused");
  options.tls_cert = nullptr;
  options.tls_key = "key.pem";
  rc = iya_oidc_receiver_create(&options, nullptr, nullptr, &rx, &err);
  Expect(rc == IYA_OIDC_ERR_CONFIG && !rx, "tls_key is refused");
  options.tls_key = nullptr;
  options.tls_ca = "/nonexistent/ca.pem";
  rc = iya_oidc_receiver_create(&options, nullptr, nullptr, &rx, &err);
  Expect(rc == IYA_OIDC_ERR_CONFIG && !rx, "an unreadable tls_ca is refused");
  options.tls_ca = nullptr;
  rc = iya_oidc_receiver_create(&options, nullptr, nullptr, &rx, &err);
  Expect(rc == IYA_OIDC_OK && rx, std::string("receiver_create ") + err.message);
  iya_oidc_receiver_free(rx);
  options.transmitter = "ftp://nowhere";
  rx = nullptr;
  rc = iya_oidc_receiver_create(&options, nullptr, nullptr, &rx, &err);
  Expect(rc == IYA_OIDC_ERR_CONFIG && !rx, "a bad transmitter is refused");
  iya_oidc_rp_free(handle);

  rp.reset();
  server.Stop();
}

void TestReceiverOptionsReachTheTransmitter(const std::string &pep_key) {
  // add_subjects 0 from the C options sends no Add Subject; pep_of makes the
  // receiver ask for the PEP's event and report the stream to its PEP.
  Transmitter server(Transmitter::Mode::Create);
  server.custom = [](const Hit &hit, int &, std::string &body) {
    if (hit.path != "/token") return false;
    body = "{\"access_token\":\"ssf-token\",\"token_type\":\"Bearer\",\"expires_in\":300}";
    return true;
  };
  server.Start();
  iya::J cfg = Base(false);
  iya::J meta = Metadata(false);
  meta.set("token_endpoint", iya::J::str(server.origin() + "/token"));
  cfg.set("metadata", meta);
  cfg.set("pep", PepSection(pep_key, true));
  std::string raw = iya::Stringify(cfg);
  iya_oidc_error err{};
  iya_oidc_rp *handle = nullptr;
  int rc = iya_oidc_create(raw.c_str(), &handle, &err);
  Expect(rc == IYA_OIDC_OK && handle, std::string("options rp ") + err.message);
  iya_oidc_receiver_options options;
  iya_oidc_receiver_options_init(&options);
  std::string transmitter = server.origin();
  options.transmitter = transmitter.c_str();
  options.pep_of = handle;
  options.add_subjects = 0;
  options.poll_interval_ms = 60000;
  options.description = "options test";
  iya_oidc_receiver *rx = nullptr;
  rc = iya_oidc_receiver_create(&options, nullptr, nullptr, &rx, &err);
  Expect(rc == IYA_OIDC_OK && rx, std::string("options receiver ") + err.message);
  if (rx) {
    Expect(iya_oidc_receiver_track(rx, "local-9", "person-9", "", "", &err) == IYA_OIDC_OK, "track");
    rc = iya_oidc_receiver_start(rx, &err);
    Expect(rc == IYA_OIDC_OK, std::string("options start ") + err.message);
    auto hits = server.Hits();
    Expect(CountMethod(hits, "POST", "/add") == 0, "add_subjects 0 sends no Add Subject");
    bool asked_event = false;
    bool described = false;
    for (const Hit &hit : hits) {
      if (hit.path == "/ssf/stream" && hit.method == "POST") {
        asked_event = hit.body.find("pep-policies-changed") != std::string::npos;
        described = hit.body.find("options test") != std::string::npos;
      }
    }
    Expect(asked_event, "pep_of asks for the PEP's event");
    Expect(described, "description is sent");
    char *status_json = nullptr;
    Expect(iya_oidc_pep_status(handle, &status_json, &err) == IYA_OIDC_OK && status_json, "options status");
    if (status_json) {
      ExpectEq(Field(iya::Parse(status_json), "eventStream"), "requested", "the stream is reported to pep_of's PEP");
      iya_oidc_string_free(status_json);
    }
    iya_oidc_receiver_stop(rx);
    iya_oidc_receiver_free(rx);
  }
  iya_oidc_rp_free(handle);
  server.Stop();
}

}  // namespace

int main() {
  try {
    std::string pep_key = TempKey(PrivatePem());
    std::string other = TempKey(PrivatePem());
    std::string cert = SelfSignedCert();
    TestResolve();
    TestRefusals(pep_key, other);
    TestNoPep();
    TestStartAndDecide(pep_key, cert);
    TestReceiver(pep_key);
    TestObligationsAdviceAndAccess(pep_key);
    TestReceiverOptionsReachTheTransmitter(pep_key);
    ::unlink(pep_key.c_str());
    ::unlink(other.c_str());
  } catch (const std::exception &e) {
    Fail(std::string("exception ") + e.what());
  }
  if (g_failed) {
    std::fprintf(stderr, "%d pep check(s) failed\n", g_failed);
    return 1;
  }
  std::printf("pep checks passed\n");
  return 0;
}

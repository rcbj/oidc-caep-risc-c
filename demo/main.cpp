// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "iya/oidc.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <sys/time.h>

#include <cctype>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "b64.hpp"
#include "http.hpp"
#include "json.hpp"
#include "util.hpp"

#include <stdexcept>

#ifdef IYA_OIDC_DEMO_FLOW
namespace iya_demo_flow {
struct Answer {
  int status = 0;
  std::string location;
  std::string body;
};
void Prepare(const std::string &config_path);
void Seed(const std::string &sid, const iya::Login &login);
Answer Call(const std::string &method, const std::string &target, const std::string &sid);
void Shutdown();
}  // namespace iya_demo_flow
#endif

namespace {

const char *kSession = "oidc_caep_risc_c_sid";
const char *kTxn = "oidc_caep_risc_c_txn";

struct Session {
  iya::Login login;
  double expires = 0;
  // The last UserInfo document. The heading's username comes from here.
  std::string userinfo_json;
};

// One accepted Shared Signals event, for GET /live-status. Never a token.
struct LiveEvent {
  std::string type;
  std::string jti;
};

const char *kSessionRevoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";

struct Req {
  std::string method;
  std::string path;
  std::string query;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string header(const std::string &name) const {
    std::string want = name;
    for (char &c : want) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    for (const auto &kv : headers) {
      std::string got = kv.first;
      for (char &c : got) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
      if (got == want) return kv.second;
    }
    return {};
  }
};

std::string Lower(std::string s) {
  for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

bool WriteAll(int fd, const std::string &data) {
  size_t off = 0;
  while (off < data.size()) {
    ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
    if (n <= 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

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
  auto sp2 = start.find(' ', sp1 == std::string::npos ? 0 : sp1 + 1);
  if (sp1 == std::string::npos) return false;
  req.method = start.substr(0, sp1);
  std::string target = sp2 == std::string::npos ? start.substr(sp1 + 1) : start.substr(sp1 + 1, sp2 - sp1 - 1);
  auto q = target.find('?');
  if (q == std::string::npos) req.path = target;
  else {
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
  return true;
}

std::string HtmlEscape(const std::string &s) {
  std::string out;
  for (unsigned char c : s) {
    if (c == '&') out += "&amp;";
    else if (c == '<') out += "&lt;";
    else if (c == '>') out += "&gt;";
    else if (c == '"') out += "&quot;";
    else out.push_back(static_cast<char>(c));
  }
  return out;
}

std::string JsonString(const std::string &json, const char *key) {
  if (json.empty()) return {};
  try {
    iya::J doc = iya::Parse(json);
    const iya::J *value = doc.find(key);
    if (value && value->type == iya::JType::String && !value->s.empty()) return value->s;
  } catch (const std::exception &) {
  }
  return {};
}

// UserInfo's username, then preferred_username, then sub. The login's own
// fields are the fallback when UserInfo has not answered.
std::string DisplayName(const Session &sess) {
  std::string who = JsonString(sess.userinfo_json, "username");
  if (who.empty()) who = JsonString(sess.userinfo_json, "preferred_username");
  if (who.empty()) who = JsonString(sess.userinfo_json, "sub");
  if (who.empty()) who = sess.login.preferred_username;
  if (who.empty()) who = sess.login.email;
  if (who.empty()) who = sess.login.subject;
  return who;
}

std::string Page(const std::string &title, const std::string &body, const std::string &account = {}) {
  std::string menu;
  if (!account.empty()) {
    menu = "<details class=\"acct-menu\"><summary>" + HtmlEscape(account) +
           "</summary><div role=\"menu\"><a role=\"menuitem\" href=\"/login?prompt=login\">Sign in with another account</a>"
           "<form method=\"post\" action=\"/logout\"><button type=\"submit\">Sign out</button></form></div></details>";
  }
  std::string nav =
      "<nav class=\"site-nav\"><a href=\"/attribute-protected\">Attribute-protected</a> "
      "<a href=\"/orders/42\">Order 42</a></nav>";
  return "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>" +
         HtmlEscape(title) +
         "</title><link rel=\"stylesheet\" href=\"/styles.css\"></head>\n<body><header class=\"topbar\"><a href=\"/\">oidc-caep-risc-c demo</a>" +
         nav + menu + "</header><main>\n" + body +
         "\n</main><footer>A traditional web application signing in with OpenID Connect through oidc-caep-risc-c.</footer></body>\n</html>\n";
}

int EnvPort() {
  const char *raw = std::getenv("PORT");
  if (!raw || !*raw) return 3000;
  std::string text = raw;
  char *end = nullptr;
  long port = std::strtol(text.c_str(), &end, 10);
  if (!end || *end || port < 1 || port > 65535 || std::to_string(port) != text) return 3000;
  return static_cast<int>(port);
}

std::string ReadPath(const std::string &path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return {};
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

std::string OnPort(const std::string &raw, int port) {
  iya::URL u;
  if (!iya::ParseURL(raw, u)) return raw;
  if (!iya::IsLoopback(u.hostname())) return raw;
  u.port = std::to_string(port);
  if (u.path.empty()) u.path = "/";
  return u.str();
}

std::string MoveOrigin(const std::string &value, const std::string &public_url) {
  std::string base_text = public_url;
  if (base_text.empty() || base_text.back() != '/') base_text.push_back('/');
  iya::URL base;
  iya::URL nxt;
  if (!iya::ParseURL(base_text, base) || !iya::ParseURL(value, nxt)) return value;
  nxt.scheme = base.scheme;
  nxt.host = base.host;
  nxt.port = base.port;
  if (nxt.path.empty()) nxt.path = "/";
  return nxt.str();
}

void ApplyRedirects(iya::J &raw, int port, const std::string &public_url, bool given) {
  std::string redirect = iya::Trim(iya::Sprint(raw.find("redirectUri")));
  bool snake_redirect = false;
  if (redirect.empty()) {
    redirect = iya::Trim(iya::Sprint(raw.find("redirect_uri")));
    snake_redirect = raw.find("redirect_uri") != nullptr;
  }
  std::string post = iya::Trim(iya::Sprint(raw.find("postLogoutRedirectUri")));
  bool snake_post = false;
  if (post.empty()) {
    post = iya::Trim(iya::Sprint(raw.find("post_logout_redirect_uri")));
    snake_post = raw.find("post_logout_redirect_uri") && !raw.find("postLogoutRedirectUri");
  }
  std::string moved_r = redirect;
  std::string moved_p = post;
  if (given && !public_url.empty()) {
    moved_r = MoveOrigin(redirect, public_url);
    moved_p = MoveOrigin(post, public_url);
  } else if (port > 0) {
    moved_r = OnPort(redirect, port);
    moved_p = OnPort(post, port);
  }
  if (raw.find("redirectUri") || !snake_redirect) raw.set("redirectUri", iya::J::str(moved_r));
  else raw.set("redirect_uri", iya::J::str(moved_r));
  if (!post.empty() || raw.find("postLogoutRedirectUri") || raw.find("post_logout_redirect_uri")) {
    if (snake_post) raw.set("post_logout_redirect_uri", iya::J::str(moved_p));
    else raw.set("postLogoutRedirectUri", iya::J::str(moved_p));
  }
}

std::map<std::string, std::string> QueryMap(const std::string &query) {
  std::map<std::string, std::string> out;
  size_t i = 0;
  while (i < query.size()) {
    auto amp = query.find('&', i);
    std::string pair = query.substr(i, amp == std::string::npos ? std::string::npos : amp - i);
    auto eq = pair.find('=');
    std::string key = eq == std::string::npos ? pair : pair.substr(0, eq);
    std::string val = eq == std::string::npos ? std::string() : pair.substr(eq + 1);
    std::string dk;
    std::string dv;
    auto dec = [](const std::string &in) {
      std::string o;
      for (size_t n = 0; n < in.size(); n++) {
        if (in[n] == '+') {
          o.push_back(' ');
          continue;
        }
        if (in[n] == '%' && n + 2 < in.size()) {
          int v = 0;
          if (std::sscanf(in.c_str() + n + 1, "%2x", &v) == 1) {
            o.push_back(static_cast<char>(v));
            n += 2;
            continue;
          }
        }
        o.push_back(in[n]);
      }
      return o;
    };
    dk = dec(key);
    dv = dec(val);
    if (!out.count(dk)) out[dk] = dv;
    if (amp == std::string::npos) break;
    i = amp + 1;
  }
  return out;
}

std::string ChosenTab(const std::string &query) {
  auto values = QueryMap(query);
  auto found = values.find("tab");
  if (found == values.end()) return "identity";
  if (found->second == "events" || found->second == "pep") return found->second;
  return "identity";
}

std::string QueryOne(const std::string &query, const std::string &key) {
  auto values = QueryMap(query);
  auto found = values.find(key);
  return found == values.end() ? std::string() : found->second;
}

std::string SectionTabs(const std::string &active, size_t count) {
  auto link = [&](const std::string &id, const std::string &label) {
    std::string selected = id == active ? "true" : "false";
    return "<a class=\"page-tab\" role=\"tab\" href=\"/?tab=" + id + "\" aria-selected=\"" + selected + "\">" + label + "</a>";
  };
  std::string shown = count == 0 ? std::string() : std::to_string(count);
  std::string events = "CAEP &amp; RISC events <span class=\"count\" id=\"signal-count\">" + shown + "</span>";
  return "<nav class=\"page-tabs\" role=\"tablist\" aria-label=\"Sections\">" + link("identity", "Identity") +
         link("events", events) + link("pep", "Policy enforcement") + "</nav>";
}

std::string Dash() { return "\u2014"; }

std::string FormatMillis(uint64_t ms, bool ago) {
  uint64_t s = ms / 1000;
  if (s == 0) return ago ? "just now" : "now";
  std::string text;
  if (s < 120) text = std::to_string(s) + " s";
  else if (s < 7200) text = std::to_string(s / 60) + " min " + std::to_string(s % 60) + " s";
  else text = std::to_string(s / 3600) + " h " + std::to_string((s % 3600) / 60) + " min";
  return ago ? text + " ago" : "in " + text;
}

std::string FormatMicros(uint64_t micros) {
  if (micros >= 1000) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.1f ms", static_cast<double>(micros) / 1000.0);
    return buf;
  }
  return std::to_string(micros) + " \u00b5s";
}

bool AsU64(const iya::J *v, uint64_t &out) {
  if (!v) return false;
  if (v->type == iya::JType::Int) {
    if (v->i < 0) return false;
    out = static_cast<uint64_t>(v->i);
    return true;
  }
  if (v->type == iya::JType::Float) {
    if (!(v->d >= 0.0) || v->d > static_cast<double>(UINT64_MAX)) return false;
    auto n = static_cast<uint64_t>(v->d);
    if (static_cast<double>(n) != v->d) return false;
    out = n;
    return true;
  }
  return false;
}

const iya::J *Pick(const iya::J &status, const char *primary, const char *fallback = nullptr) {
  const iya::J *v = status.type == iya::JType::Object ? status.find(primary) : nullptr;
  if (v && v->type != iya::JType::Null) return v;
  if (!fallback || status.type != iya::JType::Object) return v;
  const iya::J *w = status.find(fallback);
  if (w && w->type != iya::JType::Null) return w;
  return v ? v : w;
}

std::string Show(const iya::J *v) {
  if (!v || v->type == iya::JType::Null) return Dash();
  if (v->type == iya::JType::Bool) return v->b ? "yes" : "no";
  if (v->type == iya::JType::String) return v->s.empty() ? Dash() : v->s;
  uint64_t n = 0;
  if (AsU64(v, n)) return std::to_string(n);
  if (v->type == iya::JType::Int) return std::to_string(v->i);
  return Dash();
}

std::string ShowKey(const iya::J &status, const char *key) { return Show(Pick(status, key)); }

std::string RawString(const iya::J *v) {
  if (!v || v->type != iya::JType::String) return {};
  return v->s;
}

std::string Ago(const iya::J &status, const char *ms_key, const char *plain, bool ago) {
  uint64_t n = 0;
  if (!AsU64(Pick(status, ms_key, plain), n)) return Dash();
  return FormatMillis(n, ago);
}

std::string MicrosOf(const iya::J &status, const char *key) {
  uint64_t n = 0;
  if (!AsU64(Pick(status, key), n)) return Dash();
  return FormatMicros(n);
}

std::string PepRow(const std::string &label, const std::string &value) {
  return "<tr><th>" + HtmlEscape(label) + "</th><td>" + HtmlEscape(value) + "</td></tr>";
}

std::string PepPane(const char *id, const char *title, const std::string &rows) {
  return std::string("<details class=\"card pane\" id=\"") + id + "\" open><summary><h2>" + HtmlEscape(title) +
         "</h2></summary><table class=\"facts\">" + rows + "</table></details>";
}

// Denied is the refused counter alone. Unavailable is its own row.
std::string PolicyPanes(const iya::J &status) {
  bool local = RawString(Pick(status, "mode")) == "local";
  std::string decisions;
  decisions += PepRow("Decisions", ShowKey(status, "decisions"));
  decisions += PepRow("Allowed", ShowKey(status, "allowed"));
  decisions += PepRow("Denied", ShowKey(status, "refused"));
  decisions += PepRow("Unavailable (no decision; refused)", ShowKey(status, "unavailable"));
  decisions += PepRow("Stopped by an obligation", ShowKey(status, "undischargeable"));
  decisions += PepRow("Mean time per decision", MicrosOf(status, "meanDecisionMicros"));
  decisions += PepRow("Slowest decision", MicrosOf(status, "maxDecisionMicros"));
  if (!local) {
    decisions += PepRow("Permit cache", ShowKey(status, "permitCacheEntries") + " held, " + ShowKey(status, "permitCacheHits") +
                                            " answered from it");
  }
  std::string policy;
  policy += PepRow("Policies held", local ? ShowKey(status, "policyCount") : "\u2014 (central mode: iya-sts decides)");
  policy += PepRow("Last policy update", Ago(status, "sincePolicyUpdateMs", "sincePolicyUpdate", true));
  policy += PepRow("Last pull (changed or not)", Ago(status, "sinceLastPullMs", "sinceLastPull", true));
  policy += PepRow("Next scheduled pull", Ago(status, "untilNextPullMs", "untilNextPull", false));
  policy += PepRow("Pulls", ShowKey(status, "pulls") + " (" + ShowKey(status, "pullsChanged") + " brought changes, " +
                                 ShowKey(status, "pullFailures") + " failed)");
  policy += PepRow("Policy-change events", ShowKey(status, "eventsReceived") + " acted on, " + ShowKey(status, "eventsIgnored") +
                                               " for another PEP; last " + Ago(status, "sinceLastEventMs", "sinceLastEvent", true));
  policy += PepRow("Catalogue claims sent", ShowKey(status, "catalogueSubjectProperties"));
  if (local) policy += PepRow("Policy set version", ShowKey(status, "syncToken"));
  policy += PepRow("Catalogue version", ShowKey(status, "catalogueToken"));
  std::string up = Ago(status, "uptimeMs", "uptime", false);
  if (up.compare(0, 3, "in ") == 0) up.erase(0, 3);
  std::string pep;
  pep += PepRow("Name", ShowKey(status, "name"));
  pep += PepRow("Mode", ShowKey(status, "mode"));
  pep += PepRow("Application", ShowKey(status, "application"));
  pep += PepRow("iya-sts", ShowKey(status, "pdpUrl"));
  pep += PepRow("Registered", ShowKey(status, "registered"));
  pep += PepRow("Running", ShowKey(status, "running") + " (up " + up + ")");
  pep += PepRow("Policy-change events on the stream", ShowKey(status, "eventStream"));
  pep += PepRow("Protocol version", ShowKey(status, "protocolVersion"));
  pep += PepRow("Key thumbprint", ShowKey(status, "keyThumbprint"));
  std::string control;
  control += PepRow("Heartbeats", ShowKey(status, "heartbeats") + " (" + ShowKey(status, "heartbeatFailures") + " failed)");
  control += PepRow("Last heartbeat", Ago(status, "sinceLastHeartbeatMs", "sinceLastHeartbeat", true));
  control += PepRow("Next heartbeat", Ago(status, "untilNextHeartbeatMs", "untilNextHeartbeat", false));
  control += PepRow("Registrations", ShowKey(status, "registrations"));
  control += PepRow("Decision records", ShowKey(status, "recordsQueued") + " queued, " + ShowKey(status, "recordsShipped") +
                                            " sent, " + ShowKey(status, "recordsDropped") + " dropped");
  std::string out = "<h2>Policy enforcement</h2>";
  std::string err = RawString(Pick(status, "lastError"));
  if (!err.empty()) {
    out += "<details class=\"card pane\" id=\"pep-problems\" open><summary><h2>Problems</h2></summary><p class=\"problem\">" +
           HtmlEscape(err) + "</p></details>";
  }
  out += PepPane("pep-decisions", "Decisions", decisions);
  out += PepPane("pep-cached-policy", "Cached policy", policy);
  out += PepPane("pep-the-pep", "The PEP", pep);
  out += PepPane("pep-control-plane", "Control plane", control);
  return out;
}

std::string CookieValue(const Req &req, const std::string &name) {
  std::string header = req.header("Cookie");
  size_t i = 0;
  while (i < header.size()) {
    while (i < header.size() && (header[i] == ' ' || header[i] == ';')) i++;
    auto eq = header.find('=', i);
    auto semi = header.find(';', i);
    if (eq == std::string::npos || (semi != std::string::npos && eq > semi)) break;
    std::string key = header.substr(i, eq - i);
    size_t vend = semi == std::string::npos ? header.size() : semi;
    std::string val = header.substr(eq + 1, vend - eq - 1);
    if (key == name) return val;
    if (semi == std::string::npos) break;
    i = semi + 1;
  }
  return {};
}

struct App {
  std::mutex mu;
  std::map<std::string, Session> sessions;
  std::string secret;
  bool secure_cookies = true;
  std::string config_path;
  std::string public_url;
  bool public_given = false;
  std::unique_ptr<iya::RelyingParty> rp;
  std::string rp_err;
  bool loaded = false;
  std::string receiver_state;
  std::unique_ptr<iya::SignalsReceiver> receiver;
  std::vector<LiveEvent> events;

  std::string Mac(const std::string &value) const {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()), reinterpret_cast<const unsigned char *>(value.data()),
         value.size(), md, &len);
    return iya::B64URLEncode(md, len);
  }

  std::string Seal(const std::map<std::string, std::string> &value) const {
    iya::J doc = iya::J::obj();
    for (const auto &kv : value) doc.set(kv.first, iya::J::str(kv.second));
    std::string body = iya::B64URLEncode(iya::Stringify(doc));
    return body + "." + Mac(body);
  }

  std::map<std::string, std::string> Unseal(const std::string &token) const {
    auto dot = token.find('.');
    if (token.empty() || dot == std::string::npos) return {};
    std::string body = token.substr(0, dot);
    std::string tag = token.substr(dot + 1);
    std::string expect = Mac(body);
    if (expect.size() != tag.size() || CRYPTO_memcmp(expect.data(), tag.data(), expect.size()) != 0) return {};
    try {
      auto raw = iya::B64URLDecode(body, "cookie");
      iya::J doc = iya::Parse(std::string(raw.begin(), raw.end()));
      if (doc.type != iya::JType::Object) return {};
      std::map<std::string, std::string> out;
      for (const auto &kv : doc.o)
        if (kv.second.type == iya::JType::String) out[kv.first] = kv.second.s;
      return out;
    } catch (const std::exception &) {
      return {};
    }
  }

  std::string Cookie(const std::string &name, const std::string &value, const std::string &path, int max_age) const {
    std::string out = name + "=" + value + "; Path=" + path + "; HttpOnly; SameSite=Lax";
    if (secure_cookies) out += "; Secure";
    if (max_age >= 0) out += "; Max-Age=" + std::to_string(max_age);
    return out;
  }

  void Send(int fd, int status, const std::string &body, const std::string &type, const std::vector<std::string> &cookies) {
    std::string reason = status == 200 ? "OK" : status == 302 ? "Found" : status == 303 ? "See Other" : status == 400 ? "Bad Request" : status == 401 ? "Unauthorized" : status == 403 ? "Forbidden" : status == 404 ? "Not Found" : "Error";
    std::ostringstream msg;
    msg << "HTTP/1.1 " << status << " " << reason << "\r\n";
    msg << "Content-Type: " << type << "\r\n";
    msg << "Cache-Control: no-store\r\n";
    msg << "Referrer-Policy: no-referrer\r\n";
    msg << "X-Content-Type-Options: nosniff\r\n";
    msg << "X-Frame-Options: DENY\r\n";
    msg << "Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n";
    for (const auto &cookie : cookies) msg << "Set-Cookie: " << cookie << "\r\n";
    if (status == 302 || status == 303) msg << "Content-Length: 0\r\n\r\n";
    else {
      msg << "Content-Length: " << body.size() << "\r\n\r\n";
      msg << body;
    }
    WriteAll(fd, msg.str());
  }

  void Redirect(int fd, int status, const std::string &location, const std::vector<std::string> &cookies) {
    std::ostringstream msg;
    std::string reason = status == 303 ? "See Other" : "Found";
    msg << "HTTP/1.1 " << status << " " << reason << "\r\n";
    msg << "Location: " << location << "\r\n";
    msg << "Cache-Control: no-store\r\n";
    msg << "Referrer-Policy: no-referrer\r\n";
    msg << "Content-Length: 0\r\n";
    for (const auto &cookie : cookies) msg << "Set-Cookie: " << cookie << "\r\n";
    msg << "\r\n";
    WriteAll(fd, msg.str());
  }

  std::string State() {
    std::lock_guard<std::mutex> lock(mu);
    return receiver_state;
  }

  std::string SessionOf(const Req &req, Session *out) {
    std::string sid = CookieValue(req, kSession);
    std::lock_guard<std::mutex> lock(mu);
    auto it = sessions.find(sid);
    if (it == sessions.end()) return {};
    if (it->second.expires <= iya::NowSec()) {
      sessions.erase(it);
      return {};
    }
    if (out) *out = it->second;
    return sid;
  }

  void StartReceiver(iya::RelyingParty *party) {
    if (party->signals_off() || party->ssf_transmitter().empty() || receiver) {
      if (party->signals_off()) receiver_state = "not configured (signals are off)";
      return;
    }
    int interval = party->poll_interval_ms();
    if (interval <= 0) interval = 5000;
    // Every transmitter call carries the client-credentials token, with a DPoP
    // proof when the provider binds it (and one retry for a DPoP nonce).
    iya::SignalsReceiver::Options opts = iya::SignalsOptionsFor(*party, "ssf.manage");
    opts.poll_interval_ms = interval;
    opts.description = "oidc-caep-risc-c demo (" + party->client_id() + ")";
    try {
      receiver = iya::SignalsReceiver::New(
          party->ssf_transmitter(),
          [this, party](const std::vector<std::string> &ids, const iya::SignalEvent &) {
            {
              std::lock_guard<std::mutex> lock(mu);
              for (const auto &id : ids) sessions.erase(id);
            }
            for (const auto &id : ids) party->RemoveSession(id);
          },
          opts);
      receiver->On("*", [this](const iya::SignalEvent &event) { RememberLiveEvent(event); });
      receiver->Start();
      receiver_state = "polling stream " + receiver->stream_id() + " at " + party->ssf_transmitter();
    } catch (const std::exception &e) {
      receiver.reset();
      receiver_state = std::string("not running: ") + e.what();
      std::fprintf(stderr, "ssf: the receiver did not start: %s\n", e.what());
    }
  }

  // Records an accepted event for /live-status (every signed-in user sees every
  // event). The receiver ends a session only when the event names one it
  // tracks; a session-revoked whose provider session matched none (iya-sts
  // names its own session id) is matched here on the person or the email the
  // event names, and ends only those people's sessions, never anyone else's.
  // The receiver calls this on its poll thread; Untrack and RemoveSession run
  // after mu is released, since Untrack may call the transmitter.
  void RememberLiveEvent(const iya::SignalEvent &event) {
    std::vector<std::string> ended;
    iya::SignalsReceiver *rx = nullptr;
    iya::RelyingParty *party = nullptr;
    {
      std::lock_guard<std::mutex> lock(mu);
      events.push_back(LiveEvent{event.type, event.jti});
      if (event.type != kSessionRevoked || !event.sessions.empty()) return;
      auto person = event.subject.find("person");
      auto email = event.subject.find("email");
      std::string want_person = person == event.subject.end() ? std::string() : person->second;
      std::string want_email = email == event.subject.end() ? std::string() : Lower(email->second);
      if (want_person.empty() && want_email.empty()) return;
      for (auto it = sessions.begin(); it != sessions.end();) {
        const iya::Login &who = it->second.login;
        bool match = (!want_person.empty() && who.subject == want_person) ||
                     (!want_email.empty() && !who.email.empty() && Lower(who.email) == want_email);
        if (match) {
          ended.push_back(it->first);
          it = sessions.erase(it);
        } else {
          ++it;
        }
      }
      rx = receiver.get();
      party = rp.get();
    }
    for (const auto &sid : ended) {
      if (rx) rx->Untrack(sid);
      if (party) party->RemoveSession(sid);
    }
  }

  // Asks UserInfo and keeps the document on the session. A failure leaves the last one.
  std::string FetchUserInfo(iya::RelyingParty *party, const std::string &sid, Session &sess) {
    if (!party || sid.empty() || sess.login.subject.empty()) return sess.userinfo_json;
    try {
      iya::Access access = party->SessionAccessToken(sid);
      std::string body = party->UserInfo(access.access_token, sess.login.subject);
      if (!body.empty()) {
        std::lock_guard<std::mutex> lock(mu);
        auto it = sessions.find(sid);
        if (it != sessions.end()) it->second.userinfo_json = body;
        sess.userinfo_json = body;
      }
    } catch (const std::exception &) {
    }
    return sess.userinfo_json;
  }

  // {signedIn, subject, receiver, events, username, sub, acr, pep} for
  // scripts/live_iya_sts.py. subject stays preferred_username, then email,
  // then sub. username comes from UserInfo. pep is the PEP status, with no key.
  void LiveStatus(int fd, const Req &req) {
    Session sess;
    std::string sid = SessionOf(req, &sess);
    iya::RelyingParty *party = nullptr;
    {
      std::lock_guard<std::mutex> lock(mu);
      party = Relying();
    }
    if (!sid.empty() && party) FetchUserInfo(party, sid, sess);
    iya::J doc = iya::J::obj();
    doc.set("signedIn", iya::J::boolean(!sid.empty()));
    std::string who;
    if (!sid.empty()) {
      who = sess.login.preferred_username;
      if (who.empty()) who = sess.login.email;
      if (who.empty()) who = sess.login.subject;
    }
    doc.set("subject", who.empty() ? iya::J() : iya::J::str(who));
    std::string username = sid.empty() ? std::string() : DisplayName(sess);
    std::string sub = sid.empty() ? std::string() : sess.login.subject;
    if (sub.empty()) sub = JsonString(sess.userinfo_json, "sub");
    std::string acr = JsonString(sess.userinfo_json, "acr");
    if (acr.empty() && !sid.empty()) acr = sess.login.acr;
    doc.set("username", username.empty() ? iya::J() : iya::J::str(username));
    doc.set("sub", sub.empty() ? iya::J() : iya::J::str(sub));
    doc.set("acr", acr.empty() ? iya::J() : iya::J::str(acr));
    if (party && party->has_pep()) {
      try {
        doc.set("pep", iya::Parse(party->PepStatusJSON()));
      } catch (const std::exception &) {
        doc.set("pep", iya::J::obj());
      }
    } else {
      doc.set("pep", iya::J());
    }
    iya::J list = iya::J::arr();
    {
      std::lock_guard<std::mutex> lock(mu);
      doc.set("receiver", iya::J::str(receiver_state));
      for (const auto &one : events) {
        iya::J item = iya::J::obj();
        item.set("type", iya::J::str(one.type));
        item.set("jti", one.jti.empty() ? iya::J() : iya::J::str(one.jti));
        list.a.push_back(item);
      }
    }
    doc.set("events", list);
    Send(fd, 200, iya::Stringify(doc), "application/json", {});
  }

  iya::RelyingParty *Relying() {
    if (loaded) return rp.get();
    loaded = true;
    try {
      std::string body = iya::ReadFile(config_path);
      iya::J doc = iya::Parse(body);
      if (const char *file = std::getenv("OIDC_METADATA_FILE"); file && *file) {
        doc.set("metadataFile", iya::J::str(file));
        doc.erase("metadataUrl");
        doc.erase("issuer");
      }
      int port = EnvPort();
      ApplyRedirects(doc, port, public_url, public_given);
      std::string redirect = iya::Sprint(doc.find("redirectUri"));
      if (redirect.empty()) redirect = iya::Sprint(doc.find("redirect_uri"));
      if (redirect.empty()) redirect = "http://localhost/";
      iya::URL parsed;
      if (iya::ParseURL(redirect, parsed))
        secure_cookies = parsed.scheme == "https" || parsed.hostname() == "localhost" || parsed.hostname() == "127.0.0.1";
      const iya::J *signals = doc.find("signals");
      if (signals && signals->type == iya::JType::Bool && !signals->b)
        receiver_state = "not configured (signals are off)";
      else {
        const iya::J *ssf = doc.find("ssf");
        if (!ssf || ssf->type != iya::JType::Object || iya::Trim(iya::Sprint(ssf->find("transmitter"))).empty())
          receiver_state = "not configured (no ssf block in the configuration file)";
        else
          receiver_state = "starting";
      }
      std::filesystem::path parent = std::filesystem::absolute(config_path).parent_path();
      std::string resolved = iya::ResolveConfigJSON(iya::Stringify(doc), parent.string());
      rp = iya::RelyingParty::Create(resolved);
      StartReceiver(rp.get());
    } catch (const std::exception &e) {
      rp_err = e.what();
    }
    return rp.get();
  }

  std::string EventsPanel(const std::string &verify) {
    std::vector<LiveEvent> copy;
    std::string state;
    {
      std::lock_guard<std::mutex> lock(mu);
      copy = events;
      state = receiver_state;
    }
    std::string notice;
    if (verify == "sent") {
      notice = "<p class=\"notice\">A verification event was requested; it appears below when the transmitter sends it.</p>";
    } else if (verify == "refused") {
      notice = "<p class=\"problem\">The transmitter refused the verification request.</p>";
    }
    std::string items;
    for (auto it = copy.rbegin(); it != copy.rend(); ++it) {
      items += "<li class=\"log-item\"><p>" + HtmlEscape(it->type) + "</p>";
      if (!it->jti.empty()) items += "<p><small>jti " + HtmlEscape(it->jti) + "</small></p>";
      items += "</li>";
    }
    if (items.empty()) items = "<li class=\"empty\">No CAEP or RISC event yet.</li>";
    return notice + "<p><small>Shared Signals: " + HtmlEscape(state) + "</small></p>" +
           "<form method=\"post\" action=\"/signals/verify\"><button type=\"submit\">Request verification event</button></form>" +
           "<ul class=\"log\" id=\"log\">" + items + "</ul>";
  }

  std::string PolicyPanel() {
    iya::RelyingParty *party = nullptr;
    {
      std::lock_guard<std::mutex> lock(mu);
      party = rp.get();
    }
    if (!party || !party->has_pep())
      return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
    iya::J status;
    try {
      status = iya::Parse(party->PepStatusJSON());
    } catch (const std::exception &) {
      return "<h2>Policy enforcement</h2><p>The policy enforcement point did not report its status.</p>";
    }
    if (status.type != iya::JType::Object)
      return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
    return PolicyPanes(status);
  }

  size_t EventCount() {
    std::lock_guard<std::mutex> lock(mu);
    return events.size();
  }

  void Home(int fd, const Req &req) {
    Session sess;
    std::string sid = SessionOf(req, &sess);
    std::string problem;
    iya::RelyingParty *party = nullptr;
    {
      std::lock_guard<std::mutex> lock(mu);
      party = Relying();
      if (!party) problem = "The relying party is not configured yet: " + rp_err + ". Run scripts/configure_iya_sts.py.";
    }
    std::string token_note;
    if (!sid.empty() && party) {
      // An access token from the session cache (refreshed when it is about to
      // expire), used for UserInfo with a DPoP proof when the token is DPoP-bound.
      iya::Access access;
      bool have = false;
      try {
        access = party->SessionAccessToken(sid);
        have = true;
      } catch (const std::exception &e) {
        // No entry, or the refresh failed: the session is over.
        std::fprintf(stderr, "session: %s\n", e.what());
        iya::SignalsReceiver *rx = nullptr;
        {
          std::lock_guard<std::mutex> lock(mu);
          sessions.erase(sid);
          rx = receiver.get();
        }
        // Untrack may call the transmitter: never under mu.
        if (rx) rx->Untrack(sid);
        sid.clear();
      }
      if (have) {
        try {
          std::string info = party->UserInfo(access.access_token, sess.login.subject);
          if (!info.empty()) {
            std::lock_guard<std::mutex> lock(mu);
            auto it = sessions.find(sid);
            if (it != sessions.end()) it->second.userinfo_json = info;
            sess.userinfo_json = info;
          }
          token_note = "UserInfo confirmed the subject with a " + access.token_type +
                       " access token from the session cache.";
        } catch (const std::exception &e) {
          token_note = std::string("UserInfo was not reached: ") + e.what();
        }
      }
    }
    if (!sid.empty()) {
      std::string who = DisplayName(sess);
      std::string rows;
      for (const auto &row : {std::pair<const char *, std::string>{"Subject", sess.login.subject},
                              {"Issuer", sess.login.issuer},
                              {"Email", sess.login.email},
                              {"Name", sess.login.name},
                              {"Username", sess.login.preferred_username}}) {
        if (row.second.empty()) continue;
        rows += "<tr><th>" + HtmlEscape(row.first) + "</th><td>" + HtmlEscape(row.second) + "</td></tr>";
      }
      std::string tab = ChosenTab(req.query);
      std::string identity = "<table class=\"facts\">" + rows +
                             "</table><p><small>The access token and the refresh token stay in this process. This page does not show them. " +
                             HtmlEscape(token_note) + "</small></p>";
      std::string panel = identity;
      if (tab == "events") panel = EventsPanel(QueryOne(req.query, "verify"));
      else if (tab == "pep") panel = PolicyPanel();
      std::string body = "<h1>Signed in as " + HtmlEscape(who) + "</h1>" + SectionTabs(tab, EventCount()) +
                         "<div role=\"tabpanel\" id=\"panel\" data-tab=\"" + tab + "\">" + panel +
                         "</div><form method=\"post\" action=\"/logout\"><button type=\"submit\">Sign out</button></form>";
      Send(fd, 200, Page("Signed in", body, who), "text/html; charset=utf-8", {});
      return;
    }
    std::string issuer;
    if (party && !party->issuer().empty()) issuer = " of " + HtmlEscape(party->issuer());
    std::string problem_html;
    if (!problem.empty()) problem_html = "<p class=\"problem\">" + HtmlEscape(problem) + "</p>";
    std::string body = "<h1>Sign in with OpenID Connect</h1>" + problem_html +
                       "<p>This application is a confidential client" + issuer +
                       ". It sends the browser to the authorization endpoint (Authorization Code, PKCE S256) and takes the tokens on the back channel.</p><p class=\"buttons\"><a class=\"button primary\" href=\"/login\">Sign in with OpenID Connect</a></p>";
    Send(fd, 200, Page("Sign in", body), "text/html; charset=utf-8", {});
  }

  void Login(int fd, const Req &req) {
    iya::RelyingParty *party = nullptr;
    std::string err;
    {
      std::lock_guard<std::mutex> lock(mu);
      party = Relying();
      err = rp_err;
    }
    if (!party) {
      Send(fd, 500, Page("Error", "<h1>Something went wrong</h1><p class=\"problem\">" + HtmlEscape(err) + "</p>"),
           "text/html; charset=utf-8", {});
      return;
    }
    try {
      iya::AuthorizeOptions opts;
      auto query = QueryMap(req.query);
      auto prompt = query.find("prompt");
      if (prompt != query.end()) opts.prompt = prompt->second;
      iya::Transaction txn = party->Authorize(opts);
      std::map<std::string, std::string> saved = {{"state", txn.state},
                                                  {"nonce", txn.nonce},
                                                  {"code_verifier", txn.code_verifier},
                                                  {"redirect_uri", txn.redirect_uri},
                                                  {"acr_values", txn.acr_values}};
      Redirect(fd, 302, txn.url, {Cookie(kTxn, Seal(saved), "/callback", 600)});
    } catch (const std::exception &e) {
      Send(fd, 500, Page("Error", "<h1>Something went wrong</h1><p class=\"problem\">" + HtmlEscape(e.what()) + "</p>"),
           "text/html; charset=utf-8", {});
    }
  }

  void Callback(int fd, const Req &req) {
    std::string clear = Cookie(kTxn, "", "/callback", 0);
    iya::RelyingParty *party = nullptr;
    std::string err;
    {
      std::lock_guard<std::mutex> lock(mu);
      party = Relying();
      err = rp_err;
    }
    if (!party) {
      Send(fd, 500, Page("Error", "<h1>Something went wrong</h1><p class=\"problem\">" + HtmlEscape(err) + "</p>"),
           "text/html; charset=utf-8", {clear});
      return;
    }
    auto saved = Unseal(CookieValue(req, kTxn));
    if (saved.empty()) {
      Send(fd, 400,
           Page("Sign-in failed",
                "<h1>Sign-in failed</h1><p class=\"problem\">validation: this callback is not a sign-in this browser started</p><p><a href=\"/\">Start again</a></p>"),
           "text/html; charset=utf-8", {clear});
      return;
    }
    iya::Transaction txn;
    txn.state = saved["state"];
    txn.nonce = saved["nonce"];
    txn.code_verifier = saved["code_verifier"];
    txn.redirect_uri = saved["redirect_uri"];
    txn.acr_values = saved["acr_values"];
    try {
      unsigned char buf[32];
      RAND_bytes(buf, sizeof buf);
      std::string sid = iya::B64URLEncode(buf, sizeof buf);
      // The library keeps the tokens in its session cache under the cookie's id.
      iya::Login login = party->Complete(QueryMap(req.query), txn, sid);
      {
        std::lock_guard<std::mutex> lock(mu);
        Session stored;
        stored.login = login;
        stored.expires = iya::NowSec() + 8 * 3600;
        sessions[sid] = stored;
      }
      iya::SignalsReceiver *rx = nullptr;
      {
        std::lock_guard<std::mutex> lock(mu);
        rx = receiver.get();
      }
      // login.email is set only when the provider verified it, so an
      // unverified address is never tracked.
      if (rx) rx->Track(sid, login.subject, login.email, login.sid);
      // A new sign-in in a browser that was already signed in replaces its
      // session: the old one is ended here, not left behind without a cookie.
      std::string previous = CookieValue(req, kSession);
      if (!previous.empty() && previous != sid) {
        bool had = false;
        {
          std::lock_guard<std::mutex> lock(mu);
          had = sessions.erase(previous) > 0;
        }
        if (had) {
          if (rx) rx->Untrack(previous);
          party->RemoveSession(previous);
        }
      }
      Redirect(fd, 303, "/", {clear, Cookie(kSession, sid, "/", 8 * 3600)});
    } catch (const iya::OidcError &e) {
      std::string what = e.code + ": " + e.what();
      Send(fd, 400,
           Page("Sign-in failed", "<h1>Sign-in failed</h1><p class=\"problem\">" + HtmlEscape(what) +
                                      "</p><p><a href=\"/\">Start again</a></p>"),
           "text/html; charset=utf-8", {clear});
    } catch (const std::exception &e) {
      Send(fd, 400,
           Page("Sign-in failed", "<h1>Sign-in failed</h1><p class=\"problem\">" + HtmlEscape(e.what()) +
                                      "</p><p><a href=\"/\">Start again</a></p>"),
           "text/html; charset=utf-8", {clear});
    }
  }

  void Logout(int fd, const Req &req) {
    std::string sid = CookieValue(req, kSession);
    if (!sid.empty()) {
      iya::SignalsReceiver *rx = nullptr;
      iya::RelyingParty *party = nullptr;
      {
        std::lock_guard<std::mutex> lock(mu);
        sessions.erase(sid);
        rx = receiver.get();
        party = rp.get();
      }
      // Untrack may call the transmitter: never under mu.
      if (rx) rx->Untrack(sid);
      if (party) party->RemoveSession(sid);
    }
    Redirect(fd, 303, "/", {Cookie(kSession, "", "/", 0)});
  }

  // 401 before the PEP is asked. No PEP is 403 and Decide is not called.
  // GET is read; any other method on an order is write.
  void Protected(int fd, const Req &req, const std::string &action, const std::string &resource_type,
                 const std::string &resource_id, bool order, const std::string &order_id) {
    Session sess;
    std::string sid = SessionOf(req, &sess);
    if (sid.empty()) {
      Send(fd, 401, Page("Sign in first", "<h1>Sign in first</h1><p><a href=\"/login\">Sign in</a></p>"),
           "text/html; charset=utf-8", {});
      return;
    }
    iya::RelyingParty *party = nullptr;
    {
      std::lock_guard<std::mutex> lock(mu);
      party = Relying();
    }
    if (!party || !party->has_pep()) {
      Send(fd, 403, Page("Not allowed", "<h1>Not allowed</h1><p>No decision could be asked for.</p>"),
           "text/html; charset=utf-8", {});
      return;
    }
    std::string info = FetchUserInfo(party, sid, sess);
    iya::PepDecision decision;
    try {
      decision = party->Decide(sess.login, action, resource_type, resource_id, info);
    } catch (const std::exception &) {
      Send(fd, 403, Page("Not allowed", "<h1>Not allowed</h1><p>No decision could be asked for.</p>"),
           "text/html; charset=utf-8", {});
      return;
    }
    if (decision.permit) {
      if (order) {
        std::string body = "<h1>Order " + HtmlEscape(order_id) + "</h1><p>The PEP permitted <code>" + HtmlEscape(action) +
                           "</code>.</p>";
        Send(fd, decision.http_status, Page("Order " + order_id, body), "text/html; charset=utf-8", {});
        return;
      }
      Send(fd, decision.http_status,
           Page("Allowed", "<h1>Allowed</h1><p>The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.</p>"),
           "text/html; charset=utf-8", {});
      return;
    }
    Send(fd, decision.http_status == 0 ? 403 : decision.http_status,
         Page("Not allowed", "<h1>Not allowed</h1>"), "text/html; charset=utf-8", {});
  }

  void Route(int fd, const Req &req) {
    try {
      if (req.path == "/healthz") {
        Send(fd, 200, "ok", "text/plain", {});
        return;
      }
      if (req.path == "/live-status" && req.method == "GET") {
        LiveStatus(fd, req);
        return;
      }
      if (req.path == "/styles.css" && req.method == "GET") {
        Send(fd, 200, ReadPath("demo/public/styles.css"), "text/css; charset=utf-8", {});
        return;
      }
      if (req.path == "/app.js" && req.method == "GET") {
        Send(fd, 200, ReadPath("demo/public/app.js"), "text/javascript; charset=utf-8", {});
        return;
      }
      if (req.path == "/" && req.method == "GET") {
        Home(fd, req);
        return;
      }
      if (req.path == "/login" && req.method == "GET") {
        Login(fd, req);
        return;
      }
      if (req.path == "/attribute-protected") {
        Protected(fd, req, "read", "attribute-protected", "attr1", false, "");
        return;
      }
      const std::string orders = "/orders/";
      if (req.path.rfind(orders, 0) == 0) {
        std::string id = req.path.substr(orders.size());
        if (!id.empty() && id.find('/') == std::string::npos) {
          bool read = req.method == "GET";
          Protected(fd, req, read ? "read" : "write", "order", id, true, id);
          return;
        }
      }
      if (req.path == "/callback" && req.method == "GET") {
        Callback(fd, req);
        return;
      }
      if (req.path == "/logout" && req.method == "POST") {
        Logout(fd, req);
        return;
      }
      if (req.path == "/signals/verify" && req.method == "POST") {
        Session sess;
        if (SessionOf(req, &sess).empty()) {
          Redirect(fd, 303, "/", {});
          return;
        }
        iya::SignalsReceiver *rx = nullptr;
        {
          std::lock_guard<std::mutex> lock(mu);
          rx = receiver.get();
        }
        std::string outcome = "refused";
        if (rx) {
          try {
            unsigned char buf[8];
            RAND_bytes(buf, sizeof buf);
            rx->Verify(iya::B64URLEncode(buf, sizeof buf));
            try {
              rx->PollOnce();
            } catch (const std::exception &) {
            }
            outcome = "sent";
          } catch (const std::exception &e) {
            std::fprintf(stderr, "ssf: verification request refused: %s\n", e.what());
          }
        }
        Redirect(fd, 303, "/?tab=events&verify=" + outcome, {});
        return;
      }
      Send(fd, 404, Page("Not found", "<h1>Not found</h1>"), "text/html; charset=utf-8", {});
    } catch (const std::exception &e) {
      std::fprintf(stderr, "demo: %s\n", e.what());
      Send(fd, 500, Page("Error", "<h1>Something went wrong</h1><p class=\"problem\">" + HtmlEscape(e.what()) + "</p><p><a href=\"/\">Home</a></p>"),
           "text/html; charset=utf-8", {});
    }
  }
};

#ifdef IYA_OIDC_DEMO_FLOW
App *g_flow_app = nullptr;
std::shared_ptr<iya::MemorySessionStore> g_flow_store;

iya_demo_flow::Answer ParseFlowHttp(const std::string &raw) {
  iya_demo_flow::Answer out;
  auto head_end = raw.find("\r\n\r\n");
  std::string head = head_end == std::string::npos ? raw : raw.substr(0, head_end);
  if (head_end != std::string::npos) out.body = raw.substr(head_end + 4);
  auto line_end = head.find("\r\n");
  std::string start = line_end == std::string::npos ? head : head.substr(0, line_end);
  auto sp1 = start.find(' ');
  auto sp2 = start.find(' ', sp1 == std::string::npos ? 0 : sp1 + 1);
  if (sp1 != std::string::npos) {
    std::string code = sp2 == std::string::npos ? start.substr(sp1 + 1) : start.substr(sp1 + 1, sp2 - sp1 - 1);
    out.status = std::atoi(code.c_str());
  }
  size_t at = line_end == std::string::npos ? head.size() : line_end + 2;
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
      if (name == "location") out.location = value;
    }
    if (next == head.size()) break;
    at = next + 2;
  }
  return out;
}

void FlowPrepare(const std::string &config_path) {
  if (g_flow_app) throw std::runtime_error("demo flow already prepared");
  g_flow_app = new App();
  g_flow_app->secret.assign(32, 's');
  g_flow_app->config_path = config_path;
  std::lock_guard<std::mutex> lock(g_flow_app->mu);
  iya::RelyingParty *party = g_flow_app->Relying();
  if (!party) throw std::runtime_error(g_flow_app->rp_err.empty() ? "the relying party did not start" : g_flow_app->rp_err);
}

void FlowSeed(const std::string &sid, const iya::Login &login) {
  if (!g_flow_app || !g_flow_app->rp) throw std::runtime_error("demo flow is not prepared");
  if (!g_flow_store) {
    g_flow_store = std::make_shared<iya::MemorySessionStore>();
    auto kept = g_flow_store;
    g_flow_app->rp->SetSessionStore(std::move(kept));
  }
  iya::SessionTokens tokens;
  tokens.access_token = "user-access";
  tokens.token_type = "Bearer";
  tokens.subject = login.subject;
  tokens.claims_json = login.claims_json;
  tokens.has_expires = true;
  tokens.expires_at = iya::NowSec() + 3600;
  g_flow_app->rp->PutSession(sid, tokens);
  Session sess;
  sess.login = login;
  sess.expires = iya::NowSec() + 3600;
  std::lock_guard<std::mutex> lock(g_flow_app->mu);
  g_flow_app->sessions[sid] = std::move(sess);
}

iya_demo_flow::Answer FlowCall(const std::string &method, const std::string &target, const std::string &sid) {
  if (!g_flow_app) throw std::runtime_error("demo flow is not prepared");
  int sv[2] = {-1, -1};
  if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) throw std::runtime_error("socketpair failed");
  Req req;
  req.method = method;
  auto q = target.find('?');
  if (q == std::string::npos) req.path = target;
  else {
    req.path = target.substr(0, q);
    req.query = target.substr(q + 1);
  }
  if (!sid.empty()) req.headers.emplace_back("Cookie", std::string(kSession) + "=" + sid);
  std::string raw;
  std::thread reader([&] {
    char buf[4096];
    while (true) {
      ssize_t n = ::recv(sv[1], buf, sizeof buf, 0);
      if (n <= 0) break;
      raw.append(buf, buf + n);
    }
  });
  try {
    g_flow_app->Route(sv[0], req);
  } catch (...) {
    ::shutdown(sv[0], SHUT_WR);
    reader.join();
    ::close(sv[0]);
    ::close(sv[1]);
    throw;
  }
  ::shutdown(sv[0], SHUT_WR);
  reader.join();
  ::close(sv[0]);
  ::close(sv[1]);
  return ParseFlowHttp(raw);
}

void FlowShutdown() {
  if (!g_flow_app) return;
  std::unique_ptr<iya::SignalsReceiver> rx;
  std::unique_ptr<iya::RelyingParty> party;
  {
    std::lock_guard<std::mutex> lock(g_flow_app->mu);
    rx = std::move(g_flow_app->receiver);
    party = std::move(g_flow_app->rp);
  }
  if (rx) rx->Stop();
  rx.reset();
  party.reset();
  delete g_flow_app;
  g_flow_app = nullptr;
  g_flow_store.reset();
}
#endif

}  // namespace

#ifdef IYA_OIDC_DEMO_FLOW
namespace iya_demo_flow {
void Prepare(const std::string &config_path) { FlowPrepare(config_path); }
void Seed(const std::string &sid, const iya::Login &login) { FlowSeed(sid, login); }
Answer Call(const std::string &method, const std::string &target, const std::string &sid) {
  return FlowCall(method, target, sid);
}
void Shutdown() { FlowShutdown(); }
}  // namespace iya_demo_flow
#endif

#ifndef IYA_OIDC_DEMO_NO_MAIN
int main(int argc, char **argv) {
  std::string public_url = std::getenv("PUBLIC_URL") ? std::getenv("PUBLIC_URL") : "";
  bool given = (std::getenv("PUBLIC_URL") && std::getenv("PUBLIC_URL")[0]) ||
               (std::getenv("OIDC_PUBLIC_URL_GIVEN") && std::getenv("OIDC_PUBLIC_URL_GIVEN")[0]);
  std::string config = std::getenv("OIDC_CONFIG") ? std::getenv("OIDC_CONFIG") : "";
  for (int i = 1; i < argc; i++) {
    std::string arg = argv[i];
    auto take = [&](const std::string &name, std::string &dest) {
      if (arg == name && i + 1 < argc) {
        dest = argv[++i];
        return true;
      }
      if (arg.rfind(name + "=", 0) == 0) {
        dest = arg.substr(name.size() + 1);
        return true;
      }
      return false;
    };
    if (take("--public-url", public_url)) {
      given = true;
      continue;
    }
    if (take("--config", config)) {
      setenv("OIDC_CONFIG", config.c_str(), 1);
      continue;
    }
    std::fprintf(stderr, "unknown argument %s\n", arg.c_str());
    return 2;
  }
  while (!public_url.empty() && public_url.back() == '/') public_url.pop_back();
  if (config.empty()) config = "demo/oidc.json";
  std::string secret;
  if (const char *env = std::getenv("SESSION_SECRET"); env && *env) secret = env;
  else {
    unsigned char buf[32];
    RAND_bytes(buf, sizeof buf);
    secret.assign(reinterpret_cast<char *>(buf), sizeof buf);
  }
  App app;
  app.secret = secret;
  app.config_path = config;
  app.public_url = public_url;
  app.public_given = given;
  std::string raw = ReadPath(config);
  if (raw.empty()) std::fprintf(stderr, "cannot read configuration: %s\n", config.c_str());
  else {
    try {
      iya::J doc = iya::Parse(raw);
      ApplyRedirects(doc, EnvPort(), app.public_url, app.public_given);
      std::string redirect = iya::Sprint(doc.find("redirectUri"));
      if (redirect.empty()) redirect = iya::Sprint(doc.find("redirect_uri"));
      if (redirect.empty()) redirect = "http://localhost/";
      iya::URL parsed;
      if (iya::ParseURL(redirect, parsed))
        app.secure_cookies = parsed.scheme == "https" || parsed.hostname() == "localhost" || parsed.hostname() == "127.0.0.1";
    } catch (const std::exception &) {
    }
  }
  int port = EnvPort();
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return 1;
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(static_cast<uint16_t>(port));
  if (bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof addr) != 0 || listen(fd, 64) != 0) {
    std::perror("bind");
    return 1;
  }
  std::printf("oidc-caep-risc-c demo on port %d\n", port);
  std::fflush(stdout);
  // Requests are served concurrently, one thread per connection, at most
  // kMaxConnections at once: accept waits for a slot rather than starting an
  // unbounded number of threads. A client that stops sending or reading is
  // dropped after kIoTimeoutSec, so it cannot hold a slot for ever.
  const int kMaxConnections = 64;
  const int kIoTimeoutSec = 15;
  std::mutex slots_mu;
  std::condition_variable slots_cv;
  int in_use = 0;
  while (true) {
    {
      std::unique_lock<std::mutex> lock(slots_mu);
      slots_cv.wait(lock, [&] { return in_use < kMaxConnections; });
    }
    int client = accept(fd, nullptr, nullptr);
    if (client < 0) continue;
    setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    timeval tv{};
    tv.tv_sec = kIoTimeoutSec;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    {
      std::lock_guard<std::mutex> lock(slots_mu);
      in_use++;
    }
    std::thread([client, &app, &slots_mu, &slots_cv, &in_use] {
      Req req;
      if (ReadReq(client, req)) app.Route(client, req);
      ::close(client);
      std::lock_guard<std::mutex> lock(slots_mu);
      in_use--;
      slots_cv.notify_one();
    }).detach();
  }
}
#endif

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "iya/oidc.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <mutex>
#include <deque>
#include <optional>
#include <set>
#include <thread>
#include <utility>

#include "b64.hpp"
#include "json_names.hpp"
#include "crypto.hpp"
#include "sigalg.hpp"
#include "http.hpp"
#include "json.hpp"
#include "util.hpp"
#include "retry_deadline.hpp"

namespace iya {
namespace {

const char *kCaep = "https://schemas.openid.net/secevent/caep/event-type/";
const char *kRisc = "https://schemas.openid.net/secevent/risc/event-type/";
const char *kSsf = "https://schemas.openid.net/secevent/ssf/event-type/";
const char *kPoll = "urn:ietf:rfc:8936";
// The embedded PEP's nudge (iya-pep's kPoliciesChangedEvent), spelled here so
// the receiver builds without the PEP (IYA_OIDC_PEP=OFF).
const char *kPoliciesChangedEvent = "urn:iya:sts:secevent:event-type:pep-policies-changed";

struct EventName {
  const char *name;
  const char *uri;
};

const EventName kEvents[] = {
    {"sessionRevoked", "https://schemas.openid.net/secevent/caep/event-type/session-revoked"},
    {"tokenClaimsChange", "https://schemas.openid.net/secevent/caep/event-type/token-claims-change"},
    {"credentialChange", "https://schemas.openid.net/secevent/caep/event-type/credential-change"},
    {"assuranceLevelChange", "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change"},
    {"deviceComplianceChange", "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change"},
    {"sessionEstablished", "https://schemas.openid.net/secevent/caep/event-type/session-established"},
    {"sessionPresented", "https://schemas.openid.net/secevent/caep/event-type/session-presented"},
    {"riskLevelChange", "https://schemas.openid.net/secevent/caep/event-type/risk-level-change"},
    {"accountCredentialChangeRequired",
     "https://schemas.openid.net/secevent/risc/event-type/account-credential-change-required"},
    {"accountPurged", "https://schemas.openid.net/secevent/risc/event-type/account-purged"},
    {"accountDisabled", "https://schemas.openid.net/secevent/risc/event-type/account-disabled"},
    {"accountEnabled", "https://schemas.openid.net/secevent/risc/event-type/account-enabled"},
    {"identifierChanged", "https://schemas.openid.net/secevent/risc/event-type/identifier-changed"},
    {"identifierRecycled", "https://schemas.openid.net/secevent/risc/event-type/identifier-recycled"},
    {"credentialCompromise", "https://schemas.openid.net/secevent/risc/event-type/credential-compromise"},
    {"optIn", "https://schemas.openid.net/secevent/risc/event-type/opt-in"},
    {"optOutInitiated", "https://schemas.openid.net/secevent/risc/event-type/opt-out-initiated"},
    {"optOutCancelled", "https://schemas.openid.net/secevent/risc/event-type/opt-out-cancelled"},
    {"optOutEffective", "https://schemas.openid.net/secevent/risc/event-type/opt-out-effective"},
    {"recoveryActivated", "https://schemas.openid.net/secevent/risc/event-type/recovery-activated"},
    {"recoveryInformationChanged", "https://schemas.openid.net/secevent/risc/event-type/recovery-information-changed"},
    {"sessionsRevoked", "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked"},
    {"verification", "https://schemas.openid.net/secevent/ssf/event-type/verification"},
    {"streamUpdated", "https://schemas.openid.net/secevent/ssf/event-type/stream-updated"},
};

const char *EventByName(const char *name) {
  if (!name) return nullptr;
  for (const EventName &one : kEvents)
    if (std::strcmp(one.name, name) == 0) return one.uri;
  return nullptr;
}

std::vector<std::string> DefaultRequested() {
  const char *names[] = {"sessionRevoked", "credentialChange", "assuranceLevelChange", "tokenClaimsChange",
                         "accountDisabled", "accountEnabled", "accountPurged", "credentialCompromise",
                         "sessionsRevoked", "accountCredentialChangeRequired"};
  std::vector<std::string> out;
  for (const char *name : names) out.emplace_back(EventByName(name));
  return out;
}

std::vector<std::string> DefaultEnding() {
  const char *names[] = {"sessionRevoked", "accountDisabled", "accountPurged", "credentialCompromise",
                         "sessionsRevoked"};
  std::vector<std::string> out;
  for (const char *name : names) out.emplace_back(EventByName(name));
  return out;
}

std::string Clip(const std::string &s, size_t n) {
  if (s.size() <= n) return s;
  return s.substr(0, n);
}

std::string CompactOf(const J &doc) {
  if (doc.type == JType::String) return doc.s;
  if (doc.type == JType::Null) return {};
  return Stringify(doc);
}

const J *Present(const J &doc, std::initializer_list<const char *> names) {
  if (doc.type != JType::Object) return nullptr;
  for (const char *name : names) {
    const J *v = doc.find(name);
    if (v && v->type != JType::Null) return v;
  }
  return nullptr;
}

struct Simple {
  std::string sub;
  std::string email;
  std::string opaque;
};

Simple SimpleSubject(const J *identifier, const std::string &issuer) {
  Simple out;
  if (!identifier || identifier->type != JType::Object) return out;
  std::string fmt = Sprint(Present(*identifier, {"format", "subject_type"}));
  if (fmt == "iss_sub") {
    const J *sub = identifier->find("sub");
    const J *iss = identifier->find("iss");
    if (sub && sub->type == JType::String && (!iss || iss->type == JType::Null || Sprint(iss) == issuer))
      out.sub = sub->s;
  } else if (fmt == "email") {
    const J *email = identifier->find("email");
    if (email && email->type == JType::String) out.email = email->s;
  } else if (fmt == "opaque") {
    const J *id = identifier->find("id");
    if (id && id->type == JType::String) out.opaque = id->s;
  } else if (fmt == "aliases") {
    const J *list = identifier->find("identifiers");
    if (!list || list->type != JType::Array) return out;
    for (const J &one : list->a) {
      if (one.type != JType::Object) continue;
      Simple part = SimpleSubject(&one, issuer);
      if (!part.sub.empty()) out.sub = part.sub;
      if (!part.email.empty()) out.email = part.email;
      if (!part.opaque.empty()) out.opaque = part.opaque;
    }
  }
  return out;
}

SubjectFields SubjectOfValue(const J *sub_id, const std::string &issuer) {
  SubjectFields out;
  if (!sub_id || sub_id->type != JType::Object) return out;
  std::string fmt = Sprint(Present(*sub_id, {"format", "subject_type"}));
  const J *user = sub_id->find("user");
  const J *session = sub_id->find("session");
  bool complex = fmt == "complex" || (fmt.empty() && ((user && user->type != JType::Null) || (session && session->type != JType::Null)));
  if (complex) {
    Simple person = SimpleSubject(user && user->type == JType::Object ? user : nullptr, issuer);
    Simple sess = SimpleSubject(session && session->type == JType::Object ? session : nullptr, issuer);
    if (!person.sub.empty()) out.person = person.sub;
    if (!person.email.empty()) out.email = person.email;
    std::string session_id = !sess.opaque.empty() ? sess.opaque : sess.sub;
    if (!session_id.empty()) out.idp_session = session_id;
  } else {
    Simple one = SimpleSubject(sub_id, issuer);
    if (!one.sub.empty()) out.person = one.sub;
    if (!one.email.empty()) out.email = one.email;
  }
  out.count = 0;
  if (!out.person.empty()) out.count++;
  if (!out.email.empty()) out.count++;
  if (!out.idp_session.empty()) out.count++;
  return out;
}

std::vector<std::string> WellKnown(const std::string &issuer, const std::string &suffix) {
  URL u;
  if (!ParseURL(issuer, u)) return {};
  std::string path = u.path;
  while (!path.empty() && path.back() == '/') path.pop_back();
  std::string origin = u.origin();
  std::string inserted = origin + "/.well-known/" + suffix + path;
  std::string appended = origin + path + "/.well-known/" + suffix;
  if (inserted == appended) return {inserted};
  return {inserted, appended};
}

std::string JoinComma(const std::vector<std::string> &parts) {
  std::string out;
  for (size_t i = 0; i < parts.size(); i++) {
    if (i) out += ", ";
    out += parts[i];
  }
  return out;
}

bool Overlaps(const std::vector<std::string> &got, const std::vector<std::string> &want) {
  for (const auto &one : got)
    if (ContainsString(want, one)) return true;
  return false;
}

std::vector<std::string> AudList(const J *value) {
  std::vector<std::string> out;
  if (!value || value->type == JType::Null) return out;
  if (value->type == JType::Array) {
    for (const J &item : value->a) out.push_back(Sprint(item));
    return out;
  }
  std::string text = Sprint(value);
  if (!text.empty()) out.push_back(text);
  return out;
}

struct Verified {
  J header;
  J payload;
};

Verified VerifyToken(const std::string &token, const std::vector<J> &keys) {
  std::vector<std::string> parts;
  size_t start = 0;
  while (start <= token.size()) {
    auto at = token.find('.', start);
    if (at == std::string::npos) {
      parts.push_back(token.substr(start));
      break;
    }
    parts.push_back(token.substr(start, at - start));
    start = at + 1;
  }
  if (parts.size() != 3 || parts[0].empty() || parts[1].empty() || parts[2].empty())
    throw OidcError("signature", "the SET is not a compact JWS");
  std::vector<uint8_t> header_raw;
  std::vector<uint8_t> payload_raw;
  try {
    header_raw = B64URLDecode(parts[0], "header");
  } catch (const std::exception &e) {
    throw OidcError("signature", std::string("the SET's header is not base64url: ") + e.what());
  }
  try {
    payload_raw = B64URLDecode(parts[1], "payload");
  } catch (const std::exception &e) {
    throw OidcError("signature", std::string("the SET's payload is not base64url: ") + e.what());
  }
  J header;
  J payload;
  try {
    header = Parse(std::string(header_raw.begin(), header_raw.end()));
    payload = Parse(std::string(payload_raw.begin(), payload_raw.end()));
  } catch (const std::exception &e) {
    throw OidcError("signature", std::string("the SET's header or payload is not JSON: ") + e.what());
  }
  if (header.type != JType::Object || payload.type != JType::Object)
    throw OidcError("signature", "the SET's header or payload is not a JSON object");
  if (json_names::has_duplicate(std::string(header_raw.begin(), header_raw.end())) ||
      json_names::has_duplicate(std::string(payload_raw.begin(), payload_raw.end())))
    throw OidcError("signature", "the SET's header or payload names a member twice");
  std::string alg = Sprint(header.find("alg"));
  std::string kty = sigalg::jws_kty(alg);
  if (kty.empty()) {
    std::string shown = alg.empty() ? "(no alg)" : alg;
    throw OidcError("signature", "the SET is signed with " + shown + ", which this receiver does not verify (" +
                                     JoinComma(SupportedJWSAlgs()) + ")");
  }
  const J *crit = header.find("crit");
  if (crit && crit->type != JType::Null)
    throw OidcError("signature", "the SET's header has a crit member this receiver does not understand");
  std::string kid;
  const J *kidv = header.find("kid");
  if (kidv && kidv->type == JType::String) kid = kidv->s;
  std::vector<sigalg::Jwk> matched;
  for (const J &jwk : keys) {
    sigalg::Jwk key = SigalgJwk(jwk);
    if (sigalg::jwk_applies(alg, kid, key)) matched.push_back(std::move(key));
  }
  if (matched.empty()) {
    std::string suffix;
    if (!kid.empty()) suffix = " with kid " + kid;
    throw OidcError("signature", "the transmitter publishes no " + kty + " signing key" + suffix);
  }
  std::vector<uint8_t> signature;
  try {
    signature = B64URLDecode(parts[2], "signature");
  } catch (const std::exception &e) {
    throw OidcError("signature", std::string("the SET's signature is not base64url: ") + e.what());
  }
  std::string data = parts[0] + "." + parts[1];
  for (const auto &key : matched) {
    try {
      if (sigalg::verify_jws(alg, key, data, signature.data(), signature.size()))
        return Verified{std::move(header), std::move(payload)};
    } catch (const sigalg::Unavailable &unavailable) {
      throw OidcError("signature", std::string("the SET cannot be verified: ") + unavailable.what());
    }
  }
  throw OidcError("signature", "the SET's signature does not verify against the transmitter's keys");
}

struct SessionIndex {
  int max = 100000;
  std::vector<std::string> order;
  std::vector<std::pair<std::string, J>> sessions;
  std::mutex mu;

  J *Find(const std::string &id) {
    for (auto &kv : sessions)
      if (kv.first == id) return &kv.second;
    return nullptr;
  }

  std::optional<J> Add(J session) {
    std::lock_guard<std::mutex> lock(mu);
    std::string local_id = Sprint(session.find("local_id"));
    if (static_cast<int>(sessions.size()) >= max && !Find(local_id)) {
      double now = NowSec();
      std::vector<std::string> kept;
      for (const auto &key : order) {
        J *value = Find(key);
        if (!value) continue;
        double exp = 0;
        if (AsFloat(value->find("expires_at"), exp) && exp <= now) {
          sessions.erase(std::remove_if(sessions.begin(), sessions.end(),
                                        [&](const std::pair<std::string, J> &kv) { return kv.first == key; }),
                         sessions.end());
          continue;
        }
        kept.push_back(key);
      }
      order.swap(kept);
      while (static_cast<int>(sessions.size()) >= max && !order.empty()) {
        std::string oldest = order.front();
        order.erase(order.begin());
        sessions.erase(std::remove_if(sessions.begin(), sessions.end(),
                                      [&](const std::pair<std::string, J> &kv) { return kv.first == oldest; }),
                       sessions.end());
      }
    }
    const J *email = session.find("email");
    if (email && email->type == JType::String && !email->s.empty()) session.set("email", J::str(ToLower(email->s)));
    bool exists = Find(local_id) != nullptr;
    if (!exists) order.push_back(local_id);
    std::optional<J> previous;
    if (exists) {
      for (auto &kv : sessions) {
        if (kv.first != local_id) continue;
        previous = kv.second;
        kv.second = std::move(session);
      }
    } else {
      sessions.emplace_back(local_id, std::move(session));
    }
    return previous;
  }

  std::optional<J> Take(const std::string &local_id) {
    std::lock_guard<std::mutex> lock(mu);
    std::optional<J> gone;
    for (const auto &kv : sessions)
      if (kv.first == local_id) gone = kv.second;
    if (!gone) return std::nullopt;
    sessions.erase(std::remove_if(sessions.begin(), sessions.end(),
                                  [&](const std::pair<std::string, J> &kv) { return kv.first == local_id; }),
                   sessions.end());
    std::vector<std::string> kept;
    for (const auto &key : order)
      if (key != local_id) kept.push_back(key);
    order.swap(kept);
    return gone;
  }

  std::vector<J> Live() {
    std::lock_guard<std::mutex> lock(mu);
    std::vector<J> out;
    for (const auto &kv : sessions) out.push_back(kv.second);
    return out;
  }

  std::vector<std::string> FindIf(const std::function<bool(const J &)> &match) {
    std::lock_guard<std::mutex> lock(mu);
    double now = NowSec();
    std::vector<std::string> out;
    std::vector<std::string> kept;
    for (const auto &key : order) {
      J *value = Find(key);
      if (!value) continue;
      double exp = 0;
      if (AsFloat(value->find("expires_at"), exp) && exp <= now) {
        sessions.erase(std::remove_if(sessions.begin(), sessions.end(),
                                      [&](const std::pair<std::string, J> &kv) { return kv.first == key; }),
                       sessions.end());
        continue;
      }
      kept.push_back(key);
      if (match(*value)) out.push_back(key);
    }
    order.swap(kept);
    return out;
  }
};

struct ErrDoc {
  std::string err;
  std::string description;
};

struct Flight {
  bool finished = false;
  bool result = false;
  std::exception_ptr err;
};

struct Answer {
  int status = 0;
  J doc;
  std::string raw;
};

// One per subject while its Add or Remove Subject decision is being made.
struct SubjectSlot {
  std::mutex mu;
};

// The receiver whose poll this thread is running (and so whose callbacks it
// calls), so Stop and PollOnce called from inside a callback do not wait for
// themselves.
thread_local const void *tl_polling = nullptr;

}  // namespace

const char *EventURI(const char *name) { return EventByName(name); }

std::string VerifyCompactJWSPayload(const std::string &token, const std::string &jwks_json) {
  J doc;
  try {
    doc = Parse(jwks_json);
  } catch (const std::exception &e) {
    throw OidcError("signature", std::string("the SET's header or payload is not JSON: ") + e.what());
  }
  std::vector<J> keys;
  const J *list = doc.type == JType::Object ? doc.find("keys") : nullptr;
  if (list && list->type == JType::Array) {
    for (const J &item : list->a) {
      if (item.type == JType::Object) keys.push_back(item);
    }
  }
  return Stringify(VerifyToken(token, keys).payload);
}

SubjectFields SubjectOfJSON(const std::string &sub_id_json, const std::string &issuer) {
  if (sub_id_json.empty()) return {};
  J doc;
  try {
    doc = Parse(sub_id_json);
  } catch (const std::exception &e) {
    throw OidcError("validation", std::string("the subject is not JSON: ") + e.what());
  }
  return SubjectOfValue(doc.type == JType::Object ? &doc : nullptr, issuer);
}

struct SignalsReceiver::Impl : std::enable_shared_from_this<Impl> {
  std::string transmitter;
  std::function<void(const std::vector<std::string> &, const SignalEvent &)> on_end;
  std::function<std::map<std::string, std::string>()> headers;
  std::function<std::map<std::string, std::string>(const std::string &, const std::string &)> request_headers;
  std::function<bool(const std::string &, int, const std::string &, const std::string &)> on_response;
  std::vector<std::string> events_requested;
  std::vector<std::string> end_on;
  std::string description;
  std::string tls_ca;
  int poll_ms = 5000;
  int max_events = 50;
  SessionIndex index;
  RelyingParty *relying_party = nullptr;
  bool remove_cached = true;
  bool add_subjects = true;
  // Subjects the transmitter accepted, by the stringified subject. The
  // application subject is not recorded: it is never removed.
  std::set<std::string> added;
  // "requested" or "excluded" once the stream is known, restored after a poll.
  std::string pep_stream;

  std::mutex mu;
  std::condition_variable cv;
  J config;
  bool have_config = false;
  J stream;
  bool have_stream = false;
  std::vector<J> keys;
  double keys_at = 0;
  bool running = false;
  bool stop = false;
  // Polls under way (the background loop's or a PollOnce caller's). Stop waits
  // for them, so no callback runs after Stop returns.
  int active = 0;
  std::thread loop_thread;
  std::vector<std::string> ack;
  std::vector<std::pair<std::string, ErrDoc>> errs;
  // Removals that failed. first_failure: when each jti's first failed, while
  // the transmitter is still redelivering it (bounded like the list below).
  // local_retry: removals the receiver tries again itself on every poll,
  // after the SET was refused.
  int removal_retry_sec = 900;
  // Both bounded by removal_retry_max (10,000). A jti that leaves
  // first_failure to make room is remembered in evicted_failures (bounded
  // the same way) and counts as past the bound, never as a fresh window.
  size_t retry_max = 10000;
  std::map<std::string, double> first_failure;
  std::deque<std::string> first_failure_order;
  std::set<std::string> evicted_failures;
  std::deque<std::string> evicted_order;
  // Each poll retries at most this many removals, or for this long.
  static constexpr size_t kRetryBatch = 100;
  static constexpr double kRetryBudgetSec = 2;
  bool retry_budget_noted = false;
  int retry_clock_tolerance_sec = 60;
  int local_retry_deadline_sec = 0;
  struct LocalRetry {
    std::string event;
    SubjectFields subject;
    // Only sessions signed in at or before this (the SET's iat, or its
    // arrival, plus the tolerance) are ended by a retry.
    double created_at_or_before = 0;
    // The entries left at the first failure, with their sign-in markers;
    // only these go, while they carry the same marker. Unknown (an index
    // could not be read then): the cut-off alone decides.
    bool captured = false;
    std::map<std::string, std::string> only;
    // Past this (seconds since the epoch) the removal is dropped.
    double deadline = 0;
  };
  std::deque<LocalRetry> local_retry;
  // Per SET (jti) and event type, what its first failed removal left:
  // bounded and evicted with first_failure.
  std::map<std::string, std::map<std::string, std::map<std::string, std::string>>> captured_at_first_failure;
  std::map<std::string, std::vector<std::function<void(const SignalEvent &)>>> handlers;
  std::shared_ptr<Flight> inflight;
  // One Add or Remove Subject decision per subject at a time (Reconcile).
  KeyedSlots<SubjectSlot> subject_slots;
  // One transmitter JWKS fetch in flight.
  SingleFlight<std::vector<J>> jwks_flight;

  ~Impl() {
    if (!loop_thread.joinable()) return;
    // The last reference was dropped on the loop thread itself (Stop was
    // called from inside a callback, so nothing could join it): it has
    // finished its work and is returning, so let the handle go.
    if (loop_thread.get_id() == std::this_thread::get_id()) loop_thread.detach();
    else loop_thread.join();
  }

  // One transmitter call. request_headers is asked again for each attempt, so a
  // DPoP proof is fresh and carries the nonce the transmitter last gave; on_response
  // decides whether a challenge is answered with one more attempt.
  Answer Call(const std::string &method, const std::string &url, const J *body) {
    std::string payload;
    const std::string *sent = nullptr;
    if (body) {
      payload = Stringify(*body);
      sent = &payload;
    }
    HttpResult res;
    for (int attempt = 0;; attempt++) {
      std::vector<std::pair<std::string, std::string>> hdrs = {{"accept", "application/json"}};
      if (headers) {
        auto extra = headers();
        for (const auto &kv : extra) hdrs.emplace_back(kv.first, kv.second);
      }
      if (request_headers) {
        auto extra = request_headers(method, url);
        for (const auto &kv : extra) hdrs.emplace_back(kv.first, kv.second);
      }
      if (body) hdrs.emplace_back("content-type", "application/json");
      res = Send(url, method, hdrs, sent, tls_ca, "ssf");
      bool again = on_response && on_response(url, res.status, res.header("WWW-Authenticate"), res.header("DPoP-Nonce"));
      if (!again || attempt > 0) break;
    }
    Answer out;
    out.status = res.status;
    out.raw = res.body;
    if (!res.body.empty()) {
      try {
        out.doc = Parse(res.body);
      } catch (const std::exception &) {
        out.doc = J::str(res.body);
      }
    }
    return out;
  }

  J Discover() {
    auto urls = WellKnown(transmitter, "ssf-configuration");
    OidcError last("ssf", "no transmitter configuration at " + JoinComma(urls));
    for (size_t i = 0; i < urls.size(); i++) {
      Answer answer = Call("GET", urls[i], nullptr);
      if (answer.status == 404 && i + 1 != urls.size()) continue;
      bool usable = answer.status == 200 && answer.doc.type == JType::Object &&
                    !Sprint(answer.doc.find("configuration_endpoint")).empty() &&
                    !Sprint(answer.doc.find("jwks_uri")).empty();
      if (!usable) {
        last = OidcError("ssf", Fmt("%s answered %d without a usable transmitter configuration", urls[i].c_str(),
                                    answer.status));
        continue;
      }
      std::vector<std::string> methods;
      if (AsStringList(answer.doc.find("delivery_methods_supported"), methods) && !methods.empty() &&
          !ContainsString(methods, kPoll))
        throw OidcError("ssf", "the transmitter does not offer poll delivery (RFC 8936)");
      return answer.doc;
    }
    throw last;
  }

  std::vector<J> Jwks(bool force) {
    {
      std::lock_guard<std::mutex> lock(mu);
      if (!force && !keys.empty() && NowSec() - keys_at < 3600) return keys;
    }
    return jwks_flight.Do([this] {
      std::string uri;
      {
        std::lock_guard<std::mutex> lock(mu);
        if (have_config) uri = Sprint(config.find("jwks_uri"));
      }
      Answer answer = Call("GET", uri, nullptr);
      const J *list = answer.doc.type == JType::Object ? answer.doc.find("keys") : nullptr;
      if (answer.status != 200 || !list || list->type != JType::Array)
        throw OidcError("ssf", Fmt("the transmitter's JWKS answered %d", answer.status));
      std::vector<J> got;
      for (const J &item : list->a) {
        if (item.type != JType::Object) throw OidcError("ssf", Fmt("the transmitter's JWKS answered %d", answer.status));
        got.push_back(item);
      }
      std::lock_guard<std::mutex> lock(mu);
      keys = got;
      keys_at = NowSec();
      return got;
    });
  }

  void Note(const std::string &line) { std::fprintf(stderr, "%s\n", line.c_str()); }

  // A reused poll stream can predate pep-policies-changed. PATCH the missing
  // types. A refusal is logged and the stream is kept; the receiver still starts.
  J WithRequestedEvents(J stream, const std::string &endpoint) {
    const J *requested = stream.find("events_requested");
    const J *delivered = stream.find("events_delivered");
    const J *list = nullptr;
    if (requested && requested->type == JType::Array) list = requested;
    else if (delivered && delivered->type == JType::Array) list = delivered;
    else return stream;
    std::vector<std::string> have;
    for (const J &item : list->a) have.push_back(Sprint(&item));
    std::vector<std::string> missing;
    for (const auto &one : events_requested) {
      bool found = false;
      for (const auto &got : have)
        if (got == one) found = true;
      if (!found) missing.push_back(one);
    }
    if (missing.empty()) return stream;
    std::vector<std::string> merged = have;
    merged.insert(merged.end(), missing.begin(), missing.end());
    J body = J::obj();
    body.set("stream_id", J::str(Sprint(stream.find("stream_id"))));
    J wanted = J::arr();
    for (const auto &one : merged) wanted.a.push_back(J::str(one));
    body.set("events_requested", wanted);
    std::string stream_id = Sprint(stream.find("stream_id"));
    std::string joined;
    for (size_t i = 0; i < missing.size(); i++) {
      if (i) joined += ", ";
      joined += missing[i];
    }
    try {
      Answer patched = Call("PATCH", endpoint, &body);
      if (patched.status == 200 && patched.doc.type == JType::Object &&
          Sprint(patched.doc.find("stream_id")) == stream_id) {
        if (!patched.doc.find("delivery") && stream.find("delivery"))
          patched.doc.set("delivery", *stream.find("delivery"));
        return patched.doc;
      }
      Note("ssf: adding " + joined + " to stream " + stream_id + " answered " + std::to_string(patched.status) + ": " +
           Clip(CompactOf(patched.doc), 300));
    } catch (const std::exception &e) {
      Note("ssf: adding " + joined + " to stream " + stream_id + " failed: " + e.what());
    }
    return stream;
  }

  J EnsureStream() {
    std::string endpoint;
    {
      std::lock_guard<std::mutex> lock(mu);
      endpoint = Sprint(config.find("configuration_endpoint"));
    }
    Answer answer = Call("GET", endpoint, nullptr);
    if (answer.status == 200) {
      std::vector<const J *> all;
      if (answer.doc.type == JType::Array) {
        for (const J &item : answer.doc.a) all.push_back(&item);
      } else if (answer.doc.type != JType::Null) {
        all.push_back(&answer.doc);
      }
      for (const J *item : all) {
        if (!item || item->type != JType::Object) continue;
        const J *delivery = item->find("delivery");
        if (delivery && delivery->type == JType::Object && Sprint(delivery->find("method")) == kPoll &&
            !Sprint(item->find("stream_id")).empty())
          return WithRequestedEvents(*item, endpoint);
      }
    } else if (answer.status != 404) {
      throw OidcError("ssf", Fmt("listing the streams at %s answered %d: %s", endpoint.c_str(), answer.status,
                                 Clip(CompactOf(answer.doc), 300).c_str()));
    }
    J body = J::obj();
    J delivery = J::obj();
    delivery.set("method", J::str(kPoll));
    body.set("delivery", delivery);
    J requested = J::arr();
    for (const auto &one : events_requested) requested.a.push_back(J::str(one));
    body.set("events_requested", requested);
    if (!description.empty()) body.set("description", J::str(description));
    Answer created = Call("POST", endpoint, &body);
    if ((created.status != 200 && created.status != 201) || created.doc.type != JType::Object ||
        Sprint(created.doc.find("stream_id")).empty())
      throw OidcError("ssf", Fmt("creating a stream at %s answered %d: %s", endpoint.c_str(), created.status,
                                 Clip(CompactOf(created.doc), 300).c_str()));
    return created.doc;
  }

  void Restore(const std::vector<std::string> &old_ack, const std::vector<std::pair<std::string, ErrDoc>> &old_errs) {
    std::lock_guard<std::mutex> lock(mu);
    std::vector<std::string> merged = old_ack;
    merged.insert(merged.end(), ack.begin(), ack.end());
    ack.swap(merged);
    for (const auto &kv : old_errs) {
      bool have = false;
      for (const auto &cur : errs)
        if (cur.first == kv.first) have = true;
      if (!have) errs.push_back(kv);
    }
  }

  // The tracked sessions an event names. Only CAEP session-revoked narrows to
  // the IdP session in a complex subject; every other event is about the
  // account, and names every session of its person (or email), including
  // when the subject names only a session: then the people of that session.
  std::vector<std::string> SessionsFor(const std::string &event_type, const SubjectFields &subject) {
    if (event_type == EventByName("verification") || event_type == EventByName("streamUpdated")) return {};
    auto idp_of = [](const J &session) { return Sprint(session.find("idp_session")); };
    if (event_type == EventByName("sessionRevoked") && !subject.idp_session.empty())
      return index.FindIf([&](const J &session) { return idp_of(session) == subject.idp_session; });
    if (!subject.person.empty())
      return index.FindIf([&](const J &session) { return Sprint(session.find("person")) == subject.person; });
    if (!subject.email.empty()) {
      std::string wanted = ToLower(subject.email);
      return index.FindIf([&](const J &session) { return Sprint(session.find("email")) == wanted; });
    }
    if (!subject.idp_session.empty()) {
      std::set<std::string> people;
      std::set<std::string> mails;
      index.FindIf([&](const J &session) {
        if (idp_of(session) == subject.idp_session) {
          people.insert(Sprint(session.find("person")));
          mails.insert(Sprint(session.find("email")));
        }
        return false;
      });
      people.erase("");
      mails.erase("");
      return index.FindIf([&](const J &session) {
        std::string person = Sprint(session.find("person"));
        std::string email = Sprint(session.find("email"));
        return idp_of(session) == subject.idp_session || (!person.empty() && people.count(person)) ||
               (person.empty() && !email.empty() && mails.count(email));
      });
    }
    return {};
  }

  // True when the SET is done with (acknowledge it); false when it has to be
  // delivered again. Throws when it is refused.
  // What became of one SET.
  enum class Outcome { kAck, kRedeliver, kRefuse };

  // A removal failed for jti: true while the transmitter may still redeliver
  // it, false once removal_retry_sec has passed since the first failure.
  bool StillRedelivering(const std::string &jti, double &first_at) {
    std::lock_guard<std::mutex> lock(mu);
    double now = NowSec();
    auto it = first_failure.find(jti);
    if (it == first_failure.end()) {
      // Pushed out earlier to make room: its window has ended.
      if (evicted_failures.count(jti)) {
        first_at = now;
        return false;
      }
      if (retry_max == 0) {
        first_at = now;
        return false;
      }
      while (first_failure_order.size() >= retry_max) {
        std::string gone = first_failure_order.front();
        first_failure_order.pop_front();
        first_failure.erase(gone);
        captured_at_first_failure.erase(gone);
        if (evicted_order.size() >= retry_max) {
          evicted_failures.erase(evicted_order.front());
          evicted_order.pop_front();
        }
        evicted_failures.insert(gone);
        evicted_order.push_back(gone);
      }
      it = first_failure.emplace(jti, now).first;
      first_failure_order.push_back(jti);
    }
    first_at = it->second;
    return now - it->second < removal_retry_sec;
  }

  // When jti's first failed delivery arrived, if it is remembered.
  bool FirstFailure(const std::string &jti, double &at) {
    std::lock_guard<std::mutex> lock(mu);
    auto it = first_failure.find(jti);
    if (it == first_failure.end()) return false;
    at = it->second;
    return true;
  }

  void ForgetFailure(const std::string &jti) {
    std::lock_guard<std::mutex> lock(mu);
    if (evicted_failures.erase(jti))
      evicted_order.erase(std::remove(evicted_order.begin(), evicted_order.end(), jti), evicted_order.end());
    captured_at_first_failure.erase(jti);
    if (first_failure.erase(jti) == 0) return;
    first_failure_order.erase(std::remove(first_failure_order.begin(), first_failure_order.end(), jti),
                              first_failure_order.end());
  }

  // What jti's removal left the first time its list could be read: the
  // first failure, or, when no list could be read then, the first delivery
  // since that read one. Recorded once; later calls return it.
  bool CapturedAtFirstFailure(const std::string &jti, const std::string &event,
                              const RelyingParty::SessionRemoval &pass, std::map<std::string, std::string> &out) {
    std::lock_guard<std::mutex> lock(mu);
    auto it = captured_at_first_failure.find(jti);
    if (it != captured_at_first_failure.end()) {
      auto one = it->second.find(event);
      if (one != it->second.end()) {
        out = one->second;
        return true;
      }
    }
    // Nothing captured yet: this pass is the capture if it read the list
    // (the first failure, or the first delivery since that could read it).
    if (!pass.listed) return false;
    out = pass.failed;
    if (first_failure.count(jti)) captured_at_first_failure[jti][event] = pass.failed;
    return true;
  }

  void KeepLocally(const std::string &event, const SubjectFields &subject, double created_at_or_before,
                   bool captured, std::map<std::string, std::string> only, double first_failed_at) {
    double lifetime = relying_party ? relying_party->SessionAbsoluteLifetimeSec() : 0;
    std::lock_guard<std::mutex> lock(mu);
    if (retry_max == 0) return;
    while (local_retry.size() >= retry_max) {
      local_retry.pop_front();
      Note("oidc: error: the local list of session token cache removals to retry is full (" +
           std::to_string(retry_max) + "); the oldest was dropped");
    }
    double deadline =
        first_failed_at + iya::detail::LocalRetryDeadlineSec(local_retry_deadline_sec, removal_retry_sec, lifetime);
    local_retry.push_back(LocalRetry{event, subject, created_at_or_before, captured, std::move(only), deadline});
  }

  // Tries removals from the front of the local list: at most kRetryBatch, or
  // for kRetryBudgetSec, per poll. A removal that succeeds leaves the list;
  // one tried and failed goes to the back, so the next poll starts with the
  // ones not tried yet. Runs at the start of every poll, outside the lock.
  void RetryLocally() {
    if (!relying_party) return;
    std::vector<LocalRetry> batch;
    {
      std::lock_guard<std::mutex> lock(mu);
      while (!local_retry.empty() && batch.size() < kRetryBatch) {
        batch.push_back(std::move(local_retry.front()));
        local_retry.pop_front();
      }
    }
    if (batch.empty()) return;
    auto started = std::chrono::steady_clock::now();
    std::vector<LocalRetry> failed;
    size_t tried = 0;
    for (; tried < batch.size(); tried++) {
      if (tried > 0 && std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count() >=
                           kRetryBudgetSec)
        break;
      auto &one = batch[tried];
      if (NowSec() >= one.deadline) {
        // Dropped, and said once.
        Note("oidc: error: a session token cache removal from a Shared Signals event was still failing at its "
             "deadline; it is dropped");
        continue;
      }
      RelyingParty::SessionRemoval pass;
      pass.created_at_or_before = one.created_at_or_before;
      if (one.captured) pass.only = &one.only;
      try {
        relying_party->RemoveSessionsForSignal(one.event, one.subject, pass);
      } catch (...) {
        // Logged once, when it was put on the list; it stays there. Nothing
        // captured yet (no list could be read before): the first pass that
        // reads the list is the capture, and later retries keep to it.
        if (!one.captured && pass.listed) {
          one.captured = true;
          one.only = pass.failed;
        }
        failed.push_back(std::move(one));
      }
    }
    std::lock_guard<std::mutex> lock(mu);
    // Not tried this time: back at the front, in order.
    for (size_t k = batch.size(); k > tried; k--) local_retry.push_front(std::move(batch[k - 1]));
    for (auto &one : failed) local_retry.push_back(std::move(one));
    while (local_retry.size() > retry_max) local_retry.pop_front();
    bool budget_ran_out = tried < batch.size() || (batch.size() == kRetryBatch && local_retry.size() > failed.size());
    if (local_retry.empty()) {
      retry_budget_noted = false;
    } else if (budget_ran_out && !retry_budget_noted) {
      retry_budget_noted = true;
      Note("oidc: error: the local removals to retry are more than one poll tries (" + std::to_string(kRetryBatch) +
           " or 2 s); the rest wait for the next polls");
    }
  }

  Outcome Handle(const std::string &jti, const std::string &token) {
    const double arrived = NowSec();
    bool retry = false;
    bool refuse = false;
    auto keys_now = Jwks(false);
    J header;
    J payload;
    try {
      Verified got = VerifyToken(token, keys_now);
      header = std::move(got.header);
      payload = std::move(got.payload);
    } catch (const OidcError &e) {
      if (e.code == "signature" && (Contains(e.what(), "publishes no") || Contains(e.what(), "does not verify"))) {
        keys_now = Jwks(true);
        Verified got = VerifyToken(token, keys_now);
        header = std::move(got.header);
        payload = std::move(got.payload);
      } else {
        throw;
      }
    }
    const J *typ = header.find("typ");
    if (typ && typ->type != JType::Null && ToLower(Sprint(typ)) != "secevent+jwt")
      throw OidcError("validation", "the SET's typ is " + Sprint(typ));
    std::string issuer;
    J stream_copy;
    {
      std::lock_guard<std::mutex> lock(mu);
      issuer = Sprint(config.find("issuer"));
      stream_copy = stream;
    }
    if (Sprint(payload.find("iss")) != issuer)
      throw OidcError("validation", "the SET was issued by " + Sprint(payload.find("iss")) + ", not " + issuer);
    auto want = AudList(stream_copy.find("aud"));
    auto got_aud = AudList(payload.find("aud"));
    if (!want.empty() && !Overlaps(got_aud, want))
      throw OidcError("validation", "the SET is for " + JoinComma(got_aud) + ", not this stream");
    const J *pjti = payload.find("jti");
    if (pjti && pjti->type != JType::Null && Sprint(pjti) != jti)
      throw OidcError("validation", "the SET's jti is not the one it was delivered under");
    const J *events = payload.find("events");
    if (!events || events->type != JType::Object || events->o.empty())
      throw OidcError("validation", "the SET carries no events");
    for (const auto &ev : events->o) {
      if (relying_party && ev.first == kPoliciesChangedEvent) {
        std::string event_body = ev.second.type == JType::Null ? std::string("{}") : Stringify(ev.second);
        relying_party->OnPepPolicy(event_body);
      }
      const J *body = &ev.second;
      const J *subject_src = nullptr;
      const J *sub_id = payload.find("sub_id");
      if (sub_id && sub_id->type != JType::Null) {
        if (sub_id->type == JType::Object) subject_src = sub_id;
      } else if (body && body->type == JType::Object) {
        const J *subject = body->find("subject");
        if (subject && subject->type == JType::Object) subject_src = subject;
      }
      SubjectFields subject = SubjectOfValue(subject_src, issuer);
      auto sessions = SessionsFor(ev.first, subject);
      bool ends = ContainsString(end_on, ev.first) && !sessions.empty();
      SignalEvent event;
      event.type = ev.first;
      event.jti = jti;
      event.sessions = sessions;
      event.ended = ends;
      if (!subject.person.empty()) event.subject["person"] = subject.person;
      if (!subject.email.empty()) event.subject["email"] = subject.email;
      if (!subject.idp_session.empty()) event.subject["idpSession"] = subject.idp_session;
      if (relying_party && remove_cached) {
        // Through the store and its indexes, so every process sharing the
        // store loses the entries, tracked here or not.
        double iat = 0;
        bool has_iat = AsFloat(payload.find("iat"), iat) && iat > 0;
        // The cut-off every removal of this SET uses, first delivery,
        // redelivery or local retry alike: sessions signed in at or before
        // the earlier of its iat and its first failed arrival (or this
        // arrival), plus the tolerance.
        double since = has_iat ? iat : arrived;
        double failed_at = 0;
        const bool failed_before = FirstFailure(jti, failed_at);
        if (failed_before && failed_at < since) since = failed_at;
        if (arrived < since) since = arrived;
        const double cut = since + retry_clock_tolerance_sec;
        RelyingParty::SessionRemoval pass;
        pass.created_at_or_before = cut;
        try {
          relying_party->RemoveSessionsForSignal(ev.first, subject, pass);
          event.cached_sessions_removed = pass.removed;
        } catch (const std::exception &e) {
          event.cached_sessions_removed = pass.removed;
          event.cached_sessions_error = e.what();
          double first_at = arrived;
          // Past the bound by its own iat too, however it was remembered (a
          // jti pushed out of every count gets no fresh window this way).
          bool stale = has_iat && arrived - iat >= removal_retry_sec;
          if (!StillRedelivering(jti, first_at)) stale = true;
          // Within the bound an entry that cannot be read is never removed;
          // what this first failure leaves is what a retry past the bound
          // may remove.
          std::map<std::string, std::string> only;
          bool captured = CapturedAtFirstFailure(jti, ev.first, pass, only);
          if (!stale) {
            retry = true;
          } else {
            // Redelivered for removal_retry_sec already: refuse the SET and
            // keep trying here, so the transmitter is not asked forever.
            refuse = true;
            event.cached_sessions_retried_locally = true;
            KeepLocally(ev.first, subject, cut, captured, std::move(only), first_at);
            Note(std::string("oidc: error: the session token cache entries a Shared Signals event ends could not be "
                             "removed for ") +
                 std::to_string(removal_retry_sec) + " s; the SET is refused and the removal is retried on every "
                 "poll: " + e.what());
          }
        }
      }
      if (ends) {
        // The library's own removals first, then the application's: a
        // callback that throws cannot keep a row this receiver tracks.
        for (const auto &local_id : sessions) {
          auto gone = index.Take(local_id);
          if (gone) Reconcile(*gone);
        }
        try {
          if (on_end) on_end(event.sessions, event);
        } catch (const std::exception &e) {
          // Logged; the SET is still acknowledged.
          Note(std::string("oidc: error: onEndSessions threw for ") + ev.first + " (SET " + jti + "): " + e.what());
        } catch (...) {
          Note(std::string("oidc: error: onEndSessions threw for ") + ev.first + " (SET " + jti + ")");
        }
      }
      std::vector<std::function<void(const SignalEvent &)>> handlers_now;
      std::vector<std::function<void(const SignalEvent &)>> star;
      {
        std::lock_guard<std::mutex> lock(mu);
        auto it = handlers.find(ev.first);
        if (it != handlers.end()) handlers_now = it->second;
        auto sit = handlers.find("*");
        if (sit != handlers.end()) star = sit->second;
      }
      handlers_now.insert(handlers_now.end(), star.begin(), star.end());
      for (const auto &handler : handlers_now) {
        try {
          handler(event);
        } catch (const std::exception &) {
        }
      }
    }
    if (refuse) {
      ForgetFailure(jti);
      return Outcome::kRefuse;
    }
    if (retry) return Outcome::kRedeliver;
    ForgetFailure(jti);
    return Outcome::kAck;
  }

  bool PollNow() {
    RetryLocally();
    std::vector<std::string> ack_now;
    std::vector<std::pair<std::string, ErrDoc>> errs_now;
    J stream_copy;
    {
      std::lock_guard<std::mutex> lock(mu);
      stream_copy = stream;
      ack_now.swap(ack);
      errs_now.swap(errs);
    }
    const J *delivery = stream_copy.find("delivery");
    std::string endpoint = delivery && delivery->type == JType::Object ? Sprint(delivery->find("endpoint_url")) : "";
    J body = J::obj();
    body.set("maxEvents", J::integer(max_events));
    body.set("returnImmediately", J::boolean(true));
    if (!ack_now.empty()) {
      J list = J::arr();
      for (const auto &one : ack_now) list.a.push_back(J::str(one));
      body.set("ack", list);
    }
    if (!errs_now.empty()) {
      J obj = J::obj();
      for (const auto &kv : errs_now) {
        J one = J::obj();
        one.set("err", J::str(kv.second.err));
        one.set("description", J::str(kv.second.description));
        obj.set(kv.first, one);
      }
      body.set("setErrs", obj);
    }
    Answer answer;
    try {
      answer = Call("POST", endpoint, &body);
    } catch (...) {
      Restore(ack_now, errs_now);
      throw;
    }
    if (answer.status != 200) {
      Restore(ack_now, errs_now);
      throw OidcError("ssf", Fmt("the poll answered %d: %s", answer.status, Clip(CompactOf(answer.doc), 300).c_str()));
    }
    const J *sets = answer.doc.type == JType::Object ? answer.doc.find("sets") : nullptr;
    if (sets && sets->type == JType::Object) {
      for (const auto &kv : sets->o) {
        std::string token = kv.second.type == JType::String ? kv.second.s : Sprint(&kv.second);
        Outcome done = Outcome::kAck;
        try {
          done = Handle(kv.first, token);
        } catch (const std::exception &e) {
          std::string description = e.what();
          std::string code = "invalid_request";
          if (const auto *oe = dynamic_cast<const OidcError *>(&e)) {
            if (oe->code == "signature") code = "invalid_key";
          }
          std::lock_guard<std::mutex> lock(mu);
          errs.emplace_back(kv.first, ErrDoc{code, description});
          continue;
        }
        // Neither acknowledged nor refused: the transmitter delivers it again.
        if (done == Outcome::kRedeliver) continue;
        std::lock_guard<std::mutex> lock(mu);
        if (done == Outcome::kRefuse)
          errs.emplace_back(kv.first, ErrDoc{"invalid_request", "the receiver could not apply the event yet"});
        else
          ack.push_back(kv.first);
      }
    }
    return IsExactTrue(answer.doc.type == JType::Object ? answer.doc.find("moreAvailable") : nullptr);
  }

  void Loop() {
    while (true) {
      int interval = 0;
      {
        std::lock_guard<std::mutex> lock(mu);
        if (!running || stop) break;
        interval = poll_ms;
      }
      int delay = interval;
      try {
        bool more = PollOnceBody();
        if (more) delay = 0;
      } catch (const std::exception &) {
        int backoff = interval * 4;
        if (backoff > 60000) backoff = 60000;
        delay = backoff;
      }
      std::unique_lock<std::mutex> lock(mu);
      if (!running || stop) break;
      cv.wait_for(lock, std::chrono::milliseconds(delay), [&] { return stop || !running; });
      if (!running || stop) break;
    }
    std::lock_guard<std::mutex> lock(mu);
    running = false;
    cv.notify_all();
  }

  // One poll in flight. The caller that finds none runs it on its own thread
  // (so its callbacks run there); a caller that finds one waits for it and
  // takes its result. After Stop the background loop polls no more; a PollOnce
  // the application calls itself still polls, on the application's thread.
  bool PollOnceBody() {
    std::unique_lock<std::mutex> lock(mu);
    if (tl_polling == this) throw OidcError("ssf", "PollOnce was called from inside a receiver callback");
    if (inflight && !inflight->finished) {
      auto flight = inflight;
      cv.wait(lock, [&] { return flight->finished; });
      if (flight->err) std::rethrow_exception(flight->err);
      return flight->result;
    }
    auto flight = std::make_shared<Flight>();
    inflight = flight;
    active++;
    lock.unlock();
    bool result = false;
    std::exception_ptr err;
    const void *outer = tl_polling;
    tl_polling = this;
    try {
      result = PollNow();
    } catch (...) {
      err = std::current_exception();
    }
    tl_polling = outer;
    try {
      NotePoll(err == nullptr);
    } catch (...) {
    }
    lock.lock();
    flight->result = result;
    flight->err = err;
    flight->finished = true;
    active--;
    cv.notify_all();
    lock.unlock();
    if (err) std::rethrow_exception(err);
    return result;
  }

  void NotePoll(bool ok) {
    if (!relying_party) return;
    if (!ok) {
      relying_party->ReportPepStream("down");
      return;
    }
    std::string state;
    bool live = false;
    {
      std::lock_guard<std::mutex> lock(mu);
      live = running;
      state = pep_stream;
    }
    if (live && (state == "requested" || state == "excluded")) relying_party->ReportPepStream(state);
  }

  void RememberPep(const J &stream) {
    // Whenever the PEP wants events, as oidc-caep-risc-rust (ssf.rs start):
    // not only when its signals flag is on.
    if (!relying_party || !relying_party->PepWantsEvents()) return;
    const J *delivered = stream.find("events_delivered");
    const J *requested = stream.find("events_requested");
    const J *list = nullptr;
    if (delivered && delivered->type == JType::Array) list = delivered;
    else if (requested && requested->type == JType::Array) list = requested;
    bool carried = true;
    if (list) {
      carried = false;
      for (const J &item : list->a)
        if (Sprint(&item) == kPoliciesChangedEvent) carried = true;
    }
    std::string state = carried ? "requested" : "excluded";
    {
      std::lock_guard<std::mutex> lock(mu);
      pep_stream = state;
    }
    relying_party->ReportPepStream(state);
  }

  J SubjectOfSession(const J &session) {
    std::string issuer;
    {
      std::lock_guard<std::mutex> lock(mu);
      if (have_config) issuer = Sprint(config.find("issuer"));
    }
    std::string person = Sprint(session.find("person"));
    if (!person.empty()) {
      if (issuer.empty()) return J();
      J subject = J::obj();
      subject.set("format", J::str("iss_sub"));
      subject.set("iss", J::str(issuer));
      subject.set("sub", J::str(person));
      return subject;
    }
    std::string email = Sprint(session.find("email"));
    if (email.empty()) return J();
    J subject = J::obj();
    subject.set("format", J::str("email"));
    subject.set("email", J::str(ToLower(email)));
    return subject;
  }

  bool SubjectEndpoint(const char *name, std::string &endpoint, std::string &stream_id) {
    std::lock_guard<std::mutex> lock(mu);
    if (!running || !have_config) return false;
    endpoint = Sprint(config.find(name));
    stream_id = Sprint(stream.find("stream_id"));
    return !endpoint.empty() && !stream_id.empty();
  }

  bool SubjectCall(const std::string &endpoint, const J &body, const std::string &what) {
    try {
      Answer answer = Call("POST", endpoint, &body);
      if (answer.status == 200 || answer.status == 201 || answer.status == 204) return true;
      Note("ssf: " + what + " answered " + std::to_string(answer.status) + ": " + Clip(CompactOf(answer.doc), 300));
    } catch (const std::exception &e) {
      Note("ssf: " + what + " failed: " + e.what());
    }
    return false;
  }

  // Brings the transmitter's subject list in line with the index for this
  // session's subject: Add Subject when a live session has it and it was not
  // added, Remove Subject when none has it and it was. The decision and the call
  // are made under the subject's own lock, reading the index then, so whatever
  // order concurrent Track and Untrack calls run in, the last one leaves the
  // transmitter matching the index. Subjects never wait for each other.
  void Reconcile(const J &session) {
    if (!add_subjects) return;
    J subject = SubjectOfSession(session);
    if (subject.type != JType::Object) return;
    std::string key = Stringify(subject);
    KeyedSlots<SubjectSlot>::Hold slot(subject_slots, key);
    std::lock_guard<std::mutex> one(slot->mu);
    bool wanted = false;
    for (const J &other : index.Live()) {
      J theirs = SubjectOfSession(other);
      if (theirs.type == JType::Object && Stringify(theirs) == key) {
        wanted = true;
        break;
      }
    }
    bool have = false;
    {
      std::lock_guard<std::mutex> lock(mu);
      have = added.count(key) != 0;
    }
    if (wanted == have) return;
    std::string endpoint;
    std::string stream_id;
    if (!SubjectEndpoint(wanted ? "add_subject_endpoint" : "remove_subject_endpoint", endpoint, stream_id)) return;
    std::string format = Sprint(subject.find("format"));
    J body = J::obj();
    body.set("stream_id", J::str(stream_id));
    body.set("subject", subject);
    if (wanted) {
      body.set("verified", J::boolean(true));
      std::string what = "Add Subject (" + format + ") for a signed-in person on stream " + stream_id;
      if (SubjectCall(endpoint, body, what)) {
        std::lock_guard<std::mutex> lock(mu);
        added.insert(key);
      }
      return;
    }
    // Forgotten whether or not the transmitter accepted the removal, as before:
    // a later sign-in adds it again.
    {
      std::lock_guard<std::mutex> lock(mu);
      added.erase(key);
    }
    SubjectCall(endpoint, body, "Remove Subject (" + format + ") for a signed-out person on stream " + stream_id);
  }

  void ApplicationAdded(const std::string &application) {
    if (!add_subjects || application.empty()) return;
    std::string endpoint;
    std::string stream_id;
    if (!SubjectEndpoint("add_subject_endpoint", endpoint, stream_id)) return;
    J subject = J::obj();
    subject.set("format", J::str("opaque"));
    subject.set("id", J::str(application));
    J body = J::obj();
    body.set("stream_id", J::str(stream_id));
    body.set("subject", subject);
    body.set("verified", J::boolean(true));
    SubjectCall(endpoint, body, "Add Subject (opaque) for the application on stream " + stream_id);
  }

};

SignalsReceiver::SignalsReceiver(std::shared_ptr<Impl> impl) : impl_(std::move(impl)) {}

SignalsReceiver::~SignalsReceiver() { Stop(); }

std::unique_ptr<SignalsReceiver> SignalsReceiver::New(
    const std::string &transmitter, std::function<void(const std::vector<std::string> &, const SignalEvent &)> on_end,
    Options opts) {
  if (!on_end) throw OidcError("config", "onEndSessions is required");
  if (transmitter.empty() || (!StartsWith(transmitter, "http://") && !StartsWith(transmitter, "https://")))
    throw OidcError("config", "transmitter must be an http(s) URL");
  auto impl = std::make_shared<Impl>();
  impl->transmitter = TrimRightSlash(transmitter);
  impl->on_end = std::move(on_end);
  impl->headers = std::move(opts.headers);
  impl->request_headers = std::move(opts.request_headers);
  impl->on_response = std::move(opts.on_response);
  impl->events_requested = opts.events_requested.empty() ? DefaultRequested() : opts.events_requested;
  impl->relying_party = opts.relying_party;
  impl->remove_cached = opts.remove_cached_sessions;
  if (opts.removal_retry_sec < 0) throw OidcError("config", "removal_retry_sec must not be negative");
  impl->removal_retry_sec = opts.removal_retry_sec;
  if (opts.removal_retry_max < 0) throw OidcError("config", "removal_retry_max must not be negative");
  impl->retry_max = static_cast<size_t>(opts.removal_retry_max);
  if (opts.retry_clock_tolerance_sec < 0) throw OidcError("config", "retry_clock_tolerance_sec must not be negative");
  impl->retry_clock_tolerance_sec = opts.retry_clock_tolerance_sec;
  if (opts.local_retry_deadline_sec < 0) throw OidcError("config", "local_retry_deadline_sec must not be negative");
  impl->local_retry_deadline_sec = opts.local_retry_deadline_sec;
  if (opts.relying_party && opts.remove_cached_sessions) opts.relying_party->IndexSessionsForSignals(true);
  impl->add_subjects = opts.add_subjects;
  if (opts.relying_party) {
    impl->add_subjects = opts.add_subjects && opts.relying_party->add_subjects();
    if (opts.relying_party->PepWantsEvents()) {
      const std::string event = kPoliciesChangedEvent;
      bool have = false;
      for (const auto &one : impl->events_requested)
        if (one == event) have = true;
      if (!have) impl->events_requested.push_back(event);
    }
  }
  impl->end_on = opts.end_on.empty() ? DefaultEnding() : opts.end_on;
  impl->description = opts.description;
  impl->tls_ca = opts.tls_ca;
  impl->poll_ms = opts.poll_interval_ms > 0 ? opts.poll_interval_ms : 5000;
  return std::unique_ptr<SignalsReceiver>(new SignalsReceiver(impl));
}

void SignalsReceiver::On(const std::string &event_type, std::function<void(const SignalEvent &)> handler) {
  std::lock_guard<std::mutex> lock(impl_->mu);
  impl_->handlers[event_type].push_back(std::move(handler));
}

void SignalsReceiver::Start() {
  {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (impl_->running) return;
  }
  J cfg = impl_->Discover();
  {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->config = std::move(cfg);
    impl_->have_config = true;
  }
  impl_->Jwks(true);
  J stream = impl_->EnsureStream();
  const J *delivery = stream.find("delivery");
  if (!delivery || delivery->type != JType::Object || Sprint(delivery->find("endpoint_url")).empty())
    throw OidcError("ssf", "the stream has no poll endpoint_url");
  impl_->RememberPep(stream);
  {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->stream = std::move(stream);
    impl_->have_stream = true;
    if (impl_->running) return;
  }
  // A loop that a Stop called from inside a callback could not join has
  // finished (running was false); join it before the next one starts.
  std::thread old;
  {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (impl_->running) return;
    if (impl_->loop_thread.joinable() && impl_->loop_thread.get_id() != std::this_thread::get_id())
      old = std::move(impl_->loop_thread);
  }
  if (old.joinable()) old.join();
  {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (impl_->running) return;
    impl_->running = true;
    impl_->stop = false;
  }
  if (impl_->relying_party && impl_->relying_party->PepWantsEvents())
    impl_->ApplicationAdded(impl_->relying_party->PepApplication());
  for (const J &session : impl_->index.Live()) impl_->Reconcile(session);
  auto self = impl_;
  std::thread stale;
  {
    std::lock_guard<std::mutex> lock(impl_->mu);
    stale = std::move(impl_->loop_thread);
    impl_->loop_thread = std::thread([self] { self->Loop(); });
  }
  if (stale.joinable()) {
    // Start called from a callback on the old loop thread, after a Stop there:
    // that thread is returning, and cannot join itself.
    if (stale.get_id() == std::this_thread::get_id()) stale.detach();
    else stale.join();
  }
}

void SignalsReceiver::Stop() {
  if (!impl_) return;
  {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->running = false;
    impl_->stop = true;
    impl_->cv.notify_all();
  }
  if (impl_->relying_party) impl_->relying_party->ReportPepStream("down");
  // Every poll under way finishes (and its callbacks return) before Stop does,
  // however long that takes, and the loop thread is joined, so no background
  // callback runs after Stop. Called from inside a callback, Stop waits for
  // every poll but its own and leaves the loop thread (which may be waiting for
  // that very poll) to the next Start, Stop or the destructor to join.
  std::thread loop;
  {
    std::unique_lock<std::mutex> lock(impl_->mu);
    int own = tl_polling == impl_.get() ? 1 : 0;
    impl_->cv.wait(lock, [&] { return impl_->active <= own; });
    if (!own && impl_->loop_thread.joinable() && impl_->loop_thread.get_id() != std::this_thread::get_id())
      loop = std::move(impl_->loop_thread);
  }
  if (loop.joinable()) loop.join();
}

bool SignalsReceiver::PollOnce() { return impl_->PollOnceBody(); }

void SignalsReceiver::Track(const std::string &local_id, const std::string &person, const std::string &email,
                            const std::string &idp_session) {
  J session = J::obj();
  session.set("local_id", J::str(local_id));
  session.set("person", J::str(person));
  if (!email.empty()) session.set("email", J::str(ToLower(email)));
  if (!idp_session.empty()) session.set("idp_session", J::str(idp_session));
  J stored = session;
  auto previous = impl_->index.Add(std::move(session));
  if (previous) impl_->Reconcile(*previous);
  impl_->Reconcile(stored);
}

void SignalsReceiver::Untrack(const std::string &local_id) {
  auto gone = impl_->index.Take(local_id);
  if (gone) impl_->Reconcile(*gone);
}

void SignalsReceiver::Verify(const std::string &state) {
  std::string endpoint;
  std::string stream_id;
  {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (impl_->have_config) endpoint = Sprint(impl_->config.find("verification_endpoint"));
    stream_id = Sprint(impl_->stream.find("stream_id"));
  }
  if (endpoint.empty()) throw OidcError("ssf", "the transmitter publishes no verification_endpoint");
  J body = J::obj();
  body.set("stream_id", J::str(stream_id));
  if (!state.empty()) body.set("state", J::str(state));
  Answer answer = impl_->Call("POST", endpoint, &body);
  if (answer.status != 200 && answer.status != 204)
    throw OidcError("ssf", Fmt("verification answered %d", answer.status));
}

std::string SignalsReceiver::stream_id() const {
  std::lock_guard<std::mutex> lock(impl_->mu);
  return Sprint(impl_->stream.find("stream_id"));
}

std::vector<std::string> SignalsReceiver::events_requested() const { return impl_->events_requested; }

}  // namespace iya

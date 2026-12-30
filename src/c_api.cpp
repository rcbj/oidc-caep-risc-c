// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "iya_oidc.h"

#include "iya/oidc.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <list>
#include <sstream>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "json.hpp"
#include "session_cache.hpp"
#include "token_cache.hpp"

namespace {

int CodeOf(const std::string &code) {
  if (code == "config") return IYA_OIDC_ERR_CONFIG;
  if (code == "discovery") return IYA_OIDC_ERR_DISCOVERY;
  if (code == "protocol") return IYA_OIDC_ERR_PROTOCOL;
  if (code == "validation") return IYA_OIDC_ERR_VALIDATION;
  if (code == "signature") return IYA_OIDC_ERR_SIGNATURE;
  if (code == "ssf") return IYA_OIDC_ERR_SSF;
  return IYA_OIDC_ERR_PROTOCOL;
}

void Fill(iya_oidc_error *err, int code, const std::string &message, const std::string &oauth) {
  if (!err) return;
  err->code = code;
  std::snprintf(err->message, sizeof err->message, "%s", message.c_str());
  std::snprintf(err->oauth_error, sizeof err->oauth_error, "%s", oauth.c_str());
}

int FailOidc(iya_oidc_error *err, const iya::OidcError &e) {
  int code = CodeOf(e.code);
  Fill(err, code, e.what(), e.oauth_error);
  std::fprintf(stderr, "oidc: %s: %s\n", e.code.c_str(), e.what());
  return code;
}

int FailOther(iya_oidc_error *err, const std::exception &e) {
  Fill(err, IYA_OIDC_ERR_PROTOCOL, e.what(), "");
  std::fprintf(stderr, "oidc: protocol: %s\n", e.what());
  return IYA_OIDC_ERR_PROTOCOL;
}

// The one guard every C entry point goes through: no C++ exception
// crosses into C. An int function with an error out-parameter reports it
// there; any other returns its fallback (NULL, 0) or nothing, and logs.
template <class F>
int GuardC(iya_oidc_error *err, const char *name, F &&fn) {
  try {
    return fn();
  } catch (const iya::OidcError &e) {
    return FailOidc(err, e);
  } catch (const std::exception &e) {
    return FailOther(err, e);
  } catch (...) {
    Fill(err, IYA_OIDC_ERR_PROTOCOL, "an unexpected error", "");
    std::fprintf(stderr, "oidc: protocol: %s: an unexpected error\n", name);
    return IYA_OIDC_ERR_PROTOCOL;
  }
}

template <class T, class F>
T GuardValue(T fallback, const char *name, F &&fn) {
  try {
    return fn();
  } catch (const std::exception &e) {
    std::fprintf(stderr, "oidc: error: %s: %s\n", name, e.what());
  } catch (...) {
    std::fprintf(stderr, "oidc: error: %s: an unexpected error\n", name);
  }
  return fallback;
}

template <class F>
void GuardVoid(const char *name, F &&fn) {
  try {
    fn();
  } catch (const std::exception &e) {
    std::fprintf(stderr, "oidc: error: %s: %s\n", name, e.what());
  } catch (...) {
    std::fprintf(stderr, "oidc: error: %s: an unexpected error\n", name);
  }
}

char *Dup(const std::string &s) {
  char *out = new char[s.size() + 1];
  std::memcpy(out, s.data(), s.size());
  out[s.size()] = '\0';
  return out;
}

// A decision's obligations or advice as a JSON array of {id, type, properties}.
char *ObligationsJson(const std::vector<iya::PepObligation> &list) {
  iya::J out = iya::J::arr();
  for (const iya::PepObligation &one : list) {
    iya::J item = iya::J::obj();
    item.set("id", iya::J::str(one.id));
    item.set("type", iya::J::str(one.type));
    iya::J properties = iya::J::obj();
    try {
      properties = iya::Parse(one.properties_json.empty() ? "{}" : one.properties_json);
    } catch (const std::exception &) {
      properties = iya::J::obj();
    }
    item.set("properties", properties);
    out.a.push_back(std::move(item));
  }
  std::string text = iya::Stringify(out);
  char *copy = new char[text.size() + 1];
  std::memcpy(copy, text.data(), text.size());
  copy[text.size()] = '\0';
  return copy;
}

// with_lists: the obligations and advice too (the caller frees them with
// iya_oidc_decision_free); iya_oidc_decide leaves them NULL.
void FillDecision(const iya::PepDecision &decision, iya_oidc_decision *out, bool with_lists) {
  if (!out) return;
  std::memset(out, 0, sizeof *out);
  std::snprintf(out->kind, sizeof out->kind, "%s", decision.kind.c_str());
  std::snprintf(out->why, sizeof out->why, "%s", decision.why.c_str());
  out->http_status = decision.http_status;
  out->permit = decision.permit ? 1 : 0;
  if (with_lists) {
    out->obligations_json = ObligationsJson(decision.obligations);
    out->advice_json = ObligationsJson(decision.advice);
  }
}

struct RpWrap {
  std::unique_ptr<iya::RelyingParty> rp;
  // Set once when the handle is made and never written again, so
  // iya_oidc_dpop_jkt hands out a pointer every thread may read.
  std::string jkt;
};

std::string Str(const char *s) { return s ? s : ""; }

iya::PepAccess AccessOf(const iya_oidc_access *in) {
  if (!in) throw iya::OidcError("config", "access is required");
  iya::PepAccess access;
  access.action = Str(in->action);
  access.resource_type = Str(in->resource_type);
  access.resource_id = Str(in->resource_id);
  access.action_properties_json = Str(in->action_properties_json);
  access.resource_properties_json = Str(in->resource_properties_json);
  access.context_json = Str(in->context_json);
  return access;
}

// A receiver option's trust anchors: PEM text as given, otherwise a file.
std::string TrustOf(const char *value) {
  std::string text = Str(value);
  if (text.empty() || text.find("-----BEGIN") != std::string::npos) return text;
  std::ifstream in(text, std::ios::binary);
  if (!in) throw iya::OidcError("config", "tls_ca names a file that cannot be read: " + text);
  std::ostringstream body;
  body << in.rdbuf();
  return body.str();
}

// A C session store behind the C++ interface; entries cross as JSON: the
// plaintext object, or the encrypted envelope as it is.
std::string EntryJSON(const iya::SessionTokens &tokens) {
  if (tokens.token_type == iya::kSealedSessionType) return tokens.access_token;
  return iya::Stringify(iya::SessionTokensToJSON(tokens));
}

bool EntryOf(const std::string &text, iya::SessionTokens &out) {
  if (text.rfind("{\"v\":1,", 0) == 0) {
    out = iya::SessionTokens();
    out.token_type = iya::kSealedSessionType;
    out.access_token = text;
    return true;
  }
  iya::J doc;
  try {
    doc = iya::Parse(text);
  } catch (const std::exception &) {
    return false;
  }
  return iya::SessionTokensFromJSON(doc, out);
}

class CSessionStore : public iya::SessionStore {
 public:
  CSessionStore(const iya_oidc_session_store &c, iya_oidc_session_cas_fn cas) : c_(c), cas_(cas) {}

  bool Get(const std::string &id, iya::SessionTokens &out) override {
    if (!c_.get) return false;
    char *raw = nullptr;
    if (c_.get(c_.user, id.c_str(), &raw) != 1 || !raw) {
      std::free(raw);
      return false;
    }
    std::string text = raw;
    iya::tokencache::Wipe(raw, std::strlen(raw));
    std::free(raw);
    bool ok = EntryOf(text, out);
    iya::tokencache::Wipe(text);
    return ok;
  }

  void Put(const std::string &id, const iya::SessionTokens &tokens) override {
    if (!c_.put) return;
    std::string text = EntryJSON(tokens);
    c_.put(c_.user, id.c_str(), text.c_str());
    iya::tokencache::Wipe(text);
  }

  void Remove(const std::string &id) override {
    if (c_.remove) c_.remove(c_.user, id.c_str());
  }

  int CompareAndSet(const std::string &id, const iya::SessionTokens *expected,
                    const iya::SessionTokens *next) override {
    if (!cas_) return -1;
    std::string want = expected ? EntryJSON(*expected) : std::string();
    std::string put = next ? EntryJSON(*next) : std::string();
    int done = cas_(c_.user, id.c_str(), expected ? want.c_str() : nullptr, next ? put.c_str() : nullptr);
    iya::tokencache::Wipe(want);
    iya::tokencache::Wipe(put);
    return done == 1 ? 1 : 0;
  }

 private:
  iya_oidc_session_store c_;
  iya_oidc_session_cas_fn cas_;
};

// A C key provider behind the C++ interface.
class CCacheKeys : public iya::CacheKeyProvider {
 public:
  explicit CCacheKeys(const iya_oidc_cache_keys &c) : c_(c) {}

  void Current(std::string &kid, std::string &key) override {
    char id[65] = {0};
    unsigned char bytes[32];
    int ok = c_.current(c_.user, id, bytes);
    id[64] = '\0';
    if (ok == 1) {
      kid = id;
      key.assign(reinterpret_cast<char *>(bytes), sizeof bytes);
    }
    iya::tokencache::Wipe(bytes, sizeof bytes);
    if (ok != 1) throw iya::OidcError("config", "the cache key provider has no current key");
  }

  bool ById(const std::string &kid, std::string &key) override {
    unsigned char bytes[32];
    int ok = c_.by_id(c_.user, kid.c_str(), bytes);
    if (ok == 1) key.assign(reinterpret_cast<char *>(bytes), sizeof bytes);
    iya::tokencache::Wipe(bytes, sizeof bytes);
    // Below 0: the provider cannot answer now. An error, and the entry stays.
    if (ok < 0) throw iya::OidcError("config", "the cache key provider could not look up a key");
    return ok == 1;
  }

  std::string IndexKey() override {
    unsigned char bytes[32];
    int ok = c_.index_key(c_.user, bytes);
    std::string key;
    if (ok == 1) key.assign(reinterpret_cast<char *>(bytes), sizeof bytes);
    iya::tokencache::Wipe(bytes, sizeof bytes);
    if (ok != 1) throw iya::OidcError("config", "the cache key provider has no index key");
    return key;
  }

 private:
  iya_oidc_cache_keys c_;
};

struct TxnWrap {
  iya::Transaction txn;
};

struct LoginWrap {
  iya::Login login;
};

struct EventSink {
  iya_oidc_on_event_fn fn = nullptr;
  void *user = nullptr;
};

struct RxWrap {
  std::unique_ptr<iya::SignalsReceiver> rx;
  iya::RelyingParty *rp = nullptr;
  // Every stream id iya_oidc_receiver_stream_id has handed out, each kept
  // unchanged until the handle is freed, so a pointer one thread holds is never
  // rewritten by another thread's call.
  std::mutex ids_mu;
  std::list<std::string> stream_ids;
  iya_oidc_on_end_fn on_end = nullptr;
  void *on_end_user = nullptr;
  std::vector<EventSink> sinks;
};

}  // namespace

extern "C" {

const char *iya_oidc_error_name(int code) {
  return GuardValue<const char *>(nullptr, "iya_oidc_error_name", [&]() -> const char * {
    switch (code) {
      case IYA_OIDC_OK:
        return "ok";
      case IYA_OIDC_ERR_CONFIG:
        return "config";
      case IYA_OIDC_ERR_DISCOVERY:
        return "discovery";
      case IYA_OIDC_ERR_PROTOCOL:
        return "protocol";
      case IYA_OIDC_ERR_VALIDATION:
        return "validation";
      case IYA_OIDC_ERR_SIGNATURE:
        return "signature";
      case IYA_OIDC_ERR_SSF:
        return "ssf";
      default:
        return "protocol";
    }
  });
}

const char *iya_oidc_default_scopes(void) {
  return GuardValue<const char *>(nullptr, "iya_oidc_default_scopes", [&]() -> const char * { return iya::DefaultScopes(); });
}

int iya_oidc_hash_claim(const char *value, const char *alg, char *out, size_t out_len, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_hash_claim", [&]() -> int {
    try {
      std::string got = iya::HashClaim(value ? value : "", alg ? alg : "");
      if (out && out_len) std::snprintf(out, out_len, "%s", got.c_str());
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

const char *iya_oidc_event_type(const char *name) {
  return GuardValue<const char *>(nullptr, "iya_oidc_event_type", [&]() -> const char * { return iya::EventURI(name); });
}

int iya_oidc_verify_set(const char *token, const char *jwks_json, char **payload_json, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_verify_set", [&]() -> int {
    try {
      std::string payload = iya::VerifyCompactJWSPayload(token ? token : "", jwks_json ? jwks_json : "");
      if (payload_json) *payload_json = Dup(payload);
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_subject_of(const char *sub_json, const char *issuer, char *person, size_t person_len, char *email,
                        size_t email_len, char *idp_session, size_t idp_len, int *count, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_subject_of", [&]() -> int {
    try {
      iya::SubjectFields got = iya::SubjectOfJSON(sub_json ? sub_json : "", issuer ? issuer : "");
      if (person && person_len) std::snprintf(person, person_len, "%s", got.person.c_str());
      if (email && email_len) std::snprintf(email, email_len, "%s", got.email.c_str());
      if (idp_session && idp_len) std::snprintf(idp_session, idp_len, "%s", got.idp_session.c_str());
      if (count) *count = got.count;
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_resolve_config(const char *json, const char *base_dir, char **out_json, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_resolve_config", [&]() -> int {
    try {
      std::string resolved = iya::ResolveConfigJSON(json ? json : "", base_dir ? base_dir : "");
      if (out_json) *out_json = Dup(resolved);
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_generate_signing_key(const char *alg, const char *kid, char **jwk_out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_generate_signing_key", [&]() -> int {
    try {
      std::string jwk = iya::GenerateSigningKey(Str(alg), Str(kid));
      if (jwk_out) *jwk_out = Dup(jwk);
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_generate_encryption_key(const char *alg, const char *kid, char **jwk_out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_generate_encryption_key", [&]() -> int {
    try {
      std::string jwk = iya::GenerateEncryptionKey(Str(alg), Str(kid));
      if (jwk_out) *jwk_out = Dup(jwk);
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_client_jwks(const iya_oidc_rp *rp, char **jwks_out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_client_jwks", [&]() -> int {
    try {
      auto *wrap = reinterpret_cast<const RpWrap *>(rp);
      if (!wrap || !wrap->rp) throw iya::OidcError("config", "no relying party");
      std::string jwks = wrap->rp->ClientJwks();
      if (jwks_out) *jwks_out = Dup(jwks);
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_create(const char *config_json, iya_oidc_rp **out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_create", [&]() -> int {
    try {
      auto rp = iya::RelyingParty::Create(config_json ? config_json : "");
      if (out) {
        auto *wrap = new RpWrap();
        wrap->rp = std::move(rp);
        wrap->jkt = wrap->rp->dpop_jkt();
        *out = reinterpret_cast<iya_oidc_rp *>(wrap);
      }
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_open_file(const char *path, iya_oidc_rp **out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_open_file", [&]() -> int {
    try {
      auto rp = iya::RelyingParty::FromFile(path ? path : "");
      if (out) {
        auto *wrap = new RpWrap();
        wrap->rp = std::move(rp);
        wrap->jkt = wrap->rp->dpop_jkt();
        *out = reinterpret_cast<iya_oidc_rp *>(wrap);
      }
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

void iya_oidc_rp_free(iya_oidc_rp *rp) {
  GuardVoid("iya_oidc_rp_free", [&] { delete reinterpret_cast<RpWrap *>(rp); });
}

int iya_oidc_authorize(iya_oidc_rp *rp, iya_oidc_txn **out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_authorize", [&]() -> int {
    try {
      auto *wrap = reinterpret_cast<RpWrap *>(rp);
      if (!wrap || !wrap->rp) {
        iya::OidcError e("config", "relying party is null");
        return FailOidc(err, e);
      }
      iya::Transaction txn = wrap->rp->Authorize();
      if (out) {
        auto *held = new TxnWrap();
        held->txn = std::move(txn);
        *out = reinterpret_cast<iya_oidc_txn *>(held);
      }
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_authorize_with(iya_oidc_rp *rp, const char *redirect_uri, const char *scope, const char *acr_values,
                            iya_oidc_txn **out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_authorize_with", [&]() -> int {
    try {
      auto *wrap = reinterpret_cast<RpWrap *>(rp);
      if (!wrap || !wrap->rp) {
        iya::OidcError e("config", "relying party is null");
        return FailOidc(err, e);
      }
      iya::AuthorizeOptions opts;
      opts.redirect_uri = Str(redirect_uri);
      opts.scope = Str(scope);
      opts.acr_values = Str(acr_values);
      iya::Transaction txn = wrap->rp->Authorize(opts);
      if (out) {
        auto *held = new TxnWrap();
        held->txn = std::move(txn);
        *out = reinterpret_cast<iya_oidc_txn *>(held);
      }
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

iya_oidc_txn *iya_oidc_txn_clone(const iya_oidc_txn *txn) {
  return GuardValue<iya_oidc_txn *>(nullptr, "iya_oidc_txn_clone", [&]() -> iya_oidc_txn * {
    if (!txn) return nullptr;
    auto *src = reinterpret_cast<const TxnWrap *>(txn);
    auto *held = new TxnWrap();
    held->txn = src->txn;
    return reinterpret_cast<iya_oidc_txn *>(held);
  });
}

void iya_oidc_txn_set_state(iya_oidc_txn *txn, const char *state) {
  GuardVoid("iya_oidc_txn_set_state", [&] {
    if (!txn) return;
    reinterpret_cast<TxnWrap *>(txn)->txn.state = state ? state : "";
  });
}

void iya_oidc_txn_set_nonce(iya_oidc_txn *txn, const char *nonce) {
  GuardVoid("iya_oidc_txn_set_nonce", [&] {
    if (!txn) return;
    reinterpret_cast<TxnWrap *>(txn)->txn.nonce = nonce ? nonce : "";
  });
}

const char *iya_oidc_txn_url(const iya_oidc_txn *txn) {
  return GuardValue<const char *>(nullptr, "iya_oidc_txn_url", [&]() -> const char * {
    if (!txn) return "";
    return reinterpret_cast<const TxnWrap *>(txn)->txn.url.c_str();
  });
}

const char *iya_oidc_txn_state(const iya_oidc_txn *txn) {
  return GuardValue<const char *>(nullptr, "iya_oidc_txn_state", [&]() -> const char * {
    if (!txn) return "";
    return reinterpret_cast<const TxnWrap *>(txn)->txn.state.c_str();
  });
}

const char *iya_oidc_txn_acr_values(const iya_oidc_txn *txn) {
  return GuardValue<const char *>(nullptr, "iya_oidc_txn_acr_values", [&]() -> const char * {
    if (!txn) return "";
    return reinterpret_cast<const TxnWrap *>(txn)->txn.acr_values.c_str();
  });
}

void iya_oidc_txn_free(iya_oidc_txn *txn) {
  GuardVoid("iya_oidc_txn_free", [&] { delete reinterpret_cast<TxnWrap *>(txn); });
}

int iya_oidc_complete(iya_oidc_rp *rp, const char *const *keys, const char *const *vals, size_t nquery,
                      const iya_oidc_txn *txn, iya_oidc_login **out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_complete", [&]() -> int {
    return iya_oidc_complete_session(rp, keys, vals, nquery, txn, nullptr, out, err);
  });
}

int iya_oidc_complete_session(iya_oidc_rp *rp, const char *const *keys, const char *const *vals, size_t nquery,
                              const iya_oidc_txn *txn, const char *session_id, iya_oidc_login **out,
                              iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_complete_session", [&]() -> int {
    try {
      auto *wrap = reinterpret_cast<RpWrap *>(rp);
      auto *held = reinterpret_cast<const TxnWrap *>(txn);
      if (!wrap || !wrap->rp || !held) {
        iya::OidcError e("validation", "relying party or transaction is null");
        return FailOidc(err, e);
      }
      std::map<std::string, std::string> query;
      for (size_t i = 0; i < nquery; i++) {
        const char *key = keys && keys[i] ? keys[i] : "";
        const char *val = vals && vals[i] ? vals[i] : "";
        query[key] = val;
      }
      iya::Login login = wrap->rp->Complete(query, held->txn, Str(session_id));
      if (out) {
        auto *box = new LoginWrap();
        box->login = std::move(login);
        *out = reinterpret_cast<iya_oidc_login *>(box);
      }
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_refresh(iya_oidc_rp *rp, const char *refresh_token, const char *scope, const iya_oidc_login *previous,
                     iya_oidc_login **out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_refresh", [&]() -> int {
    try {
      auto *wrap = reinterpret_cast<RpWrap *>(rp);
      if (!wrap || !wrap->rp) {
        iya::OidcError e("protocol", "relying party is null");
        return FailOidc(err, e);
      }
      const iya::Login *prev = nullptr;
      if (previous) prev = &reinterpret_cast<const LoginWrap *>(previous)->login;
      iya::Login login = wrap->rp->Refresh(refresh_token ? refresh_token : "", scope ? scope : "", prev);
      if (out) {
        auto *box = new LoginWrap();
        box->login = std::move(login);
        *out = reinterpret_cast<iya_oidc_login *>(box);
      }
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_client_credentials(iya_oidc_rp *rp, const char *scope, char **access_token, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_client_credentials", [&]() -> int {
    try {
      auto *wrap = reinterpret_cast<RpWrap *>(rp);
      if (!wrap || !wrap->rp) {
        iya::OidcError e("protocol", "relying party is null");
        return FailOidc(err, e);
      }
      iya::Access access = wrap->rp->ClientCredentials(scope ? scope : "");
      if (access_token) *access_token = Dup(access.access_token);
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_userinfo(iya_oidc_rp *rp, const char *access_token, const char *expected_sub, char **sub_out,
                      iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_userinfo", [&]() -> int {
    try {
      auto *wrap = reinterpret_cast<RpWrap *>(rp);
      if (!wrap || !wrap->rp) {
        iya::OidcError e("validation", "relying party is null");
        return FailOidc(err, e);
      }
      std::string sub = wrap->rp->UserInfoSubject(access_token ? access_token : "", expected_sub ? expected_sub : "");
      if (sub_out) *sub_out = Dup(sub);
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_decide(iya_oidc_rp *rp, const iya_oidc_login *login, const char *action, const char *resource_type,
                    const char *resource_id, const char *userinfo_json, iya_oidc_decision *out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_decide", [&]() -> int {
    try {
      auto *wrap = reinterpret_cast<RpWrap *>(rp);
      if (!wrap || !wrap->rp) {
        iya::OidcError e("validation", "relying party is null");
        return FailOidc(err, e);
      }
      iya::Login who;
      if (login) who = reinterpret_cast<const LoginWrap *>(login)->login;
      iya::PepDecision decision =
          wrap->rp->Decide(who, Str(action), Str(resource_type), Str(resource_id), Str(userinfo_json));
      FillDecision(decision, out, false);
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_decide_access(iya_oidc_rp *rp, const iya_oidc_login *login, const iya_oidc_access *access,
                           const char *userinfo_json, iya_oidc_decision *out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_decide_access", [&]() -> int {
    if (out) std::memset(out, 0, sizeof *out);
    try {
      auto *wrap = reinterpret_cast<RpWrap *>(rp);
      if (!wrap || !wrap->rp) {
        iya::OidcError e("validation", "relying party is null");
        return FailOidc(err, e);
      }
      iya::PepAccess asked = AccessOf(access);
      iya::Login who;
      if (login) who = reinterpret_cast<const LoginWrap *>(login)->login;
      FillDecision(wrap->rp->Decide(who, asked, Str(userinfo_json)), out, true);
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_decide_session(iya_oidc_rp *rp, const char *session_id, const iya_oidc_access *access,
                            const char *userinfo_json, iya_oidc_decision *out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_decide_session", [&]() -> int {
    if (out) std::memset(out, 0, sizeof *out);
    try {
      auto *wrap = reinterpret_cast<RpWrap *>(rp);
      if (!wrap || !wrap->rp) {
        iya::OidcError e("validation", "relying party is null");
        return FailOidc(err, e);
      }
      iya::PepAccess asked = AccessOf(access);
      FillDecision(wrap->rp->DecideSession(Str(session_id), asked, Str(userinfo_json)), out, true);
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

void iya_oidc_decision_free(iya_oidc_decision *decision) {
  GuardVoid("iya_oidc_decision_free", [&] {
    if (!decision) return;
    delete[] decision->obligations_json;
    delete[] decision->advice_json;
    decision->obligations_json = nullptr;
    decision->advice_json = nullptr;
  });
}

int iya_oidc_pep_status(const iya_oidc_rp *rp, char **json_out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_pep_status", [&]() -> int {
    try {
      auto *wrap = reinterpret_cast<const RpWrap *>(rp);
      if (!wrap || !wrap->rp || !json_out) {
        iya::OidcError e("config", "relying party and json_out are required");
        return FailOidc(err, e);
      }
      *json_out = Dup(wrap->rp->PepStatusJSON());
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_pep_built(void) {
  return GuardValue<int>(0, "iya_oidc_pep_built", [&]() -> int { return iya::HasEmbeddedPep() ? 1 : 0; });
}

char *iya_oidc_end_session_url(iya_oidc_rp *rp, const char *id_token, const char *state) {
  return GuardValue<char *>(nullptr, "iya_oidc_end_session_url", [&]() -> char * {
    auto *wrap = reinterpret_cast<RpWrap *>(rp);
    if (!wrap || !wrap->rp) return nullptr;
    iya::EndSessionOptions opts;
    opts.id_token = id_token ? id_token : "";
    opts.state = state ? state : "";
    return Dup(wrap->rp->EndSessionURL(opts));
  });
}

const char *iya_oidc_login_subject(const iya_oidc_login *login) {
  return GuardValue<const char *>(nullptr, "iya_oidc_login_subject", [&]() -> const char * {
    if (!login) return "";
    return reinterpret_cast<const LoginWrap *>(login)->login.subject.c_str();
  });
}
const char *iya_oidc_login_issuer(const iya_oidc_login *login) {
  return GuardValue<const char *>(nullptr, "iya_oidc_login_issuer", [&]() -> const char * {
    if (!login) return "";
    return reinterpret_cast<const LoginWrap *>(login)->login.issuer.c_str();
  });
}
const char *iya_oidc_login_email(const iya_oidc_login *login) {
  return GuardValue<const char *>(nullptr, "iya_oidc_login_email", [&]() -> const char * {
    if (!login) return "";
    return reinterpret_cast<const LoginWrap *>(login)->login.email.c_str();
  });
}
const char *iya_oidc_login_preferred_username(const iya_oidc_login *login) {
  return GuardValue<const char *>(nullptr, "iya_oidc_login_preferred_username", [&]() -> const char * {
    if (!login) return "";
    return reinterpret_cast<const LoginWrap *>(login)->login.preferred_username.c_str();
  });
}
const char *iya_oidc_login_sid(const iya_oidc_login *login) {
  return GuardValue<const char *>(nullptr, "iya_oidc_login_sid", [&]() -> const char * {
    if (!login) return "";
    return reinterpret_cast<const LoginWrap *>(login)->login.sid.c_str();
  });
}
const char *iya_oidc_login_access_token(const iya_oidc_login *login) {
  return GuardValue<const char *>(nullptr, "iya_oidc_login_access_token", [&]() -> const char * {
    if (!login) return "";
    return reinterpret_cast<const LoginWrap *>(login)->login.access_token.c_str();
  });
}
const char *iya_oidc_login_id_token(const iya_oidc_login *login) {
  return GuardValue<const char *>(nullptr, "iya_oidc_login_id_token", [&]() -> const char * {
    if (!login) return "";
    return reinterpret_cast<const LoginWrap *>(login)->login.id_token.c_str();
  });
}
const char *iya_oidc_login_refresh_token(const iya_oidc_login *login) {
  return GuardValue<const char *>(nullptr, "iya_oidc_login_refresh_token", [&]() -> const char * {
    if (!login) return "";
    return reinterpret_cast<const LoginWrap *>(login)->login.refresh_token.c_str();
  });
}

const char *iya_oidc_login_token_type(const iya_oidc_login *login) {
  return GuardValue<const char *>(nullptr, "iya_oidc_login_token_type", [&]() -> const char * {
    if (!login) return "";
    return reinterpret_cast<const LoginWrap *>(login)->login.token_type.c_str();
  });
}
const char *iya_oidc_login_session_id(const iya_oidc_login *login) {
  return GuardValue<const char *>(nullptr, "iya_oidc_login_session_id", [&]() -> const char * {
    if (!login) return "";
    return reinterpret_cast<const LoginWrap *>(login)->login.session_id.c_str();
  });
}
const char *iya_oidc_login_acr(const iya_oidc_login *login) {
  return GuardValue<const char *>(nullptr, "iya_oidc_login_acr", [&]() -> const char * {
    if (!login) return "";
    return reinterpret_cast<const LoginWrap *>(login)->login.acr.c_str();
  });
}

int iya_oidc_session_access_token(iya_oidc_rp *rp, const char *session_id, char **access_token, char **token_type,
                                  iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_session_access_token", [&]() -> int {
    try {
      auto *wrap = reinterpret_cast<RpWrap *>(rp);
      if (!wrap || !wrap->rp) {
        iya::OidcError e("protocol", "relying party is null");
        return FailOidc(err, e);
      }
      iya::Access access = wrap->rp->SessionAccessToken(Str(session_id));
      if (access_token) *access_token = Dup(access.access_token);
      if (token_type) *token_type = Dup(access.token_type);
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

void iya_oidc_session_remove(iya_oidc_rp *rp, const char *session_id) {
  GuardVoid("iya_oidc_session_remove", [&] {
    auto *wrap = reinterpret_cast<RpWrap *>(rp);
    if (!wrap || !wrap->rp) return;
    try {
      wrap->rp->RemoveSession(Str(session_id));
    } catch (const std::exception &e) {
      std::fprintf(stderr, "oidc: protocol: %s\n", e.what());
    }
  });
}

int iya_oidc_set_session_store(iya_oidc_rp *rp, const iya_oidc_session_store *store, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_set_session_store", [&]() -> int {
    auto *wrap = reinterpret_cast<RpWrap *>(rp);
    if (!wrap || !wrap->rp) {
      iya::OidcError e("config", "relying party is null");
      return FailOidc(err, e);
    }
    if (store && (!store->get || !store->put || !store->remove)) {
      iya::OidcError e("config", "a session store needs get, put and remove");
      return FailOidc(err, e);
    }
    if (store) wrap->rp->SetSessionStore(std::make_shared<CSessionStore>(*store, nullptr));
    else wrap->rp->SetSessionStore(nullptr);
    return IYA_OIDC_OK;
  });
}

int iya_oidc_set_session_store_cas(iya_oidc_rp *rp, const iya_oidc_session_store *store,
                                   iya_oidc_session_cas_fn compare_and_set, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_set_session_store_cas", [&]() -> int {
    auto *wrap = reinterpret_cast<RpWrap *>(rp);
    if (!wrap || !wrap->rp) {
      iya::OidcError e("config", "relying party is null");
      return FailOidc(err, e);
    }
    if (!store || !store->get || !store->put || !store->remove || !compare_and_set) {
      iya::OidcError e("config", "a session store needs get, put, remove and compare_and_set");
      return FailOidc(err, e);
    }
    try {
      wrap->rp->SetSessionStore(std::make_shared<CSessionStore>(*store, compare_and_set));
    } catch (const std::exception &e) {
      // Out of memory, say: no C++ exception crosses into C.
      return FailOther(err, e);
    }
    return IYA_OIDC_OK;
  });
}

int iya_oidc_set_cache_keys(iya_oidc_rp *rp, const iya_oidc_cache_keys *keys, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_set_cache_keys", [&]() -> int {
    auto *wrap = reinterpret_cast<RpWrap *>(rp);
    if (!wrap || !wrap->rp) {
      iya::OidcError e("config", "relying party is null");
      return FailOidc(err, e);
    }
    if (keys && (!keys->current || !keys->by_id || !keys->index_key)) {
      iya::OidcError e("config", "a cache key provider needs current, by_id and index_key");
      return FailOidc(err, e);
    }
    try {
      if (keys) wrap->rp->SetCacheKeyProvider(std::make_shared<CCacheKeys>(*keys));
      else wrap->rp->SetCacheKeyProvider(nullptr);
    } catch (const std::exception &e) {
      // Out of memory, say: no C++ exception crosses into C.
      return FailOther(err, e);
    }
    return IYA_OIDC_OK;
  });
}

char *iya_oidc_session_store_key(iya_oidc_rp *rp, const char *session_id) {
  return GuardValue<char *>(nullptr, "iya_oidc_session_store_key", [&]() -> char * {
    auto *wrap = reinterpret_cast<RpWrap *>(rp);
    if (!wrap || !wrap->rp) return nullptr;
    try {
      return Dup(wrap->rp->SessionStoreKey(Str(session_id)));
    } catch (const std::exception &e) {
      std::fprintf(stderr, "oidc: config: %s\n", e.what());
      return nullptr;
    }
  });
}

int iya_oidc_sessions_remove_of(iya_oidc_rp *rp, const char *kind, const char *value, size_t *removed,
                                iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_sessions_remove_of", [&]() -> int {
    if (removed) *removed = 0;
    try {
      auto *wrap = reinterpret_cast<RpWrap *>(rp);
      if (!wrap || !wrap->rp) {
        iya::OidcError e("config", "relying party is null");
        return FailOidc(err, e);
      }
      size_t n = wrap->rp->RemoveSessionsOf(Str(kind), Str(value));
      if (removed) *removed = n;
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

void iya_oidc_index_sessions(iya_oidc_rp *rp, int on) {
  GuardVoid("iya_oidc_index_sessions", [&] {
    auto *wrap = reinterpret_cast<RpWrap *>(rp);
    if (wrap && wrap->rp) wrap->rp->IndexSessionsForSignals(on != 0);
  });
}

int iya_oidc_harden_process(unsigned flags, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_harden_process", [&]() -> int {
    try {
      iya::HardenProcess(flags);
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_resource_request(iya_oidc_rp *rp, const char *method, const char *url, const char *access_token,
                              const char *body, const char *content_type, int *status, char **response_body,
                              iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_resource_request", [&]() -> int {
    try {
      auto *wrap = reinterpret_cast<RpWrap *>(rp);
      if (!wrap || !wrap->rp) {
        iya::OidcError e("protocol", "relying party is null");
        return FailOidc(err, e);
      }
      std::vector<std::pair<std::string, std::string>> headers = {{"accept", "application/json"}};
      std::string payload;
      const std::string *sent = nullptr;
      if (body) {
        payload = body;
        sent = &payload;
        headers.emplace_back("content-type", content_type && content_type[0] ? content_type : "application/json");
      }
      iya::ResourceResponse answer = wrap->rp->ResourceRequest(Str(method), Str(url), Str(access_token), headers, sent);
      if (status) *status = answer.status;
      if (response_body) *response_body = Dup(answer.body);
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_dpop(const iya_oidc_rp *rp) {
  return GuardValue<int>(0, "iya_oidc_dpop", [&]() -> int {
    auto *wrap = reinterpret_cast<const RpWrap *>(rp);
    if (!wrap || !wrap->rp) return 0;
    return wrap->rp->dpop() ? 1 : 0;
  });
}

const char *iya_oidc_dpop_jkt(const iya_oidc_rp *rp) {
  return GuardValue<const char *>(nullptr, "iya_oidc_dpop_jkt", [&]() -> const char * {
    auto *wrap = reinterpret_cast<const RpWrap *>(rp);
    if (!wrap || !wrap->rp) return "";
    return wrap->jkt.c_str();
  });
}

void iya_oidc_login_free(iya_oidc_login *login) {
  GuardVoid("iya_oidc_login_free", [&] { delete reinterpret_cast<LoginWrap *>(login); });
}

int iya_oidc_receiver_new(const char *transmitter, iya_oidc_on_end_fn on_end, void *user, const char *authorization,
                          int poll_interval_ms, iya_oidc_receiver **out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_receiver_new", [&]() -> int {
    try {
      auto *box = new RxWrap();
      box->on_end = on_end;
      box->on_end_user = user;
      iya::SignalsReceiver::Options opts;
      opts.poll_interval_ms = poll_interval_ms;
      if (authorization && authorization[0]) {
        std::string header = authorization;
        opts.headers = [header] { return std::map<std::string, std::string>{{"Authorization", header}}; };
      }
      box->rx = iya::SignalsReceiver::New(
          transmitter ? transmitter : "",
          [box](const std::vector<std::string> &ids, const iya::SignalEvent &) {
            if (!box->on_end) return;
            std::vector<const char *> ptrs;
            ptrs.reserve(ids.size());
            for (const auto &id : ids) ptrs.push_back(id.c_str());
            box->on_end(ptrs.empty() ? nullptr : ptrs.data(), ptrs.size(), box->on_end_user);
          },
          opts);
      if (out) *out = reinterpret_cast<iya_oidc_receiver *>(box);
      else delete box;
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_receiver_new_for_rp(const char *transmitter, iya_oidc_on_end_fn on_end, void *user, iya_oidc_rp *rp,
                                 const char *scope, iya_oidc_receiver **out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_receiver_new_for_rp", [&]() -> int {
    auto *party = reinterpret_cast<RpWrap *>(rp);
    if (!party || !party->rp) {
      iya::OidcError e("config", "relying party is null");
      return FailOidc(err, e);
    }
    RxWrap *box = nullptr;
    try {
      box = new RxWrap();
      box->on_end = on_end;
      box->on_end_user = user;
      box->rp = party->rp.get();
      iya::SignalsReceiver::Options opts = iya::SignalsOptionsFor(*party->rp, Str(scope));
      box->rx = iya::SignalsReceiver::New(
          transmitter ? transmitter : "",
          [box](const std::vector<std::string> &ids, const iya::SignalEvent &) {
            for (const auto &id : ids) box->rp->RemoveSession(id);
            if (!box->on_end) return;
            std::vector<const char *> ptrs;
            ptrs.reserve(ids.size());
            for (const auto &id : ids) ptrs.push_back(id.c_str());
            box->on_end(ptrs.empty() ? nullptr : ptrs.data(), ptrs.size(), box->on_end_user);
          },
          opts);
      if (out) *out = reinterpret_cast<iya_oidc_receiver *>(box);
      else delete box;
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      delete box;
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      delete box;
      return FailOther(err, e);
    }
  });
}

void iya_oidc_receiver_options_init(iya_oidc_receiver_options *options) {
  GuardVoid("iya_oidc_receiver_options_init", [&] {
    if (!options) return;
    std::memset(options, 0, sizeof *options);
    options->add_subjects = 1;
  });
}

int iya_oidc_receiver_create(const iya_oidc_receiver_options *options, iya_oidc_on_end_fn on_end, void *user,
                             iya_oidc_receiver **out, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_receiver_create", [&]() -> int {
    RxWrap *box = nullptr;
    try {
      if (!options) throw iya::OidcError("config", "receiver options are required");
      if (options->tls_cert && options->tls_cert[0])
        throw iya::OidcError("config",
                             "tls_cert is not supported: the receiver authenticates with the relying party's token");
      if (options->tls_key && options->tls_key[0])
        throw iya::OidcError("config",
                             "tls_key is not supported: the receiver authenticates with the relying party's token");
      auto *party = reinterpret_cast<RpWrap *>(options->pep_of);
      if (party && !party->rp) throw iya::OidcError("config", "pep_of is not a relying party");
      box = new RxWrap();
      box->on_end = on_end;
      box->on_end_user = user;
      iya::SignalsReceiver::Options opts;
      if (party) {
        box->rp = party->rp.get();
        opts = iya::SignalsOptionsFor(*party->rp, Str(options->scope));
      } else if (options->authorization && options->authorization[0]) {
        std::string header = options->authorization;
        opts.headers = [header] { return std::map<std::string, std::string>{{"Authorization", header}}; };
      }
      std::string ca = TrustOf(options->tls_ca);
      if (!ca.empty()) opts.tls_ca = ca;
      if (options->poll_interval_ms > 0) opts.poll_interval_ms = options->poll_interval_ms;
      opts.description = Str(options->description);
      opts.add_subjects = options->add_subjects != 0;
      box->rx = iya::SignalsReceiver::New(
          Str(options->transmitter),
          [box](const std::vector<std::string> &ids, const iya::SignalEvent &) {
            if (box->rp)
              for (const auto &id : ids) box->rp->RemoveSession(id);
            if (!box->on_end) return;
            std::vector<const char *> ptrs;
            ptrs.reserve(ids.size());
            for (const auto &id : ids) ptrs.push_back(id.c_str());
            box->on_end(ptrs.empty() ? nullptr : ptrs.data(), ptrs.size(), box->on_end_user);
          },
          opts);
      if (out) *out = reinterpret_cast<iya_oidc_receiver *>(box);
      else delete box;
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      delete box;
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      delete box;
      return FailOther(err, e);
    }
  });
}

int iya_oidc_receiver_on(iya_oidc_receiver *rx, const char *event_type, iya_oidc_on_event_fn fn, void *user,
                         iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_receiver_on", [&]() -> int {
    try {
      auto *box = reinterpret_cast<RxWrap *>(rx);
      if (!box || !box->rx) {
        iya::OidcError e("config", "receiver is null");
        return FailOidc(err, e);
      }
      box->sinks.push_back(EventSink{fn, user});
      size_t index = box->sinks.size() - 1;
      box->rx->On(event_type ? event_type : "", [box, index](const iya::SignalEvent &event) {
        EventSink &sink = box->sinks[index];
        if (sink.fn) sink.fn(event.type.c_str(), event.ended ? 1 : 0, sink.user);
      });
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_receiver_start(iya_oidc_receiver *rx, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_receiver_start", [&]() -> int {
    try {
      auto *box = reinterpret_cast<RxWrap *>(rx);
      if (!box || !box->rx) {
        iya::OidcError e("ssf", "receiver is null");
        return FailOidc(err, e);
      }
      box->rx->Start();
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

void iya_oidc_receiver_stop(iya_oidc_receiver *rx) {
  GuardVoid("iya_oidc_receiver_stop", [&] {
    auto *box = reinterpret_cast<RxWrap *>(rx);
    if (!box || !box->rx) return;
    box->rx->Stop();
  });
}

int iya_oidc_receiver_poll_once(iya_oidc_receiver *rx, int *more, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_receiver_poll_once", [&]() -> int {
    try {
      auto *box = reinterpret_cast<RxWrap *>(rx);
      if (!box || !box->rx) {
        iya::OidcError e("ssf", "receiver is null");
        return FailOidc(err, e);
      }
      bool again = box->rx->PollOnce();
      if (more) *more = again ? 1 : 0;
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_receiver_track(iya_oidc_receiver *rx, const char *local_id, const char *person, const char *email,
                            const char *idp_session, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_receiver_track", [&]() -> int {
    try {
      auto *box = reinterpret_cast<RxWrap *>(rx);
      if (!box || !box->rx) {
        iya::OidcError e("ssf", "receiver is null");
        return FailOidc(err, e);
      }
      box->rx->Track(local_id ? local_id : "", person ? person : "", email ? email : "", idp_session ? idp_session : "");
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

int iya_oidc_receiver_verify(iya_oidc_receiver *rx, const char *state, iya_oidc_error *err) {
  return GuardC(err, "iya_oidc_receiver_verify", [&]() -> int {
    try {
      auto *box = reinterpret_cast<RxWrap *>(rx);
      if (!box || !box->rx) {
        iya::OidcError e("ssf", "receiver is null");
        return FailOidc(err, e);
      }
      box->rx->Verify(state ? state : "");
      return IYA_OIDC_OK;
    } catch (const iya::OidcError &e) {
      return FailOidc(err, e);
    } catch (const std::exception &e) {
      return FailOther(err, e);
    }
  });
}

const char *iya_oidc_receiver_stream_id(iya_oidc_receiver *rx) {
  return GuardValue<const char *>(nullptr, "iya_oidc_receiver_stream_id", [&]() -> const char * {
    auto *box = reinterpret_cast<RxWrap *>(rx);
    if (!box || !box->rx) return "";
    std::string id = box->rx->stream_id();
    std::lock_guard<std::mutex> lock(box->ids_mu);
    for (const auto &kept : box->stream_ids)
      if (kept == id) return kept.c_str();
    box->stream_ids.push_back(std::move(id));
    return box->stream_ids.back().c_str();
  });
}

void iya_oidc_receiver_free(iya_oidc_receiver *rx) {
  GuardVoid("iya_oidc_receiver_free", [&] { delete reinterpret_cast<RxWrap *>(rx); });
}

void iya_oidc_string_free(char *s) {
  GuardVoid("iya_oidc_string_free", [&] { delete[] s; });
}

}  // extern "C"

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Binds tests/sig_vectors.cpp to this library: a Security Event Token is
// verified with iya::VerifyCompactJWSPayload (the receiver's check), an ID token
// with iya::VerifyIDTokenSignature (the signature step of the ID token validator)
// accepting every algorithm this library lists for ID tokens.

#pragma once

#include "b64.hpp"
#include "crypto.hpp"
#include "iya/oidc.hpp"
#include "json.hpp"
#include "sigalg.hpp"

#include <string>
#include <vector>

#define SIG_VECTORS_XML 0
#define SIG_VECTORS_ID_TOKEN 1

struct Outcome {
  bool ok = false;
  std::string payload;
  std::string code;
  std::string message;
};

constexpr const char* kSignatureCode = "signature";

inline Outcome verify_set(const std::string& token, const std::string& jwks_json) {
  Outcome out;
  try {
    out.payload = iya::VerifyCompactJWSPayload(token, jwks_json);
    out.ok = true;
  } catch (const iya::OidcError& err) {
    out.code = err.code;
    out.message = err.what();
  }
  return out;
}

inline Outcome verify_id_token(const std::string& alg, const std::string& token, const std::string& jwks_json) {
  (void)alg;
  Outcome out;
  try {
    iya::J doc = iya::Parse(jwks_json);
    std::vector<iya::J> keys;
    std::string secret;
    if (const iya::J* list = doc.find("keys")) {
      for (const auto& key : list->a) {
        if (iya::Sprint(key.find("kty")) == "oct") {
          auto raw = iya::B64URLDecode(iya::Sprint(key.find("k")), "k");
          secret.assign(raw.begin(), raw.end());
        } else {
          keys.push_back(key);
        }
      }
    }
    iya::VerifyIDTokenSignature(token, iya::IDTokenAlgs(), keys, secret);
    out.ok = true;
  } catch (const iya::OidcError& err) {
    out.code = err.code;
    out.message = err.what();
  }
  return out;
}

inline const std::vector<std::string>& jws_allow_list() { return iya::SupportedJWSAlgs(); }
inline const std::vector<std::string>& id_token_allow_list() { return iya::IDTokenAlgs(); }

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "pep_wire.hpp"
#include "crypto.hpp"

#include "iya/oidc.hpp"

namespace iya {
namespace {

iya::pep::J PepJson(const J &doc) {
  try {
    return iya::pep::Parse(Stringify(doc));
  } catch (const std::exception &e) {
    throw OidcError("config", e.what());
  }
}

std::string PepMessage(const iya::pep::PepError &e) {
  if (!e.message.empty()) return e.message;
  return e.what();
}

}  // namespace

std::unique_ptr<PepBox> BuildPep(const J &config, const J &metadata) {
  const J *section = config.find("pep");
  if (!section || section->type == JType::Null) return nullptr;
  if (section->type != JType::Object) throw OidcError("config", "pep must be an object");
  J copy = *section;
  // The library's own values, unless the section names its own. signals is
  // omitted from a resolved configuration when it stays on.
  if (!copy.has("signals")) {
    bool on = true;
    const J *sig = config.find("signals");
    if (sig && sig->type == JType::Bool && !sig->b) on = false;
    copy.set("signals", J::boolean(on));
  }
  if (!copy.has("tlsCa")) {
    const J *ca = config.find("tlsCa");
    if (ca && ca->type == JType::String && ca->s.find("-----BEGIN") != std::string::npos)
      copy.set("tlsCa", *ca);
  }
  std::string issuer = Sprint(metadata.find("issuer"));
  if (issuer.empty()) issuer = Sprint(config.find("issuer"));
  std::string application = Sprint(config.find("clientId"));
  iya::pep::PepConfig pep_config;
  try {
    pep_config = iya::pep::PepConfig::FromJson(PepJson(copy), issuer, application);
  } catch (const iya::pep::PepError &e) {
    throw OidcError("config", PepMessage(e));
  }
  iya::pep::Pep pep = [&] {
    try {
      return iya::pep::Pep::Create(std::move(pep_config));
    } catch (const iya::pep::PepError &e) {
      throw OidcError("config", PepMessage(e));
    }
  }();
  std::string thumb = pep.KeyThumbprint();
  std::string private_pem = Sprint(config.find("privateKeyPem"));
  if (!private_pem.empty()) {
    auto got = iya::pep::PemThumbprint(private_pem);
    bool same = got && *got == thumb;
    try {
      same = same || LoadSigner(private_pem, "the private key").thumbprint() == thumb;
    } catch (const std::exception &) {
    }
    if (same)
      throw OidcError("config",
                      "pep.assertionKey is the private_key_jwt key; the PEP needs a key of its own");
  }
  return std::make_unique<PepBox>(std::move(pep));
}

void RefuseSharedDpop(PepBox &box, const std::string &dpop_pem, const std::string &dpop_jkt) {
  if (dpop_jkt.empty()) return;
  std::string thumb = box.pep.KeyThumbprint();
  bool clash = false;
  // dpop_jkt is the RFC 7638 thumbprint of the DPoP key, read or generated.
  clash = dpop_jkt == thumb;
  if (!dpop_pem.empty()) {
    auto got = iya::pep::PemThumbprint(dpop_pem);
    clash = clash || (got && *got == thumb);
  }
  if (clash)
    throw OidcError("config", "pep.assertionKey is the DPoP key; the PEP needs a key of its own");
}

}  // namespace iya

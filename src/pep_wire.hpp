// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#ifndef IYA_OIDC_PEP_WIRE_HPP
#define IYA_OIDC_PEP_WIRE_HPP

#include "iya/pep.hpp"
#include "json.hpp"

#include <memory>
#include <string>

namespace iya {

// The embedded PEP. The engine is iya::pep; this library only builds it.
struct PepBox {
  iya::pep::Pep pep;
  explicit PepBox(iya::pep::Pep value) : pep(std::move(value)) {}
};

// nullptr when the resolved configuration has no pep section. Does not Start.
// A bad section or a key shared with the relying party is OidcError("config").
std::unique_ptr<PepBox> BuildPep(const J &config, const J &metadata);

// When a DPoP key was created: the PEM's thumbprint when that PEM exists,
// otherwise dpop_jkt (a generated key has no PEM).
void RefuseSharedDpop(PepBox &box, const std::string &dpop_pem, const std::string &dpop_jkt);

}  // namespace iya

#endif

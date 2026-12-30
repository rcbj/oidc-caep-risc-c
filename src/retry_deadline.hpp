// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
#pragma once

namespace iya {
namespace detail {

// How long after its SET's first failure a removal stays on the local
// retry list (docs/token-cache.md), the same in every language: configured
// (> 0), or the redelivery bound plus the absolute lifetime (30 days when
// that is off) plus 60 s, by when every session the event could name has
// ended by its lifetime anyway.
inline double LocalRetryDeadlineSec(double configured_sec, double removal_retry_sec, double absolute_lifetime_sec) {
  if (configured_sec > 0) return configured_sec;
  double lifetime = absolute_lifetime_sec > 0 ? absolute_lifetime_sec : 2592000;
  return removal_retry_sec + lifetime + 60;
}

}  // namespace detail
}  // namespace iya

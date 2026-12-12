// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// at_hash / c_hash / s_hash per ID token algorithm (sig-interop-vectors/SPEC.md,
// addendum): one ctest per row. The expected values were computed outside this
// library (Python hashlib) for the access token below.

#include "iya/oidc.hpp"

#include <cstring>
#include <iostream>
#include <string>

namespace {

const char *kAccessToken = "dNZX1hEZ9wBCzNL40Upu646bdzQA";

struct Row {
  const char *alg;
  const char *want;
};

const Row kRows[] = {
    {"RS256", "wfgvmE9VxjAudsl9lc6TqA"},
    {"PS256", "wfgvmE9VxjAudsl9lc6TqA"},
    {"ES256", "wfgvmE9VxjAudsl9lc6TqA"},
    {"HS256", "wfgvmE9VxjAudsl9lc6TqA"},
    {"ES256K", "wfgvmE9VxjAudsl9lc6TqA"},
    {"RS384", "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz"},
    {"PS384", "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz"},
    {"ES384", "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz"},
    {"HS384", "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz"},
    {"RS512", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog"},
    {"PS512", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog"},
    {"ES512", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog"},
    {"HS512", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog"},
    {"EdDSA", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog"},
    {"Ed25519", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog"},
    {"ML-DSA-44", "wfgvmE9VxjAudsl9lc6TqA"},
    {"ML-DSA-65", "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz"},
    {"ML-DSA-87", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog"},
    {"SLH-DSA-SHA2-128s", "wfgvmE9VxjAudsl9lc6TqA"},
    {"SLH-DSA-SHAKE-128s", "wfgvmE9VxjAudsl9lc6TqA"},
    {"ML-DSA-44-ES256", "wfgvmE9VxjAudsl9lc6TqA"},
    {"ML-DSA-65-ES256", "wfgvmE9VxjAudsl9lc6TqA"},
    {"ML-DSA-65-ES384", "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz"},
    {"ML-DSA-87-ES384", "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz"},
    {"ML-DSA-44-Ed25519", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog"},
    {"ML-DSA-65-Ed25519", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog"},
    {"ML-DSA-87-Ed448", "ACuRpk9jl5IEa3yqpBCNNOCpBEI7qjud6mc80cs6vWX2fcqpsk8RozYBKTUuSS6SqJhw302xFZeM"},
    {"unknown-alg", "wfgvmE9VxjAudsl9lc6TqA"},
};

}  // namespace

int main(int argc, char **argv) {
  int failures = 0;
  int ran = 0;
  for (const Row &row : kRows) {
    if (argc > 1 && std::strcmp(argv[1], row.alg) != 0) continue;
    ran++;
    std::string got = iya::HashClaim(kAccessToken, row.alg);
    if (got != row.want) {
      failures++;
      std::cerr << "FAIL: " << row.alg << " hash claim " << got << ", want " << row.want << "\n";
    }
  }
  if (ran == 0) {
    std::cerr << "no row for " << (argc > 1 ? argv[1] : "(none)") << "\n";
    return 2;
  }
  return failures == 0 ? 0 : 1;
}

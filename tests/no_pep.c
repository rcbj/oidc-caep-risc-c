// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Built only with IYA_OIDC_PEP=OFF: the library has no embedded PEP. A
// configuration carrying a pep section is refused at load, as
// oidc-caep-risc-rust refuses one without its `pep` feature, and the PEP's C
// API answers as for a relying party with no pep section.

#include "iya_oidc.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;

static void expect(int ok, const char *what) {
  if (ok) return;
  fprintf(stderr, "FAIL %s\n", what);
  failures++;
}

static const char *kBase =
    "{\"clientId\":\"demo-client\",\"clientSecret\":\"client-secret\","
    "\"redirectUri\":\"http://127.0.0.1:9/callback\",\"issuer\":\"http://127.0.0.1:1\","
    "\"allowInsecure\":true,\"dpop\":\"never\",\"signals\":false,"
    "\"metadata\":{\"issuer\":\"http://127.0.0.1:1\",\"authorization_endpoint\":\"http://127.0.0.1:1/authorize\","
    "\"token_endpoint\":\"http://127.0.0.1:1/token\",\"jwks_uri\":\"http://127.0.0.1:1/jwks\","
    "\"response_types_supported\":[\"code\"],\"subject_types_supported\":[\"public\"],"
    "\"id_token_signing_alg_values_supported\":[\"RS256\"]}%s}";

int main(void) {
  char config[2048];
  iya_oidc_error err;
  iya_oidc_rp *rp = NULL;

  expect(iya_oidc_pep_built() == 0, "the build has no PEP");

  memset(&err, 0, sizeof err);
  snprintf(config, sizeof config, kBase, ",\"pep\":{\"name\":\"pep-demo\",\"assertionKey\":\"pep-key.pem\"}");
  int rc = iya_oidc_create(config, &rp, &err);
  expect(rc == IYA_OIDC_ERR_CONFIG, "a pep section is a config error");
  expect(rp == NULL, "no relying party is made");
  expect(strcmp(err.message, "pep is configured, and this build has no embedded PEP (build with -DIYA_OIDC_PEP=ON)") == 0,
         err.message);

  memset(&err, 0, sizeof err);
  snprintf(config, sizeof config, kBase, ",\"pep\":null");
  rc = iya_oidc_create(config, &rp, &err);
  expect(rc == IYA_OIDC_OK && rp, "pep null is no pep section");
  iya_oidc_rp_free(rp);
  rp = NULL;

  snprintf(config, sizeof config, kBase, "");
  rc = iya_oidc_create(config, &rp, &err);
  expect(rc == IYA_OIDC_OK && rp, "no pep section builds");

  iya_oidc_access access = {"read", "order", "42", "{\"method\":\"GET\"}", NULL, NULL};
  iya_oidc_decision out;
  rc = iya_oidc_decide_access(rp, NULL, &access, NULL, &out, &err);
  expect(rc == IYA_OIDC_OK, "decide_access answers");
  expect(strcmp(out.kind, "unavailable") == 0 && out.http_status == 403 && out.permit == 0, "no PEP is unavailable");
  expect(strcmp(out.why, "no pep section is configured") == 0, out.why);
  expect(out.obligations_json && strcmp(out.obligations_json, "[]") == 0, "no obligations");
  iya_oidc_decision_free(&out);

  rc = iya_oidc_decide_session(rp, "nobody", &access, NULL, &out, &err);
  expect(rc == IYA_OIDC_OK && strcmp(out.kind, "deny") == 0, "an unknown session is a deny");
  iya_oidc_decision_free(&out);

  char *status = NULL;
  rc = iya_oidc_pep_status(rp, &status, &err);
  expect(rc == IYA_OIDC_OK && status && strcmp(status, "{}") == 0, "status is {}");
  iya_oidc_string_free(status);

  iya_oidc_receiver_options options;
  iya_oidc_receiver_options_init(&options);
  options.transmitter = "http://127.0.0.1:9";
  options.pep_of = rp;
  iya_oidc_receiver *rx = NULL;
  rc = iya_oidc_receiver_create(&options, NULL, NULL, &rx, &err);
  expect(rc == IYA_OIDC_OK && rx, "a receiver builds without the PEP");
  iya_oidc_receiver_free(rx);
  iya_oidc_rp_free(rp);

  if (failures) {
    fprintf(stderr, "%d check(s) failed\n", failures);
    return 1;
  }
  printf("no-pep checks passed\n");
  return 0;
}

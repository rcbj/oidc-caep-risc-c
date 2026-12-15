<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# Using the iya-sts Remote PEP

This library can ask iya-sts whether a signed-in person may do something to a resource, through an embedded **Remote PEP** (Policy Enforcement Point). The engine is [`iya-pep-c`](https://github.com/rcbj/iya-pep-c) (`iya::pep`). This library builds it from the `pep` section, turns the OpenID Connect sign-in into the PEP's subject, and hands it policy-change events from its Shared Signals stream. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206).

The PEP never permits by default. A decision is a Permit, a Deny, or Unavailable. Unavailable (no policy held yet, iya-sts unreachable, a bad answer, an engine fault) is a refusal. `http_status` is 200 only for a Permit and 403 for anything else. `Decide` does not throw for a PEP failure. With no `pep` section it returns Unavailable, `no pep section is configured`. A config error (a bad section, a shared key, a start that throws) is `OidcError` with code `config`.

The section is off unless it is present. A section without `mode` is `local`. The PEP is optional at build time (the CMake option `IYA_OIDC_PEP`, below). This library does not reimplement thumbprints, registration, policy pull, or the decision engine.

## Choosing a mode

| | `central` | `local` |
|---|---|---|
| Who decides | iya-sts, per request (`POST /access/v1/evaluation`) | this process, over the policies it has pulled |
| Latency | one HTTPS round trip per decision | none after the first pull |
| When iya-sts is down | every decision is Unavailable | decisions continue with the policies held |
| Policy changes | at once | on `pep-policies-changed`, or the next poll |
| Decision records | written by iya-sts | sent by the PEP to iya-sts's audit log |

`local` is the default. Pick `central` when a decision must reflect a change immediately. Both modes answer the same request the same way: `local` maps it through the realm's catalogue as iya-sts does.

## Before you start: set up iya-sts

You need an iya-sts that supports an embedded PEP. `$API` is `https://<host>/admin-api` (or `https://<host>/realm/<realm>/admin-api`) and `$TOKEN` is a token with write access.

```bash
api() { curl -s -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d "$2" "$API/$1"; }
```

### 1. Register the application

Register the confidential OpenID Connect client as usual. `scripts/configure_iya_sts.py` does it for the demo. The client's id is the `application` the PEP is bound to.

**For the demo, one command does steps 1 to 6:** `python3 scripts/configure_iya_sts.py --pep central` (a bare `--pep` is `local`).

### 2. Create the PEP's service account

The PEP signs in as its own service account, not as a person and not as the application:

```bash
api users/create '{"username":"pep-orders","invent":false,
  "credential":"none","serviceAccount":true,"owners":["admin-write"],
  "attributes":{"cn":"pep-orders","displayName":"pep-orders"}}'
api groups/add-member '{"group":"remote-peps","member":"pep-orders"}'
```

### 3. Make the PEP's key, certify it and bind the PEP

Generate the key where the application runs. Only the certificate request leaves the machine. The certificate's common name is the account name.

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out pep-key.pem
openssl req -new -key pep-key.pem -subj /CN=pep-orders -out pep-key.csr
api xacml/issue-pep-credential "$(jq -n --rawfile csr pep-key.csr \
  '{name: "pep-orders", csr: $csr, application: "<client id>"}')"
```

The key must be the PEP's own. This library refuses a `pep.assertionKey` whose RFC 7638 thumbprint (`iya::pep::PemThumbprint`) equals the relying party's private key, and one that equals the DPoP key. The messages are `pep.assertionKey is the private_key_jwt key; the PEP needs a key of its own` and `pep.assertionKey is the DPoP key; the PEP needs a key of its own`.

### 4. Declare the claims your policy reads

The PEP sends claims only through the realm's AuthZEN catalogue. A claim with no row is not sent.

```bash
api xacml/authzen/set-attribute '{"object":"subject","property":"acr","attributeId":"urn:example:acr"}'
```

### 5. Write the policy

When the application enforces fine-grained authorization, that policy decides. Otherwise the realm root decides. A `local` PEP is sent the deciding policy and what it references. The subject id arrives as `subject-id`, the action as `action-id`, the resource id as `resource-id`, and the resource type as `urn:sts:xacml:authzen:resource-type`.

The demo's own policy permits `read` on an `order` when `acr` is present, permits `read` on `attribute-protected` when the directory attribute `attr1` is `abc123`, and denies everything else. It does not replace the realm root.

### 6. Let the event through

If the application restricts its streams with `ssfAllowedEvents`, add `urn:iya:sts:secevent:event-type:pep-policies-changed`. Otherwise a `local` PEP hears of a change only at its fallback poll.

## The dependency

The PEP is optional and pinned, as oidc-caep-risc-rust's optional `pep` feature is:

- **The CMake option `IYA_OIDC_PEP`**, on by default. On, `CMakeLists.txt` fetches [`iya-pep-c`](https://github.com/rcbj/iya-pep-c) with `FetchContent` at commit `31cf567c38acb220a7768c2dda0df8b81fb196f7` (a `GIT_TAG`, never a branch) and links `iya::pep` publicly, with `IYA_PEP_BUILD_TESTS` off. A failed clone fails the build. `-DIYA_OIDC_PEP=OFF` builds the library without it: nothing is fetched, no `libiya_pep` is built or installed, and the installed CMake package does not look for `iya_pep`.
- **Without the PEP, a `pep` section is refused at load**: `RelyingParty::Create`, `FromFile`, `iya_oidc_create` and `iya_oidc_open_file` fail with code `config` and the message `pep is configured, and this build has no embedded PEP (build with -DIYA_OIDC_PEP=ON)`. `pep: null` is no section. Everything else works: `Decide` answers Unavailable (`no pep section is configured`), `PepStatusJSON()` is `{}`, and the receiver runs without the policy event. `iya::HasEmbeddedPep()` and `iya_oidc_pep_built()` say which build this is.
- **Conan**: the option `pep` (default `True`) sets `IYA_OIDC_PEP`, and `cpp_info.libs` is `["iya_oidc", "iya_pep"]` when it is on and `["iya_oidc"]` when it is off: `conan create . -o "&:pep=False"`.
- **The test and demo images build with the PEP.** The Docker test stage runs the whole suite with `IYA_OIDC_PEP=ON`, where every PEP test runs and none skips, then builds with `OFF`, runs the rest of the suite and `TestAPepSectionIsRefusedWithoutThePep`, and links an outside consumer against that install. The demo image is built with `ON`.

`iya-pep-c` is not published yet. This library stays on `develop` until that package can be published. The installed CMake package finds `iya_pep` before it loads `iya::oidc` when it was built with the PEP.

JSON members are camelCase. Unknown members are refused by `iya::pep::PepConfig::FromJson`. This library passes the section through.

## Configure

```json
"pep": {
  "name": "pep-orders",
  "mode": "local",
  "assertionKey": "pep-key.pem"
}
```

| Member | Default here | What it is |
|---|---|---|
| `name` | required | The PEP's service account, 1 to 128 characters of `[A-Za-z0-9._-]`. |
| `mode` | `local` | `local` decides in process. `central` asks iya-sts for every decision. |
| `assertionKey` | required | Path of the PEP's private key file. The PEM is not copied into the section. |
| `pdpUrl` | the provider's issuer | iya-sts, including `/realm/<id>` when the issuer has it. `http` or `https`, no query. |
| `application` | `clientId` | The application the PEP is bound to. |
| `clientId` | `sts-remote-pep` | The client the PEP's assertion is presented through. Filled by iya-pep. |
| `signals` | the library's `signals` | When the section omits it, this library copies its own flag (on unless `signals` is false). The copied value is not written back into the resolved configuration. |
| `pollIntervalMs` | 15000 | `local`: poll while the stream does not carry the event. A legal `0` stays `0` only where the package allows it; these intervals are 1000 to 86400000. |
| `fallbackPollMs` | 300000 | `local`: poll while the stream carries the event. |
| `heartbeatIntervalMs` | 30000 | How often the PEP reports to iya-sts. |
| `permitCacheMs` | 0 | `central` only, and at most 60000. `0` stays `0`. A positive value with `local` is refused. A policy-change event clears the cache. |
| `supportedObligations` | `[]` | Obligation types this application can carry out. |
| `decisionRecords` | `true` | `local`: send each decision to the audit log. |
| `tlsCa` | the library's PEM `tlsCa` | Copied only when the library's value contains `-----BEGIN` and the section names none. A path is not copied. |
| `timeoutMs` | 10000 | Per request to iya-sts. Minimum 100. |

`RelyingParty::Create` and `FromFile` build the PEP and call `Start()` after the DPoP key exists. `signals: false` on the library still allows a PEP. When the PEP wants events (`local`, or `central` with `permitCacheMs` greater than 0), the receiver asks for the policy event, adds subjects, and reports the stream's state (`requested`, `excluded`, `down`) to the PEP, whatever `pep.signals` says, as oidc-caep-risc-rust does. `pep.signals` is the PEP's own: whether it may wait for the event rather than poll.

## Decide

```cpp
iya::PepAccess access;
access.action = "read";
access.resource_type = "order";
access.resource_id = "42";
access.resource_properties_json = R"({"owner":"alice"})";   // optional, a JSON object
access.action_properties_json = R"({"method":"GET"})";      // optional
access.context_json = R"({"ip":"203.0.113.7"})";            // optional
iya::PepDecision decision = rp->Decide(login, access, userinfo_json);
// or, for the sign-in kept in the session token cache:
iya::PepDecision decision = rp->DecideSession(session_id, access);
if (decision.permit) {
    // http_status is 200. Discharge decision.obligations first, then serve the page.
    // decision.advice may be ignored.
}
// Anything else: decision.http_status is 403.
```

`Decide(login, action, resource_type, resource_id, userinfo_json)` is the short form, with no properties and no context. A `*_json` member that is not a JSON object is `OidcError("config")`, for example `access.context_json must be a JSON object`. In `context_json`, `application` and `supported_obligations` are the PEP's and are overwritten.

`DecideSession` (oidc-caep-risc-rust's `decide_session`) reads the sign-in from the session token cache. A session that ended (signed out, expired, or removed by a CAEP `session-revoked` through a receiver built for this relying party) is Deny, `no signed-in session`, and the PEP is not asked.

`PepDecision` carries `kind` (`permit`, `deny`, `unavailable`), `why`, `http_status`, `permit`, and for a Permit `obligations` and `advice`: `PepObligation{id, type, properties_json}`.

### The C API

```c
iya_oidc_access access = {"read", "order", "42",
                          "{\"method\":\"GET\"}",       /* action_properties_json, or NULL */
                          "{\"owner\":\"alice\"}",      /* resource_properties_json, or NULL */
                          NULL};                         /* context_json, or NULL */
iya_oidc_decision decision;
if (iya_oidc_decide_session(rp, session_id, &access, NULL, &decision, &err) == IYA_OIDC_OK) {
  if (decision.permit) {
    /* decision.obligations_json and decision.advice_json: [{"id","type","properties"}] */
  }
  iya_oidc_decision_free(&decision);
}
```

| Function | What it does |
|---|---|
| `iya_oidc_decide_access(rp, login, access, userinfo_json, out, err)` | `Decide` with the access, properties and context. `login` NULL is no signed-in session. |
| `iya_oidc_decide_session(rp, session_id, access, userinfo_json, out, err)` | `DecideSession`. |
| `iya_oidc_decide(rp, login, action, type, id, userinfo_json, out, err)` | The short form. It leaves `obligations_json` and `advice_json` NULL. |
| `iya_oidc_decision_free(decision)` | Frees `obligations_json` and `advice_json` (`[]` when there are none). |
| `iya_oidc_pep_status(rp, &json, err)` | `PepStatusJSON()`; free it with `iya_oidc_string_free`. `{}` without a `pep` section. |
| `iya_oidc_pep_built()` | 1 when this build has the PEP. |
| `iya_oidc_receiver_options_init(&options)`, `iya_oidc_receiver_create(&options, on_end, user, &rx, err)` | A receiver from options: `transmitter`, `poll_interval_ms`, `tls_ca` (PEM or a file; empty is the relying party's `tlsCa`), `description`, `add_subjects` (1 by default), `pep_of` (the relying party whose token authorizes the calls, whose session cache loses an ended session, and whose PEP the stream serves), `scope`, and `authorization` (without `pep_of`). `tls_cert` and `tls_key` must be empty: the receiver authenticates with the relying party's client-credentials token and holds no TLS client identity, as in oidc-caep-risc-rust. |

Each returns `IYA_OIDC_OK` for a decision, including Unavailable, and an error code only for bad arguments.

A missing subject id is Deny (`no signed-in session`) and the PDP is not asked. Whether the person is signed in at all is the application's question, asked first. The demo answers that with 401.

The subject id is the `username` claim from the ID token, then `preferred_username`, then `sub`. Properties are the ID token claims with UserInfo laid over them. Only claims the catalogue declares are sent.

The demo's `GET /orders/<id>` is `read` on `order`; any other method is `write`. `GET /attribute-protected` is `read` on `attribute-protected` id `attr1`.

### Obligations

A Permit can carry obligations the application must carry out before it grants the access. An obligation type not listed in `supportedObligations` turns the Permit into a Deny. Advice can be ignored.

## Receive policy-change events

`local`, and `central` with `permitCacheMs` greater than 0, want `urn:iya:sts:secevent:event-type:pep-policies-changed`. `SignalsOptionsFor` and `iya_oidc_receiver_new_for_rp` give the receiver the relying party. It adds that type to `events_requested`, and on a stream that already exists it PATCHes the missing types. A refused PATCH is logged and the receiver still starts. The handler calls `OnPepPolicy` with the inner event object. The event is a hint: the PEP pulls with its own credential. A failure is logged (`ssf: pep policy event:`) and does not fail the stream.

The same receiver adds and removes subjects. A person is `iss_sub` (the transmitter's issuer and the session's person) when both are known, otherwise `email` lowercased. Add Subject sends `verified: true`, once per accepted subject. A refusal is logged and does not fail sign-in. Remove Subject runs when the transmitter had accepted that subject and no other live session still has it. `ssf.addSubjects: false` turns both off, and also turns off the application subject. The value must be a boolean: `ssf.addSubjects must be true or false`. It is stored only when `signals` is on and `ssf.transmitter` is set.

When the PEP wants events, the receiver also adds the application itself, `{ "format": "opaque", "id": "<application>" }`, at start, and never removes it.

When the PEP wants events, the receiver reports the stream: `requested` when the stream carries the event (a delivered list wins over a requested list; if neither list is present the stream counts as requested), `excluded` when the lists do not carry it, and `down` after a failed poll and on `Stop`. This does not depend on `pep.signals`. `SignalsReceiver::Options::add_subjects` (and the C option `add_subjects`) false turns Add Subject and Remove Subject off for that receiver, as `ssf.addSubjects: false` does.

## Credentials

### The application's own credentials

The client secret (or the `private_key_jwt` key) and the DPoP key belong to the application. The PEP uses neither.

### The embedded PEP's credentials

The PEP's service account (`pep-oidc-caep-risc-c-demo` in the demo, or `--pep-name`) has no password and is a member of `remote-peps`. Its key is `pep.assertionKey`, an EC P-256 PEM at `demo/generated/pep-key.pem` (mode 0600). The install script makes it with `openssl` and never prints it. `.dockerignore` keeps it out of the image. Only the certificate request (`CN` the account's name) is sent to `issue-pep-credential`, with `application` equal to the client id.

iya-pep signs an assertion with that key and uses the resulting DPoP-bound tokens for registration, heartbeat, the catalogue, the policy pull, the PIP, audit, and (in `central`) evaluation. The library compares thumbprints with `PemThumbprint` and refuses a key it shares with the relying party or with DPoP.

### Install-time only

`scripts/configure_iya_sts.py` uses `ADMIN_API_CLIENT_SECRET` (or `STS_ADMIN_API_CLIENT_SECRET`) for an `admin:read admin:write` token. Against a product-mode iya-sts (`transactions.enforce` on) it sends an `Iya-Transaction-ID`, created with that token, on each operation the `/admin-api` index marks (`roles/add-member`, `users/set-password`); this needs an iya-sts with rcbj/iya-sts#2761, or the realm's `transactions.enforce` set to `warn`. Defining the realm attribute `attr1` uses a second token, `admin:read admin:security`, whenever a test user is created, with `--pep` or without. The demo never sees either secret.

### Trust material

`tlsCa` is the iya-sts listener CA chain. When it is a PEM and the `pep` section names no `tlsCa` of its own, the section inherits it. The PEP uses it on every call to iya-sts.

### Development and product iya-sts

The PEP's credential is the same in both: the certified key and membership of `remote-peps`. Development sign-in may not check the test user's password. Product does. The PEP's calls do not depend on that page.

## Operate it

`PepStatusJSON()` (C: `iya_oidc_pep_status`) is safe on a health page: name, mode, application, registration, whether a policy is held and its sync token, the decision counters (`decisions`, `allowed`, `refused`, `unavailable`, `undischargeable`), the pull, heartbeat, registration, event and record counters, the Permit cache, the decision times, the times since and until each pull and heartbeat (`*Ms`, `null` until known), the catalogue, the stream state, the key thumbprint, and the section's settings. It does not carry the assertion key or a PEM. The demo's `GET /live-status` includes it under `pep`, plus `username` (from UserInfo), `sub`, and `acr`, beside `signedIn`, `subject`, `receiver`, and `events`.

Rotate the key by replacing the file and certifying the new one. `--pep` keeps an existing key and only binds it again. Delete `demo/generated/pep-key.pem` and run `--pep` again to replace it.

## Troubleshooting

| What you see | Likely cause |
|---|---|
| `pep must be an object` | `pep` is present and is not a JSON object. |
| `pep is configured, and this build has no embedded PEP` | The library was built with `-DIYA_OIDC_PEP=OFF` (or Conan `pep=False`). Rebuild with it on, or remove the section. |
| `pep.<name> is not a setting` | The section has a member `PepConfig` does not know. |
| `pep.assertionKey is the private_key_jwt key` or `the DPoP key` | The PEP's key is one of the application's. Give it a key of its own. |
| Every decision 403, not registered | The PEP is not bound to this application, or its account is not in `remote-peps`. |
| `local` stays without a policy (`no policy is held yet`) | The policy pull has not succeeded. Read `PepStatusJSON()`. |
| A change takes minutes (`local`) | The stream is `none`, `excluded`, or `down`, so only the poll applies. Check `pep.signals`, `ssfAllowedEvents`, and the receiver log for a refused PATCH. |
| `ssf.addSubjects must be true or false` | The flag is present and is not a boolean. |

## The demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events**, and **Policy enforcement**. On the events tab the button is **Request verification event**. The policy tab is four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point.

`GET /attribute-protected` and `GET /orders/<id>` (and any other method on an order) are decided when `demo/oidc.json` has a `pep` section. The shipped file has none. No sign-in is 401, heading Sign in first, and the PEP is not asked. No PEP, or a decision that cannot be asked, is 403, heading Not allowed, body "No decision could be asked for." Otherwise the status is `http_status`. A Permit on an order is 200, heading `Order <id>`, and the words "The PEP permitted". A Permit on the attribute page is 200, heading Allowed, and "The PEP permitted it: your attr1 is abc123". Anything else is 403, heading Not allowed.

The home page, once signed in, says `Signed in as <username>` using UserInfo's `username`, then `preferred_username`, then `sub`. The top bar links Attribute-protected, Order 42, and home. The account menu offers Sign in with another account (`/login?prompt=login`) and Sign out. The header and footer stay "oidc-caep-risc-c demo".

```bash
ADMIN_API_CLIENT_SECRET=... python3 scripts/configure_iya_sts.py --idp https://localhost:8443 --pep central
```

A bare `--pep` is `local`. The script creates `pep-oidc-caep-risc-c-demo` (or `--pep-name`) in `remote-peps`, makes `demo/generated/pep-key.pem` (0600, never printed), certifies it with `CN` equal to that account name, adds the catalogue row `subject.acr` → `urn:example:acr`, gives the application its own policy, and writes the `pep` section (`assertionKey` is `demo/generated/pep-key.pem`). `--dry-run` prints the plan and does not make a key. With a test user, with `--pep` or without, it defines `attr1` and sets `attr1=abc123`, as the Rust script does. On a re-run against an application that exists it adds the demo's values, skips `oauthClientId` (the application's own name), and sets a single-valued attribute that `add` refuses. A 403 that says security administrator is not fatal.

`docker build --target test` builds the library, including the PEP wiring, and runs `ctest`. It does not start iya-sts.

## See also

- [`iya-pep-c`](https://github.com/rcbj/iya-pep-c): `iya::pep::Pep`, `PepConfig`, `Decision`, `PemThumbprint`.
- iya-sts [Remote PEP](https://rcbj.github.io/iya-sts/v1.2.0/remote-pep.html) and [CAEP events](https://rcbj.github.io/iya-sts/v1.2.0/caep-events.html).

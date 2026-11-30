<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# Using the iya-sts Remote PEP

This library can ask iya-sts whether a signed-in person may do something to a resource, through an embedded **Remote PEP** (Policy Enforcement Point). The engine is [`iya-pep-c`](https://github.com/rcbj/iya-pep-c) (`iya::pep`). This library builds it from the `pep` section, turns the OpenID Connect sign-in into the PEP's subject, and hands it policy-change events from its Shared Signals stream. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206).

The PEP never permits by default. A decision is a Permit, a Deny, or Unavailable. Unavailable (no policy held yet, iya-sts unreachable, a bad answer, an engine fault) is a refusal. `http_status` is 200 only for a Permit and 403 for anything else. `Decide` does not throw for a PEP failure. With no `pep` section it returns Unavailable, `no pep section is configured`. A config error (a bad section, a shared key, a start that throws) is `OidcError` with code `config`.

The section is off unless it is present. A section without `mode` is `local`. This library always links `iya::pep`. It does not reimplement thumbprints, registration, policy pull, or the decision engine.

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

`CMakeLists.txt` fetches [`iya-pep-c`](https://github.com/rcbj/iya-pep-c) with `FetchContent` at commit `c4f2c3adbd704d3c5d567cecc4e304d3b09dc622` (a `GIT_TAG`, not a branch) and links `iya::pep` publicly. `IYA_PEP_BUILD_TESTS` is off. The Docker test stage and the demo build stage install `git` and `ca-certificates` so the clone works. A failed clone fails the build. The PEP tests in this library do not skip.

`iya-pep-c` is not published yet. This library stays on `develop` until that package can be published. The installed CMake package finds `iya_pep` before it loads `iya::oidc`.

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

`RelyingParty::Create` and `FromFile` build the PEP and call `Start()` after the DPoP key exists. `signals: false` on the library still allows a PEP. When `pep.signals` is false the PEP keeps polling: its stream state stays `none` even if the receiver is running. The receiver still asks for the policy event and still adds subjects when the PEP wants events (`local`, or `central` with `permitCacheMs` greater than 0). Stream-state reporting (`requested`, `excluded`, `down`) happens only when `pep.signals` is true.

## Decide

```cpp
iya::PepDecision decision = rp->Decide(login, "read", "order", "42", userinfo_json);
if (decision.permit) {
    // http_status is 200. Carry out any obligations the engine returned, then serve the page.
}
// Anything else: decision.http_status is 403.
```

The C function is `iya_oidc_decide`. It fills `iya_oidc_decision` (`kind`, `why`, `http_status`, `permit`) and returns `IYA_OIDC_OK` for a decision, including Unavailable. `login` NULL is no signed-in session.

A missing subject id is Deny (`no signed-in session`) and the PDP is not asked. Whether the person is signed in at all is the application's question, asked first. The demo answers that with 401.

The subject id is the `username` claim from the ID token, then `preferred_username`, then `sub`. Properties are the ID token claims with UserInfo laid over them. Only claims the catalogue declares are sent.

The demo's `GET /orders/<id>` is `read` on `order`; any other method is `write`. `GET /attribute-protected` is `read` on `attribute-protected` id `attr1`.

### Obligations

A Permit can carry obligations the application must carry out before it grants the access. An obligation type not listed in `supportedObligations` turns the Permit into a Deny. Advice can be ignored.

## Receive policy-change events

`local`, and `central` with `permitCacheMs` greater than 0, want `urn:iya:sts:secevent:event-type:pep-policies-changed`. `SignalsOptionsFor` and `iya_oidc_receiver_new_for_rp` give the receiver the relying party. It adds that type to `events_requested`, and on a stream that already exists it PATCHes the missing types. A refused PATCH is logged and the receiver still starts. The handler calls `OnPepPolicy` with the inner event object. The event is a hint: the PEP pulls with its own credential. A failure is logged (`ssf: pep policy event:`) and does not fail the stream.

The same receiver adds and removes subjects. A person is `iss_sub` (the transmitter's issuer and the session's person) when both are known, otherwise `email` lowercased. Add Subject sends `verified: true`, once per accepted subject. A refusal is logged and does not fail sign-in. Remove Subject runs when the transmitter had accepted that subject and no other live session still has it. `ssf.addSubjects: false` turns both off, and also turns off the application subject. The value must be a boolean: `ssf.addSubjects must be true or false`. It is stored only when `signals` is on and `ssf.transmitter` is set.

When the PEP wants events, the receiver also adds the application itself, `{ "format": "opaque", "id": "<application>" }`, at start, and never removes it.

When `pep.signals` is true and the PEP wants events, the receiver reports the stream: `requested` when the stream carries the event (a delivered list wins over a requested list; if neither list is present the stream counts as requested), `excluded` when the lists do not carry it, and `down` after a failed poll and on `Stop`. When `pep.signals` is false the PEP is left at `none` and polls.

## Credentials

### The application's own credentials

The client secret (or the `private_key_jwt` key) and the DPoP key belong to the application. The PEP uses neither.

### The embedded PEP's credentials

The PEP's service account (`pep-oidc-demo` in the demo, or `--pep-name`) has no password and is a member of `remote-peps`. Its key is `pep.assertionKey`, an EC P-256 PEM at `demo/generated/pep-key.pem` (mode 0600). The install script makes it with `openssl` and never prints it. `.dockerignore` keeps it out of the image. Only the certificate request (`CN` the account's name) is sent to `issue-pep-credential`, with `application` equal to the client id.

iya-pep signs an assertion with that key and uses the resulting DPoP-bound tokens for registration, heartbeat, the catalogue, the policy pull, the PIP, audit, and (in `central`) evaluation. The library compares thumbprints with `PemThumbprint` and refuses a key it shares with the relying party or with DPoP.

### Install-time only

`scripts/configure_iya_sts.py` uses `ADMIN_API_CLIENT_SECRET` (or `STS_ADMIN_API_CLIENT_SECRET`) for an `admin:read admin:write` token. Defining the realm attribute `attr1` uses a second token, `admin:read admin:security`, and only when `--pep` is set and a test user is created. The demo never sees either secret.

### Trust material

`tlsCa` is the iya-sts listener CA chain. When it is a PEM and the `pep` section names no `tlsCa` of its own, the section inherits it. The PEP uses it on every call to iya-sts.

### Development and product iya-sts

The PEP's credential is the same in both: the certified key and membership of `remote-peps`. Development sign-in may not check the test user's password. Product does. The PEP's calls do not depend on that page.

## Operate it

`PepStatusJSON()` is safe on a health page: name, mode, application, registration, whether a policy is held, counters, the stream state, and the key thumbprint. It does not carry the assertion key or a PEM. The demo's `GET /live-status` includes it under `pep`, plus `username` (from UserInfo), `sub`, and `acr`, beside `signedIn`, `subject`, `receiver`, and `events`.

Rotate the key by replacing the file and certifying the new one. `--pep` keeps an existing key and only binds it again. Delete `demo/generated/pep-key.pem` and run `--pep` again to replace it.

## Troubleshooting

| What you see | Likely cause |
|---|---|
| `pep must be an object` | `pep` is present and is not a JSON object. |
| `pep.<name> is not a setting` | The section has a member `PepConfig` does not know. |
| `pep.assertionKey is the private_key_jwt key` or `the DPoP key` | The PEP's key is one of the application's. Give it a key of its own. |
| Every decision 403, not registered | The PEP is not bound to this application, or its account is not in `remote-peps`. |
| `local` stays without a policy (`no policy is held yet`) | The policy pull has not succeeded. Read `PepStatusJSON()`. |
| A change takes minutes (`local`) | The stream is `none`, `excluded`, or `down`, so only the poll applies. Check `pep.signals`, `ssfAllowedEvents`, and the receiver log for a refused PATCH. |
| `ssf.addSubjects must be true or false` | The flag is present and is not a boolean. |

## The demo

`GET /attribute-protected` and `GET /orders/<id>` (and any other method on an order) are decided when `demo/oidc.json` has a `pep` section. The shipped file has none. No sign-in is 401, heading Sign in first, and the PEP is not asked. No PEP, or a decision that cannot be asked, is 403, heading Not allowed, body "No decision could be asked for." Otherwise the status is `http_status`. A Permit on an order is 200, heading `Order <id>`, and the words "The PEP permitted". A Permit on the attribute page is 200, heading Allowed, and "The PEP permitted it: your attr1 is abc123". Anything else is 403, heading Not allowed.

The home page, once signed in, says `Signed in as <username>` using UserInfo's `username`, then `preferred_username`, then `sub`. The top bar links Attribute-protected, Order 42, and home. The account menu offers Sign in with another account (`/login?prompt=login`) and Sign out. The header and footer stay "oidc-caep-risc-c demo".

```bash
ADMIN_API_CLIENT_SECRET=... python3 scripts/configure_iya_sts.py --idp https://localhost:8443 --pep central
```

A bare `--pep` is `local`. The script creates `pep-oidc-demo` (or `--pep-name`) in `remote-peps`, makes `demo/generated/pep-key.pem` (0600, never printed), certifies it with `CN` equal to that account name, adds the catalogue row `subject.acr` → `urn:example:acr`, gives the application its own policy, and writes the `pep` section (`assertionKey` is `demo/generated/pep-key.pem`). `--dry-run` prints the plan and does not make a key. With `--pep` and a test user it sets `attr1=abc123`. A 403 that says security administrator is not fatal.

`docker build --target test` builds the library, including the PEP wiring, and runs `ctest`. It does not start iya-sts.

## See also

- [`iya-pep-c`](https://github.com/rcbj/iya-pep-c): `iya::pep::Pep`, `PepConfig`, `Decision`, `PemThumbprint`.
- iya-sts [Remote PEP](https://rcbj.github.io/iya-sts/v1.2.0/remote-pep.html) and [CAEP events](https://rcbj.github.io/iya-sts/v1.2.0/caep-events.html).

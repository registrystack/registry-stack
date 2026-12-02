# Acceptance journeys

This folder holds the tables behind three acceptance journeys and a static check
of those tables. A journey walks one product from nothing to a first
authenticated call, or from a development run to a production start, using only
what a reader of the documentation has. The tables say where each journey stops
for each product today and which change removes the stop.

## The three journeys

| Journey | What it does | Steps |
|---|---|---|
| `own-provider` | Starts a product against an identity provider and a PostgreSQL server the reader already runs. | prepare, issuer, database.provision, database.connect, start, ready, token, call, hook, stop |
| `rstack-dev` | Starts the product with `rstack dev` and uses its own issuer, with no identity provider to set up. | init, plan, start, issuer, token, call, hook, keep, attach, stop |
| `promote` | Takes the files a development journey ended with and starts them as production. | input, start-as-production, refusals, fix, start, call, same-contract |

The own-provider journey supports two identity providers through `--issuer`:

- `--issuer keycloak` (default): runs against the Keycloak image pinned in
  `products/breg/scripts/test-issuer-portability.py` and repeated in
  `products.yaml`, using the ratchet table `expected-failures.yaml` under the
  journey name `own-provider`.
- `--issuer thunderid`: runs against the ThunderID image pinned in
  `crates/registry-thunderid-tooling/thunderid-version.json` through the
  `journey-issuer` fixture, using the separate same-schema ratchet table
  `expected-failures-thunderid.yaml` under the journey name
  `own-provider-thunderid`.

The `rstack dev` journey uses the issuer the run starts and does not start an
identity provider.

## Files

| File | Holds |
|---|---|
| `products.yaml` | The product column: the sixteen runtimes that load a runtime file, with their crate, binary, tool, and whether they use PostgreSQL or verify tokens. Ten are primary and six are supporting. A supporting runtime starts beside its parent, so a journey records it as unreached. |
| `first-hour-pass-rule.yaml` | What counts as a pass for a first hour: six hard conditions, ten counters with a threshold for each path, and the model that turns effort into reader time. |
| `concepts.yaml` | The closed list of concepts that counter 6 counts. |
| `expected-failures.yaml` | The ratchet table for Keycloak (`own-provider`), `rstack-dev`, and `promote`. Every cell (a journey and a product) is listed once, as an expected failure, as unreached, or as a pass. |
| `expected-failures-thunderid.yaml` | The separate same-schema ratchet table for `--issuer thunderid` (`own-provider-thunderid`). Every primary token-verifying product is covered; intentional exclusions (`discovery` and the six supporting runtimes) are recorded under `unreached`. |
| `test_journey_tables.py` | The static check. |
| `lib.sh` | The shared library every journey script sources: options, binaries, generated secrets and redaction, containers and their cleanup, steps, outcomes and the ratchet comparison. |
| `test_lib.sh` | The library's self-test. It runs against fake `docker`, `curl` and `cargo` commands, so it starts no container and builds nothing: `bash products/platform/journeys/test_lib.sh`. |
| `rstack-dev.sh` | The `rstack dev` journey, with a recipe per product for the steps from `start` on. |
| `own-provider.sh` | The own-provider journey: a stock Keycloak (`--issuer keycloak`) or pinned ThunderID (`--issuer thunderid`) plus a stock PostgreSQL started on loopback, then each product from its starter to authenticated calls and hooks. |
| `lib-assists.sh` | The assists, sourced only when `--assist` names one: `sql` (provisioning statements through psql), `certificate` (a private CA and a TLS server certificate for the pg container), `token-type` (Keycloak's at+jwt header setting) and `mapper` (a hardcoded actor-kind claim mapper). The only journey file allowed to call psql, openssl or docker exec. Each use counts as a pass-rule violation. |
| `promote.sh` | The promote journey: `promote.sh --from RUN_DIR --bin-dir DIR`, paired with a kept Keycloak `own-provider.sh` run directory (`run.json` journey `own-provider` and `own-provider.json` issuer `keycloak`). Mismatched provider run directories (such as `--issuer thunderid`) are refused explicitly. It tries the files in place with no development declaration, compares startup and check diagnostics, and applies each remedy. Adapter, Casework, Messaging, Scheduling, Documents, Coordinator, and Render inputs that start successfully and pass the production check with zero diagnostics continue to a fresh production process and repeat the authenticated call. A product whose development cell did not finish stops at `input`. |
| `keycloak/realm.json` | The realm the Keycloak own-provider journey imports: per product, one caller client with a service account and one API client for the product's audience. Documents also has a service-account client that exercises the human staff profile's refusal. The realm holds no protocol mappers. |
| `projects/` | The runtime files and pure-data fixture helpers the own-provider journey uses (Render, Coordinator, loopback hook and source receivers, and the composed BReg + Casework + Scheduling fixture writer). |

## ThunderID configuration and coverage

When invoked with `--issuer thunderid`, `own-provider.sh` configures each
product's OIDC issuer entry with `accessTokenType: at+jwt`, `scopeClaim: scope`,
and explicit `allowedClients`, without `clientActorKinds` fallbacks. ThunderID
tokens are asserted to carry a JSON string scalar `aud` claim (rejecting arrays,
including one-element arrays), whereas the Keycloak comparator accounts
separately for Keycloak's documented client-role audience shape (string or array
of strings containing the target audience). Every
primary token-verifying product (`breg`, `casework`, `messaging`, `evidence`,
`scheduling`, `documents`, `coordinator`, `adapter`, and `render`) is exercised
through positive authenticated requests plus closed refusals on missing bearer
and wrong-audience tokens:

- **Evidence** runs under its local development posture (`--posture development`)
  only after proving that default production `evidencectl check` and
  `evidence check` still refuse local assurance settings (`evidence.posture.*`).
- **BReg** exercises a signed Standard Webhooks `contact-created` hook delivered
  to a loopback verifier (`projects/hook-receiver.py`) that requires receiver
  HMAC-SHA256 authority and refuses inbound bearer or credential headers.
- **Adapter** exercises `POST /v1/records/person` over a loopback Basic-Auth
  source (`projects/adapter-source.py`) using colon-delimited scopes
  (`records:write`) and URI audience (`urn:example:adapter`).
- **Scheduling** reads `GET /v1/locations` standalone and, in its `hook` step,
  runs a live BReg + Casework + Scheduling composition on a dedicated session so
  Scheduling commits a hold and appointment with an approved, exchanged Casework
  task grant and delivers a signed `appointment-observer` hook verified under
  receiver HMAC-SHA256 authority without inbound bearer credentials. Before the
  positive exchange, the journey verifies that a distinct wrong-agent client can
  acquire its own valid Casework bootstrap credential and that its grant
  assertion attempt is refused specifically by Casework with value-free
  `failed_check: "task-grant-binding"`.

## Casework and Documents service accounts

Casework uses the starter requester profile and reads `GET /v1/review-policies?accessProfile=requester`.
Before packaging, bind the starter's trusted producer to the local issuer URL and the exact subject
the provider assigns to `casework-client`. Give that service account the `casework:request` scope.
The journey also gives it the `casework:staff` scope to check that explicitly selecting the human
staff profile still returns HTTP 403 and `profile.not-human`.

Documents uses the starter's `civil-registry-app` custodian, with `documents:custody`, to list
the policies it may reserve under at `GET /v1/document-policies`. A separate service account for
`case-portal` requests with `documents:staff` and must receive HTTP 403 and `profile.not-authorized`.
The hook step requires Python 3. It uploads a disposable document under institutional custody,
obtains a rejection from a loopback verifier, and checks the exact signed rejection event at the
loopback observer.

The strict stock Keycloak Scheduling cell requires HTTP 200 on the authenticated
`GET /v1/locations` and records the `hook` step as unreached. Stock Keycloak
has no supported exact-resource exchange for the Casework-approved assertion
needed to commit an appointment. Promotion repeats the catalogue request in a
fresh production process using the saved Keycloak run.

The acceptance aggregate also requires a separate strict ThunderID leg with
its own table. The Scheduling cell must complete the live Casework approval
and grant exchange, commit a hold and an appointment, and verify a signed
appointment hook correlated to that appointment. A skipped hook cannot
satisfy the ThunderID cell.

Run the same composed check with a managed Scheduling runtime by passing
`--issuer thunderid --product scheduling --scheduling-runtime managed` to
`own-provider.sh`, using a prebuilt `rstack`, `schedulingctl`, and the composed
fixture tools. Use `expected-failures-thunderid.yaml` for the strict run. The
managed dev plan binds the named `task-agent` client to the exact Casework
assertion issuer and uses a separate status client to check live Casework
grant status. The journey checks the missing and wrong authority, an ordinary
bearer without a grant, and the signed hook for the confirmed appointment.
The generic `rstack-dev.sh` Scheduling smoke reports its hook as unexercised
without this composed fixture.

## Adapter promotion

The Adapter facade uses loopback PostgreSQL and a disposable Basic Auth source.
The harness keeps file-backed references in the development run for promotion.
`adapterctl provision` creates the database and roles. The runtime applies its
schema at startup, and `/ready` checks it. The standalone `database.connect`
step and the hook step are marked `unexercised`. The authenticated
`POST /v1/records/person` proves a write and leaves the first authenticated
read measurement empty.

The development run stops the source after saving the HTTP 201 response. The
production run presents the same request and idempotency key with the source
stopped. It checks HTTP 201 and matches the response body against the saved
development response.

## Reading the ratchet table

A cell fails at its first failing step with one code. The code has one of these
forms.

- `journey.needs.<thing>`: the only way past the step is something the journeys
  forbid. The things are a certificate, a claim mapper, hand-written SQL, an
  image build, a signature verifier and a hand-written plan.
- `journey.promote.<thing>`, `journey.keep.<thing>`, `journey.attach.<thing>`: the
  step named in the form found nothing to work with, lost the written record or
  refused the reader's own setup.
- `http.<status>.<stage>`: a refused call. The stage is a word from
  the table's `authenticationStages`. The journeys read the `failed_check` label
  of the product's last refusal line and map it onto a stage word (for example
  `token-key` is `key` and `credential-malformed` is `header`). A label with no
  stage word leaves the stage empty, and the cell records the problem code
  instead.
- `product.<dotted code>`: the diagnostic code a product prints.

Each row has a `basis`. A `predicted` row was inferred from reading the code. A
journey run replaces it with the code the run saw and sets `observed`. A
harness failure, such as a container that did not start, is never a row.

A journey run in ratchet mode succeeds when every cell matches the table. A
change that fixes a cell deletes the row in the same commit and adds the
cell to `passes`. A fix that is not recorded fails the run, and so does a new
failure that the table does not list.

On the own-provider and rstack-dev paths, each completed cell reports a
first-hour comparison against all ten thresholds. ThunderID uses the
own-provider limits. The comparison is **NOT MET** if any value is missing,
unreadable, or outside its threshold. The log shows the comparison and the
functional outcome. The sanitized `public-cell-receipts/<product>/cell.json`
lists the outcome, verdict, and each counter's value, threshold, direction,
and status. An unrecorded planted-error measurement is missing. A recorded
zero is compared against the minimum.

Each product cell reads the maintained prose in
[first-hour-reading.md](first-hour-reading.md). Its raw counters record the
section IDs as `readingSections` alongside `documentationWords`, with the
source revision in `run.json`. This is a fixed recipe input for modeled
reading effort. A live harness run measures machine behavior without measuring
a human reader. Explicit `--typed ''` marks a harness-only command or HTTP
control whose output is still recorded but whose command and characters are
excluded from reader effort. Generated fixture contents carry no typing charge.

Managed retention charges the JSON request syntax as
`curl -H @HEADER_FILE -H 'Idempotency-Key:journey-keep' --json @keep-body.json URL`.
`HEADER_FILE` stands for the path reported by `rstack dev token`. `--json`
sends the named body file with `Content-Type: application/json`. Document Store reserves with
`curl -H @HEADER_FILE -H 'Idempotency-Key:journey-document-reservation' --json @document-reserve.json DOCUMENTS_URL`
and uploads with
`curl -X PUT -H @HEADER_FILE -H 'Content-Type: application/pdf' --data-binary @retained.pdf UPLOAD_URL`
at the returned upload path. The fixture sink reads verify that the expected
events arrived and carry no typing charge. Own-provider T1 snapshots machine
time at the successful GET. Later diagnostic controls contribute to the cell's
total machine time and any measured counter 10 credit.

The ThunderID journey counts its wrong-audience control only when the refusal
log names the `aud` claim and audience configuration. It matches the request's
trace where both sides expose one. Adapter and Documents lack that pairing,
so the isolated control must add exactly one matching line between snapshots.
The managed Casework scope control remains opt-in. The unexercised controls
do not contribute to the required count of three.

### Synthetic authorization controls

The product test suites use synthetic signers with in-process or loopback
verification. They complement both paths by testing the same product
authorization routes and the operator log with known claims. They do not prove
what a real provider issues, change a journey's issuer settings, or contribute
to adopter effort or the live counter.

| Product | Maintained synthetic proof |
|---|---|
| BReg | `authentication_refusals` for audience and expiry, `concealment_refusals` for denied scope |
| Casework | `refusal_golden` |
| Messaging | `each_refusal_is_counted_and_logged_under_the_check_that_failed` |
| Evidence | `every_refusal_is_counted_logged_once_by_its_check_and_answered_as_before` and `a_scope_refusal_logs_the_declared_values_and_none_of_the_tokens` |
| Scheduling | `catalogue_fault_controls_name_the_claim_or_setting_to_change` |
| Document Store | `refusal_golden` |
| Coordinator | `refusal_golden` |
| Adapter | `facade_refusals` |
| Render | `each_refusal_is_counted_and_logged_under_its_check` |

Discovery's public read does not perform bearer authorization. The supporting
runtimes have no standalone first-hour cell.

T1 is captured at the first successful authenticated read. If the local
journey's first operation is a write, its authenticated readback can provide
T1. T2 is captured after the runner has verified the write across a restart
and checked delivery for paths that exercise a hook. The current local T2
receipts cover BReg, Coordinator, Documents, and Messaging.

Threshold outcomes are report-only in CI. The functional ratchet controls
journey acceptance, and comparison code errors fail the harness. Promote
uses its functional ratchet. Its `productionRefusals` field counts distinct
codes matched by the initial production startup and check. It is `null` until
the comparison was measured, and `0` when the comparison found no refusals.
`total.refusalsMet` counts blocking or explicitly counted refusals across the
cell, including matched production refusals. An expected HTTP refusal that
satisfies a negative control stays in the step receipt as a passing assertion.

The stock Keycloak BReg editor requests an optional client scope for the
fixture's static claims. Keycloak keeps the issued `scope` claim unchanged.
The no-mapper control obtains a fresh token for that same service account
without the optional scope and checks the refusal against the response's
trace ID. The foreign caller also gets a fresh token for its exact-record
assertion.

The managed BReg launcher creates a separate rehearsal package root before `bregctl test`.
The own-provider runner uses the separate rehearsal package and database for both issuers.
Strict Keycloak run `20261201182016-4bf3` passed all ten steps with same-source binaries.
It verified the no-mapper claim refusal, signed delivery, exact editor read and foreign read
refusal. The paired strict promotion run `20261201182055-d29b` verified clean teardown.

The BReg setup records `fixtureOnlyProducts: ["breg"]` in
`own-provider.json`. Promotion reports `journey.promote.no-input` for this
fixture. A passing BReg input directory that predates the marker is refused as
`legacy-unmarked`. A present marker with any other value is refused as
`invalid-fixture-marker`. These refusals happen before production startup.
An explicitly kept input is still taken over and cleaned up.

In `rstack-dev`, the run log and `cells.tsv` mark the hook step `unexercised`
when the journey has no hook delivery to check. The cell still runs its later
steps, including retention and cleanup.

## Running the static check

The check reads these files and a few source files. It starts no container and
builds nothing. It needs PyYAML.

```
uv run --no-project --with PyYAML==6.0.2 python3 -m unittest products/platform/journeys/test_journey_tables.py
```

It checks that:

- the product list has sixteen unique rows, each with a crate, binary and tool
  that exist in `crates/`
- the `rstackDevPlan` flag matches the products `rstack dev` can plan
- the Keycloak image equals the pin in the portability journey
- the pass rule has the six hard conditions, ten numbered counters with both
  thresholds, and the full reader-time model
- the concept list has unique, well-formed entries
- every journey and product cell appears exactly once, every step belongs to its
  journey, every code is valid, every failure row names a listed change,
  and every row records its basis and a reason
- journey scripts, when they exist, call none of `openssl`, `mkcert`, `keytool`,
  `psql`, `docker build` or `docker exec`, outside `lib-assists.sh`, and the
  Keycloak realm import has no `protocolMappers`

## Why the journeys are shell and not Python

Journey scripts start product binaries directly. On macOS a process started
through a protected system launcher, such as `/usr/bin/env` under `uv` or the
system Python, loses the `DYLD_*` variables, and the binary then aborts on a
missing FIPS library. Keeping the journeys in `bash` with direct launches avoids
that. A Python helper that starts a binary would bring the problem back.

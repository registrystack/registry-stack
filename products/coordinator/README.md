# Registry Coordinator

Registry Coordinator will be removed before Registry Stack 1.0.
[Registry Flow](../flow/README.md) takes its place in the [1.0 compatibility promise](../../docs/site/src/content/docs/reference/api-stability.mdx).
Flow's current formats, HTTP API and clients remain experimental.

If you run Coordinator, keep the binaries, packages and configuration from the same
source version together. [Protect open cases](../../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx#protect-open-coordinator-cases-before-upgrading)
before replacing a database. Flow cannot resume a Coordinator run.

Coordinator runs reviewed sequences of calls across waits, outages and worker restarts.
It supports a checked return path for application corrections.
PostgreSQL stores encrypted progress and prepared commands.
Receiving products retain authority and ownership of every effect.

The Coordinator guides below cover v0.62.0.
For another release, select that version in the documentation.
The [Coordinator overview](https://docs.registrystack.org/v/0.62.0/start/coordinator/) explains what the service does.
[Deploy Registry Coordinator](https://docs.registrystack.org/v/0.62.0/operate/coordinator/) covers installation, custody, activation and recovery.

Start a new installation in an unused PostgreSQL namespace. The first `apply`
creates protected state schema 11 and records the activation in one transaction.
Coordinator refuses earlier layouts, including schema 10 of v0.61.0, and incomplete
activation history. There is no upgrade in place, so runs in an earlier database
do not continue.
For an existing installation, keep the database, keys and original bindings.
Activating a replacement or rolling back a workflow changes new admissions.
Runs in progress keep their snapshots, accepted commands and deadlines.

Numbered releases publish the `coordinator` and `coordinatorctl` binaries for Linux amd64, Linux
arm64 and macOS arm64 with their installer, and the `coordinator` namespace of the unified Node.js
and Python client packages, from v0.44.0. The container image joins numbered releases from v0.52.0.
Install the verified release assets as the
[deployment guide](https://docs.registrystack.org/v/0.62.0/operate/coordinator/#install-and-package)
describes. To build the service, operator CLI, client, and bindings from source instead, follow the
same guide and the client crate instructions.
To [verify a published release with the reviewed notice workflow](examples/reviewed-notice/verify-release.md),
use those release assets, the unified Python client and the matching source archive for the
helper scripts and example project. You can run this check without a Rust toolchain.

Coordinator is optional. A direct application can prepare a BReg Proposal, obtain Casework review
of its exact version and effects, and ask BReg to apply it without running Coordinator. Every
product retains its own authorization and source mutation boundary.

## Start a development run

Install the product with `rstack install` or set the binary overrides for a source build.
See [Build from source](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/#build-from-source) for the override names. Start Docker before running the example.

```sh
coordinatorctl init ./follow-up
rstack dev start ./follow-up
```

Copy the run ID and loopback URL from the report. Ask for the starter reader’s token
and use the header file the command prints.
Set `RUN` and `ORIGIN` to those reported values before running the commands.
Set `HEADERS` to the header file path before calling curl.

```sh
rstack dev token "$RUN" --as reader
curl --fail --header @"$HEADERS" "$ORIGIN/v1/workflows/follow-up"
rstack dev stop "$RUN"
```

## Explore an event before drawing a procedure

Use the experimental `coordinatorctl author` command and `jq` with a writable
copy of a starter. These exercises need no database or live provider.

To add a question to a school journey, start with the
[officer answer exercise](starters/officer-answer/README.md).
Choose **Application submitted**, then **Find the selected journey**.
Give incomplete selections a destination. On **Selected**, add **Check whether the stop is served**
and route its five results. Save the procedure. Reopen it and change only the
**Conditional** route. Ask an accessibility office and use its answer in
**Check access arrangements**. When the arrangement is available, continue
to the same seat review as **Served**. Check that **Served** still goes
straight to Placements without asking the office.

To request a formal decision, copy the [permit installation](starters/officer-decision).
Run `coordinatorctl author COPY --draft` with the path to your copy.
Start with **Application submitted**, choose **Request a decision on the application**
and select the office. Connect only **Permit approved** to **Check whether the fee is paid**.
Decide who follows up if the wait expires. Casework can still have an open task.
Check the [policy and routes](https://docs.registrystack.org/v/0.62.0/reference/coordinator-configuration/#activities)
before using the procedure. Recording a decision leaves the register unchanged.

To let an owner write a question for an office, with instructions and answers
in their own words, copy the [event permission installation](starters/event-permission/README.md).

When a BReg record read in an installed service declares `record.revision`
(`statusField` and `submittedAtField`), a formal decision about that read can set
`correctionWaitSeconds` to wait for a later submitted revision of the same record
after `changes-requested`. The procedure then returns to that read, and the reads,
report checks and questions placed before the decision run again on the new
revision. The `correction-overdue` route can lead to more work, such as a question
to an office about the reason, or to an ending with a follow-up office and duty.
It never leads to the approved action without a new decision. Only a higher revision marked `submitted` within the evidence period starts
a new review. Reopening a checked procedure lets you change `correctionWaitSeconds`
or the expiry office while keeping valid example samples.

The smaller [journey office installation](starters/journey-office/README.md)
shows how to [rehearse a saved direct read](starters/journey-office/README.md#rehearse-an-event-and-a-direct-read),
[check all six endings](starters/journey-office/README.md#check-all-six-endings)
and [revise a checked procedure](starters/journey-office/README.md#revise-a-checked-procedure).
Try the [archive transfer](starters/archive-office/README.md) with a different
event and catalogue. In the [water sample exercise](starters/water-office/README.md),
compare the provider's codes with the findings an office chooses for one use of a service.
To request work and wait for its result, [order a laboratory test](starters/laboratory-order/README.md)
and check the report for that order.

## Author a project for a deployment you operate

With `coordinatorctl` installed from the verified release assets:

```sh
coordinatorctl init ./my-follow-up
coordinatorctl check ./my-follow-up --explain
coordinatorctl test ./my-follow-up
```

From a Registry Stack source checkout, run each command through
`cargo run --locked -p registry-coordinator --bin coordinatorctl --` instead, for example
`cargo run --locked -p registry-coordinator --bin coordinatorctl -- init ./my-follow-up`.
Init accepts a new or empty directory. The starter
contains `workflow.yaml`, `functions.rhai`, `runtime.yaml`, starter fixtures under `fixtures/`, and a `.gitignore`
for local `.coordinator/` state.
[Author a Coordinator workflow](https://docs.registrystack.org/v/0.62.0/configure/coordinator/) covers the
project, its mappings, waits, and checks.

## Start from a maintained project

- [Start a school transport procedure](starters/school-transport-start/README.md) begins
  with two prepared reads and an empty route. Compare the [completed procedure](examples/school-transport/README.md)
  to see which three fields the district shares with the transport authority.
- [Permit decision](examples/permit-decision/README.md) checks whether a decision on day ten
  counts after a change to the review deadline.
- [Revise an application](examples/revise-application/README.md) follows two requests for
  corrections and identifies the revision the officer approved. Each request gives
  the applicant 14 days from the decision to submit a higher revision.
- [Seed certification](examples/seed-certification/README.md) checks five related reports
  before reporting the decision of the certification office.
- [Laboratory handover](examples/lab-handover/README.md) places the same offline
  activity twice with different providers and wait limits. The assignment service
  and the laboratory must independently identify the same assignment and visit
  for a completed report.
- [Laboratory order](examples/laboratory-order/README.md) is a laboratory's own register
  and facade for the laboratory order starter. A repeated order under its original key
  returns the first receipt.
- [Seed production](examples/seed-production/README.md) follows five proposals from
  field inspection to a decision, including withdrawal and unresolved records.
- [Household membership](examples/household-membership/README.md) checks a signed
  answer in development. Withheld evidence supplies no membership finding.
- [Delayed follow-up](examples/delayed-follow-up/README.md) waits, reads current permission, and
  submits a separate Messaging notice.
- [Deferred appointment](examples/deferred-appointment/README.md) retains explicit deferred
  Casework task authority across a wait before a Scheduling commitment.
- [Approved record check](examples/approved-record-check/README.md) reads Base Registry Engine (BReg) under task authority.
- [Record lookup](examples/record-lookup/README.md) finds one BReg record by identifier, routes
  `unresolved` to a finish, and reads the record again with provenance.
- [Governed action follow-up](examples/governed-action-follow-up/README.md) uses an exact imported
  immediate BReg Action contract, then submits a separate notice.
- [Decision follow-up](examples/decision-follow-up/README.md) interprets a typed evaluation before
  a separately authorized BReg Action.
- [Standalone review](examples/standalone-review/README.md) submits a source-neutral Casework
  request using an explicit policy pin and waits for its result. An ID-only selector is the
  ordinary default. This example shows how to pin the policy and distinguish a successful
  withdrawal from a decision that Casework already recorded.
- [Reviewed notice](examples/reviewed-notice/README.md) combines standalone review with a fresh
  record and permission check before Messaging. Both review examples count a decision
  recorded by the fourteen-day limit even if the final read arrives later, provided the run
  has yet to take the timeout route. They assign unfinished work to the Review office if
  the thirty-day run deadline arrives first.
- [Reviewed notice service](examples/reviewed-notice-service/README.md) deploys that workflow with
  its BReg, Casework and Messaging projects and the roles a generated issuer creates.
- [Product events](examples/product-events/README.md) admits committed BReg events and a
  conforming alternate-source fixture through Standard Webhooks with a distinct key for each trigger.
- [External directory](examples/external-directory/README.md) performs a configured HTTP GET.
- [External job](examples/external-job/README.md) uses a bounded completion poll and pure
  interpreter for one previously selected external job.
- [Document suggestions](examples/document-suggestions/README.md) tracks one selected file
  through a connector. Staff compare suggestions in their own application and retain control
  of draft edits.
- [Payment collection](examples/payment-collections/README.md) requests one Adapter-owned
  collection, waits for its named completion, and records only a confirmed receipt.
- [Disbursement](examples/g2p-disbursements/README.md) submits one approved instruction,
  waits for the correlated provider observation, and reports verified provider completion.

## Exchange a procedure with another modeller

Use the [supported BPMN 2.0 profile](https://docs.registrystack.org/v/0.62.0/reference/coordinator-configuration/#bpmn-procedures).
A project has one executable process in `procedure.bpmn`. Sequence flows,
conditions and timers determine the routes. Keep the matching `workflow.yaml`,
operation contracts, local releases, examples and any Transform sources together.
A diagram alone cannot identify the approved services or authorize a register change.

Work on a copy and keep the original export. After editing, review the XML diff,
especially IDs, messages, timer scope, labels, responsibilities and conditions.
Run `coordinatorctl check <project> --explain --deny-warnings` before and after
the exchange. For a formatting-only edit, compare `workflowRevision`,
`presentation` and `procedureCases` in the JSON reports. Also inspect the
rendered diagram. A matching execution revision alone does not verify layout,
comments or responsibility labels. Use `coordinatorctl test <project>` for the
projects that have examples. Correct any missing information in the original
design before your next export.

| Tool and version | Scope of the check | Result |
| --- | --- | --- |
| Camunda BPMN Model API 7.24.0 | Read, validate, write and reopen the eight BPMN example projects listed above. Run the native checker on each returned copy. | The execution revision, presentation and reported example paths were unchanged. The writer spells out several standard XML defaults. |
| bpmn-js Modeler 18.6.2 | Change a permit task name, a timer and a position. Reopen the project and run its examples. | The returned diagram passed the native checks. Review paths that meet at one ending for overlapping labels. |
| Flowable BPMN Converter 7.1.0 | Read and write the seven completed projects. | The converter omitted required annotations or references in six returned files. The checker refused them. The converter could not write the seed production diagram. Keep the original files. |

These are file exchange checks. They do not establish execution on another
engine, full BPMN conformance or compatibility with every version of a modeller.

## Package and deploy

```sh
coordinatorctl package ./my-follow-up --output ./my-follow-up-package
coordinatorctl types ./my-follow-up --language typescript --output ./follow-up.ts
coordinatorctl types ./my-follow-up --language python --output ./follow_up.py
```

Package refuses existing output and failing scenarios. The deployment guide covers
[the package digest, activation, and access profiles](https://docs.registrystack.org/v/0.62.0/operate/coordinator/#apply-and-start),
[run recovery](https://docs.registrystack.org/v/0.62.0/operate/coordinator/#recover-a-run), and
[backup and restore](https://docs.registrystack.org/v/0.62.0/operate/coordinator/#back-up-and-restore).
[Registry Coordinator configuration reference](https://docs.registrystack.org/v/0.62.0/reference/coordinator-configuration/)
lists the file contracts and connections.

## Monitor outstanding work

For a workflow with reminders or handovers, configure its `operatorProfiles` to monitor
work and its `recoveryProfiles` to check receipts and record resolutions. These permissions
cover the whole workflow. The office identifies a list within that scope. Use
`GET /v1/runs?office=permits` to find open handovers, including those on closed runs,
and stopped runs. A stopped run belongs to the `deadlineFollowUp` office. If it can
still be recovered, it leaves the list when it resumes.
Use `coordinatorctl list --unknown-reminders` or `GET /v1/runs?reminder=unknown`
to find runs with an unconfirmed reminder submission even when no office has a
handover. Keep the filter on subsequent pages. An entry can mean that a
submission is in progress or that its receipt is missing.
Inspect the run to see the work, reminder step, visit and submission state. When a
handover identifies the review of a run that timed out, expired, failed or was cancelled,
and the original Casework binding supplies `requestLink`, inspection links the office to
that request. Casework controls access.
For an unknown submission, use `coordinatorctl reconcile-reminder` or
`POST /v1/runs/{runId}/reconcile-reminder` with the step, visit and reason code
to look up the original Messaging receipt. Inspect the run again. A missing
receipt or an unavailable lookup leaves the result unconfirmed. After the run
has ended, `coordinatorctl settle-reminder` closes a message for which Messaging
holds no receipt. Never resend the reminder. Acceptance does not establish delivery. Open handovers and
unknown receipts block erasure and workflow removal.

By default, `resolution: source-confirmation-required` keeps the handover open. Check
the owning product with the responsible office. Settling a case elsewhere alone leaves
the handover open. For a permit review, the office can explicitly authorise
[a linked run for a late decision](examples/permit-decision/README.md#allow-a-late-decision).
The original run keeps its outcome. Check the reviewed runtime configuration with
`coordinatorctl check PROJECT --runtime-config FILE --expected-binding-digest "$APPROVED_BINDING_DIGEST"`
before deployment. Take the approved value from `target.bindingDigest` in an earlier
paired `--format json check --explain` report. Verify live recipients and permissions separately.

A handover can instead name the service function call that returned a receipt:
`followUp.confirmation: {receipt: issue, state: revoked, at: revokedAt}`, where
`issue` is that step. A recovery operator then runs
`coordinatorctl confirm-follow-up --run RUN --reason-code settled-out-of-band`,
or calls `POST /v1/runs/{runId}/confirm-follow-up` with `reasonCode` alone.
Coordinator sends one `GET` to the bound function's route, with its function host
credential and the receipt's `receiptId`, `recordId` and `revision` as query
parameters. The function handler must answer `GET` without any effect. The
handover closes only on a 200 whose body has exactly `receiptId`, `recordId`,
`revision`, `state`, `observedAt` and the member named by `at`, where the three
identifiers match, `state` is the declared one, the `at` time is not later
than `observedAt` and `observedAt` is at most five minutes ahead of the Coordinator database clock. Any other answer, a changed binding or an uncertain call
leaves it open. The checker refuses a confirmation that a route can reach without
the accepted receipt. The issuing call is never sent again. Keep query strings out of
function host and proxy logs, because they carry the receipt.

An expired, failed or cancelled run hands its work to the `deadlineFollowUp` office. No
service can confirm that work, so a person closes it, also when the workflow can change
records. For the administrative work of a finish, a work list can declare
`resolution: recorded-reference`. The checker refuses that on a workflow that can change
records. One ending can still choose it with `resolution` on its own `followUp`. After the responsible office settles the work and any uncertain effects are
reconciled, a recovery operator can record the office's tracker reference with
`POST /v1/runs/{runId}/resolve-follow-up`, `reasonCode: settled-out-of-band` and
`operatorReference`. Use an opaque reference without personal data. This records the
operator's attestation and cannot reopen a run, decide a case or change a register.
Inspection shows `resolvedBy: person`. Work that a service confirmed shows `service`.

## Verify a change

The owning Cargo tests cover authoring, deterministic scenarios, runtime config,
package integrity, OIDC policy, product adapter boundaries, Scheduling command
recovery and the authoring of review waits. The PostgreSQL feature gates protect database-dependent suites from
ordinary workspace test runs, so this command runs every suite that needs no database:

```sh
cargo test --locked -p registry-coordinator --features schema
products/coordinator/scripts/check-schemas.sh
```

The schema check generates temporary outputs and compares them with the committed schemas and
OpenAPI document. It does not rewrite tracked artifacts; regenerate changed artifacts explicitly
with their owning generators.

With three dedicated disposable PostgreSQL 17+ databases configured, use
`scripts/test-postgres.sh` for the maintained durable-state, encrypted-custody,
restart, deployment/router, review waits, standalone review, bounded external waits, and
Messaging and Scheduling integration checks. The three URLs must name distinct databases owned
by the test identity. That script first builds the independent Messaging and Scheduling services
and operator executables, then supplies `COORDINATOR_MESSAGING_BIN`,
`COORDINATOR_MESSAGINGCTL_BIN`, `COORDINATOR_SCHEDULING_BIN`, and
`COORDINATOR_SCHEDULINGCTL_BIN` to the tests. The integration fixtures compose through the
products' public HTTP contracts and refuse missing executables; Coordinator does not link their
runtimes as test dependencies.

```sh
COORDINATOR_TEST_DATABASE_URL=<owned-loopback-coordinator-database-url> \
COORDINATOR_MESSAGING_TEST_DATABASE_URL=<owned-loopback-messaging-database-url> \
COORDINATOR_SCHEDULING_TEST_DATABASE_URL=<owned-loopback-scheduling-database-url> \
  products/coordinator/scripts/test-postgres.sh
```

`--runtime` or `--rest` runs one half of the suite. CI runs the two halves at the same time.

To test officer answers and decisions with Casework, set `COORDINATOR_TEST_DATABASE_URL`
and `COORDINATOR_CASEWORK_TEST_DATABASE_URL` to two distinct disposable PostgreSQL 17+
databases on loopback. Both test users need permission to create schemas.
The Coordinator test user also needs permission to create roles.
From the repository root, run

```sh
products/coordinator/scripts/test-office-answer.sh
```

The script builds Coordinator and Casework and creates a procedure from each starter.
It checks that a retry creates only one request, the chosen office can act and
a timeout leaves the task open. District responses and the fee service use
synthetic data. Only an approval reaches the synthetic fee check. The
exercise does not write to a register.

The first answer waits for the normal polling interval of at least 60 seconds.
The tests advance later checks and expiry for individual runs.
To test a checked project saved in Studio, set either variable to its absolute
directory path before running the script. The other exercise still runs.

- `COORDINATOR_OFFICE_ANSWER_CANDIDATE_DIR` selects the transport procedure
  with the accessibility question.
- `COORDINATOR_OFFICE_DECISION_CANDIDATE_DIR` selects the permit procedure
  with the fee check after approval. Give the seven results separate endings
  and assign each to an office.

To exercise the decision reminder with Casework and Messaging, also set
`COORDINATOR_MESSAGING_TEST_DATABASE_URL` to a third disposable loopback
database. Run the reminder test separately.

```sh
products/coordinator/scripts/test-office-answer.sh --reminder
```

With no decision directory set, the test prepares a seven-day office
reminder in a temporary copy of the starter. To use your own checked
decision project, include that reminder for Central permits. The test
advances the reminder clock for one run. It checks that Messaging accepts
one notice across two restarts and none for an early decision. No email
goes to an external recipient.

To check how Coordinator handles missing deployment history, set
`COORDINATOR_TEST_DATABASE_URL` to a disposable database as above. The tests
remove ledger entries in isolated test namespaces. They check that planning
and applying refuse the damaged installation and leave the queued work intact.

```sh
cargo test --locked -p registry-coordinator --features postgres-test \
  --test deployment_postgres upgrade_rehearsal::
```

The native-service fixture script runs the controlled BReg, Casework, Scheduling and Messaging
journey. It requires Python 3, OpenSSL, `psql` matching the test server, a local Docker engine,
and distinct disposable PostgreSQL databases on loopback. Use the preparation command below
to build the service and operator binaries, `rstack`, and the two journey helpers with the required
features. Those contributor checks do not replace the deployment guide or imply
production credentials are needed to author a project.

Use a disposable Coordinator database administrator that can create roles and
set session statement-logging parameters. The native-service fixture sets those
parameters on the `psql` connection that creates the password-bearing role.

Run the generated TypeScript and Python client proofs with one owned disposable PostgreSQL 17+
database. The identity must create and drop the fixtures' unique schemas and roles. The helper
prepares the current Coordinator bindings and their FIPS/module paths; it needs the Cargo native
build toolchain, Python 3, Node/npm matching the binding packages, and Pyright on `PATH`.
Use `--pyright /absolute/path/pyright` to select another local installation. Missing Node development
dependencies are installed locally with the binding's pinned `npm ci`.

```sh
COORDINATOR_TEST_DATABASE_URL=<owned-loopback-database-url> \
  python3 products/coordinator/scripts/test-generated-clients.py
```

The check runs strict TypeScript checks and exercises generated TypeScript and Python clients for
`delayed-follow-up`, `external-job` and `standalone-review`. It tests admission, status, cancellation
and refusal of a mismatched revision. Both clients also read a completed `external-job` result.
It needs no Messaging database, product service binaries, Docker or global package installation.

The governed-action and external-directory examples have deterministic scenarios;
adapter checks use mock HTTP services and durable-state checks use PostgreSQL.
For native BReg actions, events, notices and document suggestions, run this helper from the checkout.

```sh
python3 products/coordinator/scripts/test-breg-action.py --env /absolute/path/coordinator-test.env
```

Provide Python 3, the current checkout's Cargo build prerequisites, and
distinct `COORDINATOR_TEST_DATABASE_URL` and
`COORDINATOR_MESSAGING_TEST_DATABASE_URL` values in the environment or named file.
Each URL must name an owned disposable PostgreSQL 17+ database on loopback.
The Coordinator database identity needs authority to create and drop unique
fixture databases and roles; both database identities must create and drop
fixture schemas. The helper builds current `breg`, `bregctl`, `messaging` and
`messagingctl` binaries and provisions synthetic credentials and data. Successful
runs clean up UUID-owned fixture resources without resetting the named databases.
Assertion failures can retain diagnostic Coordinator and Messaging schemas.
No live service credentials are required.

Native checks distinguish adapter reconstruction, worker reconstruction, and OS-process restart.
The separate native service journey composes BReg, Casework, Scheduling, and Messaging over their
public HTTP contracts with Casework review tasks, exact policy bindings, and durable Coordinator waits.

Prepare native executables once from the checkout, using a new private output directory outside
its source roots. Preparation needs the Rust/native build toolchain but starts no service and
requires no database URLs. It honors `CARGO_TARGET_DIR`, captures source identities before and
after the build, and refuses a source change during compilation. It freezes the ten service
and operator executables, `rstack`, `journey-issuer`, `reviewed-notice-input`, and the exact macOS
FIPS library, with their hashes in `build-manifest.json`.
Existing output is never overwritten.

```sh
python3 products/coordinator/scripts/test-real-services.py --prepare /absolute/private/native-build
```

Then configure the two disposable database URLs described earlier and run the composition with
`uv` to load PyYAML for the generated runtime configuration.

```sh
uv run --no-project --with PyYAML==6.0.2 python3 products/coordinator/scripts/test-real-services.py \
  --bin-dir /absolute/private/native-build/bin \
  --build-manifest /absolute/private/native-build/build-manifest.json --wait-seconds 961
```

A supplied `--bin-dir` uses existing executables without rebuilding. Without it, the helper uses
Cargo metadata's `target_directory/debug`; that directory must already contain every required
executable. Retain the preparation directory until the journey has finished.
If a command's exit or launch journal is unconfirmed, the fixture preserves its private state
and reports incomplete cleanup. Inspect that state before starting another run.

The reservation-review example has its own compiled-service proof. It composes BReg, Casework
(a real task grant and the BReg task-grant context read), Scheduling, Messaging and Coordinator,
restarts Coordinator while reviews are pending, and recovers lost Scheduling and BReg responses
as the exact same commands. It is a manual proof that no CI job runs. Prepare the executables as
above, set the same two database URLs, and run:

```sh
uv run --no-project --with PyYAML==6.0.2 python3 products/coordinator/examples/reservation-review/test-native-services.py \
  --bin-dir /absolute/private/native-build/bin \
  --build-manifest /absolute/private/native-build/build-manifest.json
```

The real 961-second deferred-appointment wait crosses the immediate approval limit; a wait below
901 seconds is a smoke check only. Exact original-receipt recovery, expiry and revocation checks,
and message acceptance are distinct from recipient delivery. Offline scenarios do not establish
these native product effects.

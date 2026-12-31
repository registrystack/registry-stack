# Local integration tests

Run as a regular user with Rust from the workspace toolchain, PostgreSQL 17
with PostGIS, OpenSSL, Python 3.12 with PyYAML, PyJWT with its cryptography extra, psycopg 3, and pdftotext.
Install Pillow in that Python environment for `inspection` and
`inspection-report`. Both checks generate example JPEGs.
Point FLOW_PG_BIN to the directory containing initdb and pg_ctl. The Registry
runtime must be able to verify ownership of all parent directories.

```sh
cd products/flow/integration
./build.sh
python3 -m unittest discover -v
python3 smoke.py move
python3 smoke.py submission
python3 smoke.py certificate
python3 smoke.py permits
python3 smoke.py offices
python3 smoke.py documents
python3 smoke.py documents --reviews --delivery
```

Each smoke run starts its own TLS database and local rstack dev services,
uses explicit synthetic people, probes actual HTTP endpoints, and stops its
run. The move check starts BReg. The certificate check exercises the pinned Casework review policy on its own.
The documents check starts Casework, Document Generation,
Documents and Notifications with the development SMS gateway. To exercise the
certificate and notification owner APIs directly, add `--delivery` to the
documents command. Add `--reviews` to exercise Casework approval and refusal using separate
reviewer and producer credentials. Use `--bin-dir DIR` to point to a matching set of built
product executables.

These checks establish service readiness and owner behavior. They do not
establish admission, orchestration or execution by a Flow worker. All data,
test credentials and receivers are local to the test. No production service
URL or existing database is needed.

The move and submission checks require the native residents and
conditional-documents projects, including their committed URL hooks. The
loopback listener checks Standard Webhooks signatures and drops the first
reply to provoke a real retry. It prints only the synthetic event contract.
Use the same checkout for the product projects and the binaries.

## Hosted journeys

Use binaries from one candidate with the same service projects. The host uses
its own temporary TLS database. Each invocation builds the local package,
checks the installation, rejects a changed export and a wrong plan digest,
migrates, activates, serves on loopback, runs the exercise and shuts down.
The licensing journeys regenerate BReg and Casework contracts from
native owner explanations. The directory check regenerates both register
exports independently. The older permit and certificate controls and
some other adapters use reviewed fixture contracts. The permit exercise
requires the pinned untimed example and both exact provider files.
Track provider provenance separately from live execution. A successful
fixture run by itself cannot establish native authoring support.
To require an additional package pin pass `--expected-digest sha256:...`.
Use `--flow-bin-dir DIR` for separate Flow binaries.

```sh
python3 hosted.py move
python3 hosted.py submission
python3 hosted.py move --replay
python3 hosted.py submission --replay
python3 hosted.py permits
python3 hosted.py renewal
python3 hosted.py enquiry
python3 hosted.py offices
python3 hosted.py offices --review-recovery
```

The default path configures the native URL hook to call Flow directly at
`/v1/triggers/{trigger}/hooks`. The host returns an empty 204 after
durable admission. The tests verify BReg delivery settlement separately
from the Flow run. Replay tests also submit the original signed bytes
to `/v1/triggers/{trigger}/events` to compare JSON admission receipts.
The two routes share one admission and the same signature checks.
For a record event, the test reads only the event ID, pseudonymous subject
reference and revision from the disposable BReg outbox in a read-only TLS
transaction. It looks up that exact reference as a Flow operator. For a
proposal it uses the proposal link. Both paths compare HTTP and CLI receipts.
The move exercise loses the recipient response after commit and checks one
row and the exact acknowledgement through the recipient API.

The replay variant captures real signed deliveries instead. It refuses a
modified body, resends the original and redelivered bytes, and checks one
admission receipt. After completion, it resends the original event once
more. Both the admission receipt and the separate terminal receipt must
stay the same. The move exercise then checks that the recipient still has
exactly one row.

The untimed permit exercise uses distinct submission, inspection, review and
issue credentials. It checks both fee bands, missing and unlisted levels,
and public refusal reasons at 129 ASCII characters and 500 four-byte scalars.
It reads each decision back as the producer and compares the register with
the original approval IDs and the authorised Flow output. The status-only
credential must not see the output.

The offices exercise uses one register read and one Casework connection.
It asks Public Places once and Fire twice with identical Fire policies,
deadlines and answers. It checks the venue and date disclosure, the officer's
combined display and the exact selected request, result and submission
references. The worker must commit one permit for 240 people and stop before
issuance for 500 when the approved capacity is 240.
With `--review-recovery`, every Casework creation reply is lost. Each
lookup must recover its own acceptance using the original key and digest.

The harness separately sends the committed creation fields to Document Generation and
verifies the PDF text and the authorised download through Documents. These
are direct owner probes. Neither product is a connection in this Flow package.

## Certificates

Run `python3 hosted.py documents` to drive the certificate package through
the machine start endpoint, Casework, Document Generation, Documents and Notifications.
It requires the checked example and provider exports. Only the authenticated
intake identity and an exact application, recipient and contact tuple may
start work with an owner. The intake also names where the recipient signs in,
as `recipientSignInIssuer`, and answers for both. The Documents instance
verifies call contexts, so it gives no access without that name. The test
uses the same synthetic phone for two people to check that it cannot
substitute for identity.

The standard development Documents instance disables content checks.
This exercise runs a separate Documents instance using its package and
issuer with freshly provisioned database roles. A local HTTP test verifier
checks the PDF digest, type and extracted text. It approves the expected
synthetic certificate and rejects a marked test certificate. The Documents
worker records both verdicts. This is a test of delivery and verification
handling, with no claim about production scanning.

The checks require the exact 48-hour grant, authorised download, denial
for another reader, revocation and exact text in the local SMS gateway.
The refusal must leave the store unchanged. Rejection by the verifier must
create neither a grant nor a message.

Run `python3 hosted.py documents --review-recovery` to drop each successful
Casework creation reply. Delivery, refusal and verifier rejection must each
finish with one original task. The test compares the result, the bodyless
lookup using the original key and digest, and the saved Flow receipt with
the original Casework acceptance. Use the standard run above as the control.

## Permit recovery

Use `python3 hosted.py permits --recovery` for the untimed withdrawal races.
An early withdrawal must close the active Casework review and leave the
permit register empty. The second run lets the real issuance commit, drops
the response, and withholds the first successful receipt lookup until the
worker times out. Only this test enables the withdrawal scope. It checks
that the ordinary status credential is refused.

The test observes the protected retry phase using a read-only TLS query
on the disposable Flow database. It races withdrawal there, then checks
the real receipt, original operation key, recorded decision and the single
issued permit. It requires a fresh receipt lookup without another issuance.

## Permit templates

Run `python3 publication.py` to check both permit document types with the
Document Generation CLI and read their PDFs with `pdftotext`. It also checks rejection
of extra contact data, excess capacity and overlong conditions. This test
exercises the templates in isolation. It does not issue or deliver a permit.

## Timed permits

Run `python3 hosted.py permits --timed` to exercise the same six outcomes
with the separate 720-hour package. It requires the Casework expiry
capability, the correct provider export and an authenticated acceptance
with exactly that interval. An early attempt to settle must stay pending.
After the decision, repeating settlement must preserve the result, subject,
policy, request and original submission digest. This test completes the
decisions before the deadline. It does not demonstrate expiry.

For an outage and late decision on Linux, use the trusted `libfaketime.so.1`
from the distribution package. Pass its absolute path explicitly.

```sh
python3 hosted.py permits --timed --expiry-clock /usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1
```

The clock library is loaded only when starting the disposable owner
PostgreSQL cluster. Flow and its database, product clients and the machine
keep their ordinary clocks. The test stops Flow after a pending review,
advances the owner cluster clock by 30 days and one second, and attempts
a late decision. It requires a matching authenticated Casework expiry
before restarting Flow. The timed route must end without a permit. No
deadline, history or owner record is edited by the test.

## Lost review creation response

Use `python3 hosted.py permits --review-recovery` with an installation
supporting read-only recovery of a review admission. Add `--timed` for the
720-hour variant. The test drops the real creation reply before the host
sees the request ID. The officer decides the task through Casework.
Recovery must use a bodyless acceptance GET with the original operation
key and digest, match that exact subject, policy and submission digest and
issue one permit against the original result. Another creation attempt
fails the check even if the owner deduplicates it. A host that remains
uncertain cannot pass this exercise.

The next submission is withdrawn through the register while the original
review is pending. The exercise loses the first Casework cancellation reply.
Recovery must confirm the same cancellation, preserve the original deadline
and finish at the process end `withdrawn` without issuing a permit. This
path uses the existing register read and producer grant. It does not submit
a Flow operator command.

Use the reviewed permit exports and process together. A withdrawal must be
the next revision of the same submitted application, with unchanged facts
and matching signed predecessor evidence. A gap or a mismatch needs
investigation. The `--recovery` exercise also retries a stale register
withdrawal while a committed permit receipt is in flight.

Add `--delayed-wake` to the expiry command to check the other outcome.
The officer releases the original task while Flow is stopped. A relief
officer claims it. The former officer's stale decision must fail. The
relief officer approves on time, then the owner database clock advances
past the deadline. Settlement must retain that exact approval and the
restarted worker must issue one permit bound to its receipt.

Add `--recover-overdue` to the expiry command to hold the outage past
the reported check time and the installation's maximum delay. The run
must go on by itself after the restart and end with the result that the
office recorded. Flow must count the late check. The office must have
the one request from before the outage. A blocked run cannot pass.

## Blank authoring catalogue

Use `python3 catalogue.py --flow-bin-dir DIR` to obtain the filtered
`flow-host catalogue` JSON for the five local permit resources. The
fixture binds the `request` hook, service profiles and reviewed export
digests independently of any process. It checks the exact fields, five
changed exports and a missing issuer profile before emitting the host's
original stdout. It does not create a workflow, connect to remote services,
start the host or authorise activation. Keep installation files separate
from the editor.

## Verify one installed build

Run from the repository root as the operator. Follow the
[authoring exercise](../owner-exports.md) in a separate private folder.
Set `D` to that approved candidate folder, `APPROVED` to its reviewed
package digest, `BIN` to the absolute directory produced by
`products/flow/integration/build.sh`, and `CLOCK` to the absolute path
of the local libfaketime shared object. The file journeys also need
Docker, the pinned SeaweedFS image, Pillow and working loopback ports. Check
free disk space for the object volumes. Keep Python assertions enabled.

```sh
umask 077
EVIDENCE=$(mktemp -d)
python3 -u products/flow/integration/reuse.py \
  --bin-dir "$BIN" --postgres-bin-dir "$FLOW_PG_BIN" \
  --expiry-clock "$CLOCK" --candidate "$D" --expected-digest "$APPROVED" \
  --evidence "$EVIDENCE/checks"
```

The runner records thirteen executable digests before testing, compares
them before and after each command, and checks them at exit. Keep this
directory separate from Cargo output if builds are running in parallel.
Each `flow build` inside a check packages a configuration. It does not
compile an executable. A missing candidate or clock, or selecting checks
with `--only`, marks the run partial. The default runs one installation
at a time. Use `--jobs 2` on a machine with sufficient storage and memory.
The runner serializes custody installations that start separate object
stores. Preserve any failures and put retries in a new private directory.

Review `executables.json`, `checks.jsonl` and `summary.json` together.
The ledger includes operation names, package and plan digests, receipt
references, owner counts when available and hashes of the private logs.
Treat the raw logs as private even with synthetic owners. Check the
operator and owner assertions for each scenario before reporting coverage.

| Check | What to verify |
| --- | --- |
| `dispatch-recovery` | Interrupt a register read and a Casework request. Check that a fresh read consumes an attempt, withdrawal stops more reads and a lost admission reply creates no second task. |
| `notification-recovery` | Lose the send reply and the first status read. Check the original message by its saved ID after the send deadline. The recipient gets one message. |
| `grant-restart` | Restart after the custodian lowers the maximum grant duration. Recover the original grant without issuing a new one or extending access. |
| `message-limit` | Fill the daily limit of one address. The next letter waits, its status names the limit and the time, and it leaves by itself, once. A letter from another template leaves at once. |
| `authoring` | The unit tests of this folder. One of them, `test_session_start.py`, signs people in at the installed Session: one signed context starts one case, the person whom Session named opens the stored letter and another person gets a 404. |
| `authoring`, `catalogue`, `local-controls`, `local-origins` | Native export comparisons, renamed operations, independent local tasks, limits and omitted grants. A narrower catalogue must agree with the refusal to install an ungranted step. |
| `permits`, `timed`, `enquiry`, `renewal`, `independent` | Distinct approved packages run on the same executables. Compare the queue, visible fields, signer result and register revisions. |
| `owner-deadline`, `expiry`, `delayed-wake`, `overdue` | Compare the owner's decision one second before expiry, at the exact deadline and one second later. Verify that only an owner expiry takes the timeout route and that recovery preserves a timely decision. `overdue` stops Flow for longer than `maximumDelaySeconds`, and the run finishes by itself. |
| `timed-question`, `decision-code`, `successor` | Owner expiry of an open question, independent approval codes and a claimed review whose filing is corrected before the decision. The approval of the earlier revision writes nothing and its run stops with `record-changed`. The review of the corrected filing renews once. |
| `reading`, `reading-rejected` | Compare native record pages, typed filters, current and retained Proposal states and a Casework refusal without an application receipt. |
| `directory-check`, `decision`, `renewal-business`, `currency`, `file-currency` | Independent registers and profiles, decision without write, protected reviewed value and the absence of partial effects on an owner conflict. |
| `changed-filing` | BReg refuses an approved filing, gets the same unchanged filing again under the same key, and gets no request for a filing that changed after its approval. The corrected filing is approved and written once. |
| `stocktaking`, `collection-owner`, `collection-host`, `proposal-enquiry` | Exact grouped reads, overflow refusals, interrupted continuation, replay and distinct [Proposal submissions](proposals.md). |
| `renewal-findings`, `renewal-visits`, `inspection`, `inspection-report`, `public-reasons` | Distinct request identities and deadlines, signer agreement, selected display, typed files and minimal public text. |
| `renewal-files`, `signed-files`, `office-exchange-files`, `file-retention` | Original versions and signatures after restart, amendments, follow-up, expiry, custody and object removal. |
| `creation`, `inventory`, `inventory-recovery`, `register-modes`, `approval-conditions` | Conditional writes and transfer, absence before repeat, lost replies, rejected mode and signed approval conditions. |
| `move-pair`, `notices`, `letter`, `archive`, `grant`, `mail`, `sms`, `combined`, `combined-loss` | [Independent recipients and products](delivery.md), exact versions, reporting states and recovery using the original receipt. |
| `issuance`, `issuance-loss`, `issuance-archive`, `certificate-loss`, `render-reuse` | [Combined issuance](issuance.md) and signed report storage, legacy recovery and reuse of a single PDF across two stores. |

Use the [activity guide](../activities.md) to review every selected
setting. Preserve the negative variants alongside the positive paths.
When changing the suite, keep equivalent hosted owner checks in place.

### Verify retention and removal

The `file-retention` check starts disposable Casework, Documents,
PostgreSQL and object storage instances. It changes only the fixture
clocks. It checks the complete bucket listing before and after the
replaced draft is removed. When the retention period ends, it checks
that each signed version is no longer available, then waits for the
custodian to remove the remaining objects. Run this with the dedicated
test tools above. Keep the clock settings out of a real installation.

## Rehearse an upgrade

Use a separate directory containing the previous executable. Run
`python3 products/flow/integration/upgrade.py --previous-host "$PREVIOUS/flow-host" --bin-dir "$BIN"`
with `FLOW_PG_BIN` configured. The rehearsal starts a timed permit under
the previous host and stops it before migration. It checks refusal without
the earlier installation, stable receipts and the different rule for
the next filing. This uses fresh databases only. Follow the
[upgrade procedure](../../../crates/registry-flow/README.md#upgrading-an-installation)
when managing existing work.

## Recover a decision after a lost acceptance

From this directory, set `BIN` to the absolute directory holding one build
of the Flow, Casework, Base Registry and rstack commands. Use the same
local PostgreSQL tools and disposable identities as the permit run.

```sh
python3 -u occurrences.py --bin-dir "$BIN" --postgres-bin-dir "$FLOW_PG_BIN"
```

The fixture selects a versioned register read and Casework review. It omits
the register action. The officer approves the first filing. On a second
filing the host stops after Casework accepts the task and before Flow
records the reply. Restarting and withdrawing must close this exact task
by key. Check for two distinct admissions, two tasks, one approval, one
final closure and no change to licence expiry. The test compares the owner
and Flow records, including the number of sends. Repeated close requests
must find the same result.

## Check a waiting child and a new supplier version

From the repository root set `FLOW_TEST_DATABASE_URL`,
`FLOW_TEST_SECOND_DATABASE_URL` and `FLOW_TEST_THIRD_DATABASE_URL` to
three distinct empty disposable PostgreSQL databases on numeric loopback.

```sh
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
  -p registry-flow --features postgres-test --test hosted_procedures \
  -- --test-threads=1 --nocapture
```

Compare the two service records. Both must show the same executable and
supplier digests. The assessment waits once and the library waits twice.
Each has one admission. On the third database a supplier change must
preserve the existing wait on the old version while new work uses the
updated timer. Cancelling during that timer must leave no parent successor,
even after the timer's deadline. See the [replay checks](../replay.md)
for queued starts, existing waits and pending sends across upgrades.

## Verify the fixed read with a controlled peer

Select an existing non-loopback private interface on the disposable test
machine. Set `FLOW_TEST_EXTERNAL_IP` to its numeric address and
`FLOW_TEST_DATABASE_URL` to a fresh loopback PostgreSQL database.
The tests bind their own listener on that interface and allow only that
address. Without the selected interface the transport checks do not run.

```sh
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
  -p registry-flow-host --test external -- --nocapture
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml \
  -p registry-flow-host --lib -- --ignored --exact \
  bootstrap::carry::installed_external_read_uses_the_approved_budget --nocapture
```

The installed [district hours](../procedures.md#check-opening-hours-through-a-fixed-read)
test compares the listener's request counts with durable dispatch
attempts. Expect one GET for each of the listed and unlisted districts,
two GETs for the unavailable district, and one terminal receipt per run.

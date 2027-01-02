# Registry Flow

Registry Flow checks process files and decision tables, packages the reviewed
sources, and runs a checked package against installed products in one office.
Its formats and APIs are experimental. A release must list the `flow` component
before you can use `rstack install flow`. The examples below use a source checkout.
For a separate host, [deploy a reviewed package](https://docs.registrystack.org/dev/operate/flow/#deploy-a-reviewed-package).

Start with the [permit tutorial](https://docs.registrystack.org/dev/start/flow/) to check both approval and refusal and fix a missing proof of approval.

## Check a project offline

With the installed CLI, start at [Configure a service offline](authoring.md).
To try Flow alone, run the [museum quote and catalogue examples](examples/standalone/README.md).
The quote uses local decisions. The catalogue reads ordered answers from
example files, so you can exercise a missing title and a delayed second
attempt without contacting a provider.

The [report schema](generated/authoring/report.v1alpha2.schema.json) includes
[starter output](examples/ctl-report/init.json) and
[repair diagnostics](examples/ctl-report/approval-source-v1alpha2.json).
The [target schema](generated/authoring/target.schema.json) describes the
operator snapshot for an offline comparison.

From the repository root, use the pinned Rust toolchain and Cargo lockfiles.
Choose an installation directory that you own. The installer links the commands
to this checkout's build output.

```sh
export FLOW_BIN="$HOME/.local/registry-flow/bin"
scripts/install-local.sh --only flow-checker --profile dev --install-dir "$FLOW_BIN"
export PATH="$FLOW_BIN:$PATH"
flow check products/flow/examples/quote --deny-warnings
flow test products/flow/examples/permit --format json
```

After installation you can copy the `flow` executable and a project directory
to a separate machine with a compatible system runtime. The checker uses the
provider exports in that directory. The permit examples simulate issuance,
refusal, a missing input and an unlisted value. They create no permit.

See the [checker guide](../../crates/registry-flow-core/README.md) for a
blank project, package verification and comparing changes.
To try a callable and a 14-day wait, follow
[Review and reuse a procedure](procedures.md).

## Trace a v1alpha2 project

Run these commands from the repository root. Keep the package outside
the project. Substitute any project in the table to compare its routes.

```sh
project=products/flow/examples/renewal-sites
flow check "$project"
flow test "$project" --trace --format json
flow review "$project"
flow build "$project" --output "$(mktemp -d)/package"
```

Read the example's `expect.calls` alongside its ordered `events`. A passing
refusal should show exactly where work stopped. To check an assertion,
change only `expect.end` in a disposable copy and repeat `flow test`.
These simulations contact no owners.

| Project from the repository root | What to compare |
| --- | --- |
| `products/flow/examples/lending-desk` | Two callers share a pinned procedure. Compare `collect` with `refer` and follow each nested wait. |
| `products/flow/examples/starts` | A page, another system, a date and an event each start one small flow. `flow check` names every start in one sentence. |
| `products/flow/examples/district-hours` | A [fixed GET](procedures.md#check-opening-hours-through-a-fixed-read) distinguishes a listing, an absent entry and an exhausted read. |
| `products/flow/examples/renewal-sites` | File and site checks run in parallel. Compare `revisit` with `exhausted` and `decline`. Only a matching approval can request renewal. |
| `crates/registry-flow-core/tests/fixtures/calendar-start` | Weekly and manual starts call one procedure. Preview slots with `flow inspect "$project" --from 2027-01-01T00:00:00Z`. An instant without an offset is invalid. |
| `crates/registry-flow-core/tests/script_task` | A bounded local Rhai file caps credited days at 31. Expecting 33 fails. Inline scripts and calls to owners from scripts are unsupported. |
| `products/flow/integration/direct_booking` | A named HTTP write maps a booking receipt or a taken slot. Recovery uses the original request key. |
| `products/flow/integration/http_requests/search` | A project-defined request maps `listed` or `not-checked`. The companion `submit` project maps a write. Both need separate operator approval for live HTTP. |

For a two-output DMN example, copy the shared fee table into the project.
Compare the matched rules for the parent, child and five list entries.
Omitting a level differs from supplying zero. Replacing zero with `null`
must fail. See the [stock editor exercise](integration/modeler/README.md)
for a layout edit and a rule change.

```sh
rules=crates/registry-flow-core/tests/fixtures/rules
fees="$(mktemp -d)/fees"
cp -R "$rules/calls" "$fees"
mkdir "$fees/decisions"
cp "$rules/levels.dmn" "$fees/decisions/"
flow test "$fees" --trace --format json
```

## Configure a service

Follow [Configure a question for an office](owner-exports.md) to start with
native register and office definitions, change the policy version, review
the exported operations and run the exact package through a local host.
Use the [activity guide](activities.md) to check inputs and interpret owner results.
For v1alpha2, check the [installation](generated/installation/installation.v1alpha2.schema.json)
against the exact export, settings, role and handler. A declared activity
alone enables no access. Compare the operator's snapshot with
`flow check "$project" --target "$SNAPSHOT"`. For instance, `renewal-sites`
can ask one file question and two site questions together. An
`offices.ask` grant with `maximumConcurrent: 2` is insufficient.

- The operator can disable local scripts with `allowLocalScripts: false`.
  Only the worker starts an enabled schedule. Give a caller a separate
  manual start.
- Casework decides on the exact findings. Only an explicit
  [formal return](activities.md#return-a-filing-for-correction) policy enables
  `changes-requested`. Notifications sends public corrections
  to the verified initiator. A corrected filing needs a signed link to its
  predecessor and a new decision.
- BReg authorizes each Proposal command. Compare the read-only
  [enquiry](integration/proposals.md) with the [reviewed address change](integration/proposal_address/README.md).
  The latter waits for BReg to confirm application before notifying the resident.
- Evidence checks use a pinned issuer, audience, purpose, filing and
  applicant. A verified false answer differs from `not-established`.
  Presentation, credential offer and status checks require their own
  installed operations. A missing status cannot establish that a credential is current.
- The Adapter supports `inspection.book` version 1 with a reviewed pack.
  The `problemEnvelope` of its profile must put the problem code into a member
  called `code`. Flow takes a refusal under another name for the page of a proxy
  and asks again.
  A JavaScript Function needs an immutable local Session gateway deployment
  pinned by service, handler and full bundle digest. Direct HTTP requires
  an enabled policy for the selected network, methods and limits.
  Project-defined HTTP returns proposed values.

The Proposal and Evidence provider checks below exercise accepted and
rejected exports only. They do not run a service project.

```sh
cargo test --locked -p registry-flow-core --test proposal --test evidence
```

## Run a local permit decision

Install the [integration prerequisites](integration/README.md), including
PostgreSQL 17 with PostGIS. Run as a regular user. Set `FLOW_PG_BIN` to the
directory containing the PostgreSQL 17 server tools. With that toolchain's
`pg_config` on your path, run these commands from the repository root.
On macOS, install the Xcode command line tools and Python 3. Keep the
`.flow-fips-*` links and Cargo build directories alongside this local build.
The installer and integration build prepare the executables for the system
loader. Re-run both commands if you rebuild directly with Cargo.

```sh
export FLOW_PG_BIN="$(pg_config --bindir)"
export FLOW_BIN="$HOME/.local/registry-flow/bin"
scripts/install-local.sh --only flow --profile dev --install-dir "$FLOW_BIN"
export PATH="$FLOW_BIN:$PATH"
products/flow/integration/build.sh
python3 -u products/flow/integration/hosted.py permits --flow-bin-dir "$FLOW_BIN" --bin-dir "${CARGO_TARGET_DIR:-$PWD/target}/debug"
```

The installer adds `flow-runtime` and `flow-host` alongside the `flow` checker.
The change to your command path lasts for this shell.

The launcher creates disposable databases and local identities. A clerk
submits each application to Base Registry. A service reads the submitted
revision. A separate Casework officer claims and decides the task. A worker
uses that decision to request conditional issuance. The launcher checks the
original decision identifiers and reads back the two permits through an
inspector profile. The other four submissions must produce no permits.
The services stop when the command finishes.

To try the same office through `rstack dev start`, run the launcher test
from the repository root after the integration build. This test configures
the example owners, staffs the queue and files one signed submission.
It also starts a quote twice with the same key and checks cleanup.

```sh
export FLOW_BIN_DIR="${CARGO_TARGET_DIR:-$PWD/target}/debug"
uv run --no-project --python 3.12 --with PyYAML==6.0.2 --with 'PyJWT[crypto]==2.15.1' \
  --with 'psycopg[binary]==3.3.11' python -m unittest discover -s products/flow/integration -p test_dev_run.py -v
```

The example places [the reviewed binding](integration/dev-permit.json) under
`bindings.flow.permit` in the service's `dev.yaml`. A second run changes the
project ID and register alias, then binds the resulting package digest under
`bindings.flow.district` using the same binaries. Each run creates its own
owner endpoints, signed hook and short-lived worker tokens.
When the example changes, compare `python3 products/flow/integration/dev_mapping.py "$FLOW_BIN_DIR"`
with [the reviewed settings](integration/dev-permit.json) before updating them.

Use the [hosted journeys](integration/README.md#hosted-journeys) to try
signed redelivery, [document issuance](integration/issuance.md) and timed permits.
Only the matching Casework result can confirm expiry.

## Exercise installed owners

Use the same disposable setup and binaries as above. For the grouped
renewal, compare reversed completion with changed membership. The latter
must block with `condition-refused` and leave the licence unchanged.
Use `--scenario revisit-amended` with the clock fixture to amend the filing
during the two-day delay. At the due time Casework refuses the original
revision. Expect three earlier answers, no new task, no decision and no write.
Use `--scenario owner-schema` to change a required Casework display field
while a decision is open. The office keeps the original review. Flow holds
the request without changing the licence. After restoring the reviewed office
package, a supervisor reconciles the original decision. Expect one renewal.
For a formal return, `--scenario first` ends after one correction notice
without changing the licence. `--scenario successor` follows the corrected
filing through a fresh approval. `--scenario exhausted` checks two notices,
escalation, refusal of a third return and one guarded licence update.
The upgrade keeps an earlier signed filing open across activation.

```sh
owners="${CARGO_TARGET_DIR:-$PWD/target}/debug"
journeys=products/flow/integration
python3 -B "$journeys/renewal_sites.py" --bin-dir "$owners" --flow-bin-dir "$FLOW_BIN" --scenario reverse
python3 -B "$journeys/renewal_sites.py" --bin-dir "$owners" --flow-bin-dir "$FLOW_BIN" --scenario changed
python3 -B "$journeys/formal_return.py" --bin-dir "$owners" --flow-bin-dir "$FLOW_BIN" \
  --postgres-bin-dir "$FLOW_PG_BIN" --scenario exhausted
python3 -B "$journeys/mixed_upgrade.py" --bin-dir "$owners" --flow-bin-dir "$FLOW_BIN"
```

To run another journey, substitute its file and append the indicated options
to `python3 -B "$journeys/FILE" --bin-dir "$owners" --flow-bin-dir "$FLOW_BIN"`.
Each launcher describes its prerequisites in `--help`.

| File | Additional setup or option | What to check |
| --- | --- | --- |
| [nested_runs.py](integration/nested_runs.py) | Use `--offline` for exports and packaging only | After restart the review keeps its original display despite reordered records. |
| [calendar_runs.py](integration/calendar_runs.py) | `--expiry-clock "$LIBFAKETIME"` with trusted libfaketime | An on-time slot starts once. A late slot is skipped. |
| [proposal_address.py](integration/proposal_address/README.md) | Run all three cases or select `--case automatic`, `--case manual` or `--case read-only` | One reviewed change and one delivered notice survive restart and signed replay. |
| [evidence_journey.py](integration/evidence_journey/README.md) | Prepare the Evidence binaries and test participant, then use `--case check` or `--case wallet` | Distinguish verified false, absence and an outage. Recover the original wallet receipt across restart. |
| [adapter_booking.py](integration/adapter_booking.py) | `--adapter-bin-dir "$ADAPTER_BIN"` | Compare a confirmed booking and an unavailable slot. |
| [http_requests.py](integration/http_requests.py) | Set `FLOW_TEST_EXTERNAL_IP` to an existing private, non-loopback IPv4 address on this test machine | Disabled [direct HTTP](activities.md#make-a-project-defined-http-request) fails planning. A lost manual write reply requires investigation and never triggers a replacement send. |
| [function_runs.py](integration/function_runs.py) | Prepare the Node 24 SDK and example dependencies | Compare a rounded amount with refusal of a changed bundle pin. |

## Operate a development host

If you installed only the checker, repeat the installer command with `--only flow` as shown in the [local permit exercise](#run-a-local-permit-decision).
`flow-runtime` serves standalone decisions. Use `flow-host` when a checked
project needs product operations or a signed event source. Keep credentials
and service endpoints in a trusted installation outside the project.
Start with the [runtime guide](../../crates/registry-flow/README.md),
the [v1alpha2 installation schema](generated/installation/installation.v1alpha2.schema.json)
and the [disposable host example](integration/hosted.py).

### Carry signed filings across an upgrade

Before replacing an earlier preview, [check for breaking changes](CHANGELOG.md#unreleased).
If the new host cannot load the prior package or reproduce its bindings,
pause new admissions, finish open runs and reconcile outstanding deliveries
on the active version. Keep its workers running until that work is complete.
Verify the rebuilt package and the updated installation separately, then
follow the [upgrade procedure](../../crates/registry-flow/README.md#upgrading-an-installation).
Stop all writers and prevent restarts before running migrations.

Pause admissions and close all writer sessions before backing up both
schemas together. Retain the original packages, provider exports,
signed event bindings, runtime files and audit
keys. Never run two writable copies of a restored ledger.

Use absolute paths. In this example `current` and `prior` point to the
candidate and earlier configuration directories. For each earlier runtime
needed by `inventory.open`, put its `--prior-installation` **before** the
subcommand and its `--prior` **after** it. Repeat both lists in the same
order on `plan`, `apply` and every `serve`. The earlier installation is
needed when the new one cannot reproduce the original binding.

```sh
flow-host --posture development --installation "$current/installation.yaml" \
  --runtime "$current/runtime.yaml" migrate &&
flow-host --posture development --installation "$current/installation.yaml" \
  --runtime "$current/runtime.yaml" --prior-installation "$prior/installation.yaml" \
  plan --prior "$prior/runtime.yaml"
```

Check the ledger, active predecessor, package digest, binding revision,
`priorBindingRevisions` and retention periods. Resolve `inventory.incompatible`
before activation. Check each [proposed hold](replay.md#review-and-recover-held-runs)
in `inventory.blocked`. Old exports cannot restore a revoked grant. If a
binding is unavailable, recover the exact authorized configuration and
obtain a new plan. Get independent approval of the plan digest before
applying it and starting the worker.

```sh
flow-host --posture development --installation "$current/installation.yaml" \
  --runtime "$current/runtime.yaml" --prior-installation "$prior/installation.yaml" \
  apply --prior "$prior/runtime.yaml" --approved-plan "$APPROVED_PLAN" --operator "$OPERATOR" &&
flow-host --posture development --installation "$current/installation.yaml" \
  --runtime "$current/runtime.yaml" --prior-installation "$prior/installation.yaml" \
  serve --prior "$prior/runtime.yaml"
```

Verify the original admissions and owner receipts before resuming intake.
A repeated signed delivery must resolve to the same run. If a message has no confirmed result, keep its original connection available
and check the request with Notifications before closing the run.

### Start a process on an installed host

For a project with a machine caller, use the installed client with that role
and start permission. For the quote example, set `FLOW_TOKEN` to the client's
access token. Use the same key and JSON input when retrying the request.

```sh
printf '%s\n' '{"level":3}' | flow-host --posture development \
  --installation "$current/installation.yaml" --runtime "$current/runtime.yaml" \
  call --token-ref secret:env/FLOW_TOKEN start quote --key estimate-1
```

Copy `run` from the reply into `RUN_ID` for the status command below.
The caller needs `read-own` to see its run. For a service on your computer,
[`rstack dev flow`](https://docs.registrystack.org/dev/configure/run-a-project-with-rstack-dev/#run-a-procedure-with-flow)
prepares the development host and caller for you.

### Investigate uncertainty and stop work

Use the admitted run ID and an authorized token reference. With `read-all`,
inspect [individual requests](procedures.md#inspect-external-work) by opaque
correlation key, `nextAction` and `cutoff`.

```sh
flow-host --posture development --installation "$current/installation.yaml" \
  --runtime "$current/runtime.yaml" call --token-ref secret:env/FLOW_TOKEN status "$RUN_ID"
```

- For `unknown`, preserve the original request and key. A timeout proves
  neither failure nor expiry. Check with the owner and leave unresolved
  work blocked. A manual HTTP write gets one attempt. For `operator-restore`,
  restore the exact deployment and check current permissions first. Use
  `reconcile` only when authorized.
- Request a stop with `withdraw` or `cancel` as permitted. Use the same
  command prefix above with `command "$RUN_ID"` in place of `status "$RUN_ID"`.
  Supply JSON on standard input with a fresh `commandId` UUID, the observed
  `expectedRevision`, `action` and a `reasonCode` such as `requested`.
  A check of an owner without news does not refuse the command.
  `409 flow.run.changed` means that something has happened since: read the
  status again, then decide. In v1alpha2, `mayHaveArrived` in the answer counts
  the requests that have left and are still open, also those that left after
  you read the status. With `read-all` it names their steps. The status itself
  never has this field.
- If a v1alpha2 run changes faster than you can decide, add
  `"evenIfChanged": true` to the `cancel` or `withdraw`. It then counts whatever
  has happened since `expectedRevision`, and `changedSince` in the answer says
  what, in full only with `read-all`. `409 flow.run.end-reached` means that the
  run has reached its end, so the stop comes too late.
- After a lost reply, use the same identity, content and ID. The answer, with
  its counts, is the one from when the command was accepted. Check status
  again for the terminal receipt.
- In v1alpha2, `suppressed` means no dispatch. An `abandoned` read may have
  disclosed inputs. A read ending `not-checked` supplies no finding.
  For other work already sent, wait for owner evidence (`prevented`,
  `closed` or `committed`). Check the actual outcome even for `committed`.
  Stopping cannot reverse an effect or recall data.

### Close an unverified write

Use `close-unverified` only when nobody but a person can end a v1alpha2 step
whose request may have left. The status then names it as the next action, and
`actionFrom` says from when it is accepted:

- An `http-request` or `call-external` write configured with
  `method: reconcile`, `protection: none`, `settlement: manual` and
  `maximumAttempts: 1`, after the recovery cutoff.
- Any other write after a cancel, when its owner did not settle the key within
  the recovery window.
- A step with the reason `evidence-conflict`. Flow keeps both answers beside
  the report until the run is erased.

It never says that nothing was sent, frees no key and sends nothing. An upgrade
hold must be resolved first.

Use a service token with `read-all` to inspect the run. The officer needs
run visibility and `reconcile` permission. If the operation grant names a
`reconciliationRole`, the officer needs exactly that role in both the original
and current installations.
In the HTTP exercise the role is `flow-operator`. The dispatch role alone
cannot close the request. Use the officer's token for the command below.

Record the investigation separately. Set `EVIDENCE_DIGEST` to `sha256:`
followed by the 64 lowercase hexadecimal digits of its SHA-256 digest.
Copy the opaque key from `occurrences.details` into `OCCURRENCE` and the
current run revision into `REVISION`. Choose a fresh UUID for `COMMAND_ID`.
The host reads the action and report as JSON on standard input.

```sh
flow-host --posture development --installation "$current/installation.yaml" \
  --runtime "$current/runtime.yaml" call --token-ref secret:env/FLOW_TOKEN command "$RUN_ID" <<EOF
{
  "commandId": "$COMMAND_ID",
  "expectedRevision": $REVISION,
  "action": "close-unverified",
  "reasonCode": "incident",
  "report": {
    "occurrence": "$OCCURRENCE",
    "evidenceDigest": "$EVIDENCE_DIGEST",
    "reportedDisposition": "unknown"
  }
}
EOF
```

The officer can report `unknown`, `committed` or `not-committed`. All three
record an `unverified` disposition and initiate a stop. The report supplies
no owner receipt or business result. After an uncertain command reply,
repeat the identical command as the same caller. On `409 flow.run.changed`,
read status again and verify the same unresolved occurrence
before issuing a new command. Wait for other outstanding work to settle.
The HTTP exercise ends with state `cancelled` and outcome `closed-unverified`.

## Check the build

The runtime has its own Cargo workspace and lockfile. To check both dependency
graphs and the installed host, run

```sh
python3 products/flow/scripts/check_dependency_direction.py
cargo test --locked -p registry-flow-core -p registry-flowctl --all-features
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml --workspace \
  --features registry-flow/schema,registry-flow-host/schema
```

Some database tests need a separate disposable PostgreSQL instance. See
the runtime guide for the test variables and the integration guide for
checks that launch their own services.

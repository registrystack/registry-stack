# Rehearse the product names on a stopped copy

Use v0.62.0 as the numbered predecessor for the v0.63.0 candidate. Keep the
verified predecessor executables, installers, release manifest, checksum list,
signature bundle, active packages and audit files together. An immutable nightly
can have a different roster even when its base version matches. Read its
`nightly.json` before selecting the installer.

| Previous component | Candidate component | Executables | Installer prefix | Image |
|---|---|---|---|---|
| `scheduling` | `booking` | `booking`, `bookingctl` | `BOOKING` | `booking` |
| `render` | `document-generation` | `registry-document-generation` | `REGISTRY_DOCUMENT_GENERATION` | `registry-document-generation` |
| `messaging` | `notifications` | `notifications`, `notificationsctl` | `NOTIFICATIONS` | `notifications` |

Use the prefix with `_VERSION`, `_ASSET_DIR` and `_INSTALL_DIR`. Install in
separate directories. Run `rstack components list` and `rstack doctor` against
each generation. Check every runtime and operator tool with `--version`.
Stop if a candidate tool or image belongs to a different release. Retain
the old generation and the original image digests for recovery.

## Prove the state transition

Run the focused rehearsal on Linux amd64 with a Docker daemon, GitHub CLI,
cosign, OpenSSL, Python and PyYAML. Use a fresh absolute directory on a
trusted filesystem. The harness creates its own synthetic credentials,
loopback SMS provider and disposable PostgreSQL instance. Keep the working
directory private. Only the summary JSON is intended for review.

```sh
cargo build --locked -p registry-booking -p registry-bookingctl \
  -p registry-notifications -p registry-notificationsctl
scratch="$(mktemp -d)"
python3 release/scripts/rehearse-upgrade.py --from-tag v0.62.0 \
  --platform linux-amd64 --product booking --product notifications \
  --to-bin-dir "$PWD/target/debug" --work-dir "$scratch/run" \
  --report "$scratch/report.json"
jq -e '
  .fromProvenance == "cosign and SHA256SUMS verified" and
  .legs == {"booking":"passed", "notifications":"passed"} and
  .booking.unsafePlanRefused and .booking.secondPlanClean and .booking.lastPlaceProtected and
  .booking.liveHoldsRetained == 1 and .booking.holdConfirmations == 1 and
  .booking.appointmentsRetained == 1 and
  .booking.restoredTables == .booking.tables and
  .notifications.queuedRetained == 2 and .notifications.uncertainSettled == 1 and
  .notifications.providerRequests == 2 and .notifications.callbacksReplayed == 1 and
  .notifications.rowLosses == 0 and .notifications.viewDifferences == 0 and
  .notifications.rollbackVerified
' "$scratch/report.json"
```

The full release gate also exercises BReg, Casework and Evidence. An override
of the predecessor directory skips authentication. A focused run with local
binaries cannot establish release provenance.

## Prepare an installation copy

1. Pause ingress, dispatch, hooks, reminders, recurring jobs and every writer.
   Record the last accepted operation, outbox offsets, counts by table and
   state, unresolved attempts, active package digests and activation history.
   Record each live hold's absolute expiry. A backup cannot pause its clock.
2. Snapshot databases, packages, operator files, secrets, trust anchors and
   both audit streams. Restore into isolated databases with the original
   role separation. Disable outbound connections to real providers. Check
   every count and active digest before applying anything. Stop if a table,
   package, key, subject binding or retained destination is missing.
3. Convert only the authored copies. Preserve database identities, user
   project IDs, credential references, provider IDs, URLs and the bytes of
   signed packages, receipts and previously applied migrations. Check for
   conflicts with existing `booking`, `notifications` and `document-generation`
   register names before generating clients. Refuse ambiguous names.
4. Update identity issuers, Session grants, subscribers, clients and service
   bindings before switching producers. Keep the original resource audiences
   and subjects. Reissue short-lived tokens and grants when the scope or
   product bound changes. Test the narrow replacement permissions and a
   denied call before restoring traffic. Preserve the keys that verify
   in-flight callbacks and historical signatures.

## Upgrade a managed installation

Run this check separately from the database rehearsal. Use a disposable
v0.62.0 installation with `manifest` as an unaffected component. Save the
installation root, public link and selected generation together before
changing anything. Keep the state snapshots above separate. Use the same
installation root and bin directory on every command.

[Verify both releases](../VERIFY.md) independently. The v0.62.0 launcher
checks only checksums. Work in the verified v0.63.0 asset directory with
the launcher, release manifest, checksums, signature bundle and binaries
for all retained and replacement components. Stop if any are missing.

1. Run `rstack --version`, `rstack components list` and `rstack --format json doctor`.
   Record the installed components and the `generation` field. Run
   `rstack --asset-dir "$PWD" update --dry-run --release v0.63.0`.
   With a retired name installed, expect `unknown component` naming one
   of the three previous names in the table. Check that the generation
   and installed list are unchanged. Investigate any other refusal,
   including Coordinator dependencies, separately.
2. Use the **v0.62.0 launcher**. In this example all three names are
   installed. Omit absent names and their replacements. Never use
   `uninstall --all` or `rstack cleanup` during this rehearsal.

   ```sh
   rstack uninstall scheduling messaging render
   rstack components list
   rstack doctor
   rstack --asset-dir "$PWD" update --dry-run --release v0.63.0
   ```

   Require a healthy v0.62.0 installation with `manifest` and every other
   unaffected component still installed. Check that the plan targets
   v0.63.0, preserves those components and leaves the generation unchanged.
3. After reviewing the plan, switch the tools. Confirm that `rstack --version`
   reports 0.63.0 before installing the replacements.

   ```sh
   rstack --asset-dir "$PWD" update --release v0.63.0
   rstack --version
   ```

   The old launcher does not save the publisher bundle. Keep the verified
   bundle in the asset directory for the new launcher's first install.

   ```sh
   rstack --asset-dir "$PWD" install booking notifications document-generation
   rstack components list
   rstack doctor
   rstack --asset-dir "$PWD" update --dry-run --release v0.63.0
   ```

   Require `Publisher: checked`, version 0.63.0 for every selected component
   including `manifest`, and zero bytes to download on the second plan.
   An unsigned local build cannot complete this check. Stop on a publisher
   refusal and keep the new writers offline.

For a tooling rollback, stop the new tools and restore the saved installation
and public link together at their original paths. Check the original
generation, component list and `rstack doctor` before use. Do not downgrade
in place. This restores no database, package or audit state. Follow
[recovery and restart](#recovery-and-restart) before allowing any writes.

## Convert authored files

Use each tool's new starter as the format reference. The
[release warnings](product-name-warnings.yaml) show exact envelope changes.
For example, copy the old policy into a separate project as `booking.yaml`.
Keep `project.id`, service IDs, locations, offerings, hours, exceptions and
policy revision unchanged. Replace the project header with
`id.registrystack.org/formats/booking/project/v1alpha1` and `BookingProject`.
For `records.yaml`, use `id.registrystack.org/formats/booking/records/v1alpha1`
and `BookingRecords`. The two runtime file headers change as follows.

| Before | After | New kind |
|---|---|---|
| `id.registrystack.org/formats/scheduling/runtime/v1alpha1` | `id.registrystack.org/formats/booking/runtime/v1alpha1` | `BookingRuntimeConfig` |
| `id.registrystack.org/formats/messaging/runtime/v1alpha1` | `id.registrystack.org/formats/notifications/runtime/v1alpha1` | `NotificationsRuntimeConfig` |

Update fixed service keys to `booking`, `notifications` and `documentGeneration`.
Use `externalBooking` for the external binding. In the new Notifications
project, replace the owned `messaging:send` and `messaging:operate` permissions
with `notifications:send` and `notifications:operate`. Keep the retained package
unchanged for the initial upgrade. Preserve verified historical events, ledger
table names, provider references and audit paths. Check each old subscription
can finish outstanding deliveries before removing it.

## Verify each product

For file audit, check the operator stream after each write. With `audit.path`
set to `audit.ndjson`, expect these files in the respective service directories.
Read the `schema` on each entry. Keep earlier entries and sealed segments
intact. Stop if an operator starts a second stream under the new command name.

| Command | Operator file | Previous schema | New schema |
|---|---|---|---|
| `bookingctl apply` | `audit.schedulingctl.ndjson` | `scheduling-activation-audit/v1` | `booking-activation-audit/v1` |
| `bookingctl records apply` | `audit.schedulingctl.ndjson` | `registry-scheduling-audit/v1` | `registry-booking-audit/v1` |
| `notificationsctl` writes | `audit.messagingctl.ndjson` | `registry-messaging-audit/v1` | `registry-notifications-audit/v1` |

**Booking.** Use the copied project to build the successor. Set the package
root and expected digest in the copied runtime file. The original activation
must still be the predecessor. A deliberate wrong digest on a disposable copy
must fail before migration. Correct that digest, check the database identity,
policy digest and resource impacts, and stop on any unexplained refusal.

```sh
bookingctl check "$PWD/project"
bookingctl test "$PWD/project"
bookingctl --format json package "$PWD/project" --output "$PWD/successor" --revision upgrade-rehearsal
bookingctl --format json plan --runtime-config "$PWD/runtime.yaml"
```

After reviewing the plan, run `bookingctl apply --runtime-config "$PWD/runtime.yaml"`
and `bookingctl records apply --runtime-config "$PWD/runtime.yaml" "$PWD/project/records.yaml"`.
Recheck status and plan. Expect no pending changes and no extra activation
on repeat. An explicit package-already-active refusal is safe only if the
digest, history and counts still match. Read `GET /v1/booking` and compare
`projectId` to the predecessor's `schedulingId`. Replay a retained hold
with its original key. On the copy, try to take the last held place as
another caller. Require a `409` with `capacity.exhausted` and then confirm
as the original caller. A repeated confirmation
must return the same appointment ID. Compare availability before confirmation.

**Document Generation.** Preserve the authored project ID and template data.
Rename `render.yaml` to `document-generation.yaml` and declare
`DocumentGenerationProject` under
`id.registrystack.org/formats/document-generation/project/v1alpha1`.
For the letter starter, use the following fixed input on the converted copy.

```sh
registry-document-generation check --bundle "$PWD/project"
registry-document-generation package --bundle "$PWD/project" --output "$PWD/successor"
registry-document-generation compile --bundle "$PWD/successor" --type letter \
  --data "$PWD/project/fixtures/data.json" --issued-at 2026-01-01T00:00:00Z \
  --output "$PWD/letter.pdf"
sha256sum "$PWD/letter.pdf"
```

Compare the PDF against the same inputs on the predecessor. Verify seals and
audit history with the original verification keys. Keep the HTTP render and
seal routes. Restart the serving process with the reviewed runtime and package.

**Notifications.** Run `notificationsctl check --package "$PWD/package"` on the
old package and `notificationsctl check --runtime-config "$PWD/runtime.yaml"`
on the new runtime. Run `notificationsctl --format json plan --runtime-config "$PWD/runtime.yaml"`.
Apply only reviewed pending schema changes over the same active digest.
Repeat the plan and compare `notificationsctl --format json status --runtime-config "$PWD/runtime.yaml"`
with the predecessor. Preserve each queue entry and idempotency receipt.

The loopback test records an accepted request with a lost acknowledgement
and a second request with a provider reference. For a real unknown outcome,
query the provider using the original request identity. Keep dispatch paused
when the outcome is unresolved. With evidence of acceptance, preview
`notificationsctl messages settle --runtime-config "$PWD/runtime.yaml" --outcome sent "$message_id"`.
Review the result before repeating with `--apply`. Keep the provider evidence.
A delivery callback needs the matching provider reference. Replay a verified
callback on the isolated copy and check the message remains delivered. Check
the provider count and every original receipt again before reopening dispatch.

## Recovery and restart

The final simple rollback point is **before the first candidate write or
external delivery**. On a failed check, keep traffic stopped, discard only
the failed rehearsal copy, and reopen the untouched predecessor with its own
runtime files, packages, audit and credentials. Verify the counts, digests,
hold expiry and uncertain queue again. Fix the failing input and restore a
fresh copy before retrying. Never start the predecessor against a migrated
ledger. Once a new writer has accepted work, preserve both snapshots, account
for every intervening write and provider result, and reconcile forward before
resuming delivery. Rewinding an external send can duplicate it.

After approval, repeat the verified sequence against a fresh stopped snapshot.
Start the reviewed runtimes and consumers first with traffic blocked. Verify
readiness, grants, queues, audit continuity and callbacks. Resume producers
and dispatch last. Keep signed records and historical verification material
for the full retention period.

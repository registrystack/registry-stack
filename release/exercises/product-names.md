# Check the product names on a fresh installation

Install v0.63.0 from scratch in separate directories. Do not run
`rstack update` from v0.62.0. Use new databases, separate audit directories,
synthetic records and local provider test doubles. Keep existing work,
including holds, appointments, outstanding sends and receipts, on the
original installation. Never restore its database into this exercise.

| Previous component | Candidate component | Executables | Installer prefix | Runtime selector |
|---|---|---|---|---|
| `scheduling` | `booking` | `booking`, `bookingctl` | `BOOKING` | `booking` |
| `render` | `document-generation` | `registry-document-generation` | `REGISTRY_DOCUMENT_GENERATION` | `registry-document-generation` |
| `messaging` | `notifications` | `notifications`, `notificationsctl` | `NOTIFICATIONS` | `notifications` |

The selectors belong to `registry-service-runtime`. Run the operator commands
in `registry-service-tools`. None of the three has a separate v0.63.0 image.

Use the prefix with `_VERSION`, `_ASSET_DIR` and `_INSTALL_DIR`. Install in
separate directories. Check each runtime and operator tool with `--version`
against the verified release manifest. Stop if a candidate tool or image
belongs to a different release. Avoid nightly builds, whose roster may differ.

## Check a new managed installation

[Verify the candidate files](../VERIFY.md) before running the installer on
a clean host. Install the selected components from the verified directory.
Confirm that `rstack --version` reports 0.63.0 and that `rstack components list`
shows exactly those components. Require `Publisher: checked` from `rstack doctor`.
An unsigned local build cannot complete this check. On failure, leave the
new writers offline and retain the original installation unchanged.

## Convert authored files

Use the starter for each tool as the format reference. The
[release warnings](product-name-warnings.yaml) show the envelope changes.
Copy only editable project files. Use fresh runtime examples and configure
the new database identities, credentials, permissions and destinations.
Check that the test callers have access only to the intended service.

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
with `notifications:send` and `notifications:operate`. Update the issuer grants and issue new tokens.
Keep historical verification keys with the original archive.

## Verify each product

For file audit, check the operator stream after each write. With `audit.path`
set to `audit.ndjson`, expect these files beside the service file. Read the
`schema` on each entry. Stop if an operator starts a stream under the new
command name. Archive each service file with its operator file and sealed segments.

| Command | Operator file | Schema |
|---|---|---|
| `bookingctl apply` | `audit.schedulingctl.ndjson` | `booking-activation-audit/v1` |
| `bookingctl records apply` | `audit.schedulingctl.ndjson` | `registry-booking-audit/v1` |
| `notificationsctl` writes | `audit.messagingctl.ndjson` | `registry-notifications-audit/v1` |

**Booking.** Follow the [Booking installation steps](../../products/booking/README.md#deploy-with-a-postgresql-server-you-operate).
Check and test the project, build a package in a new directory and set
`package.root` and the digest pin in the runtime file. Review the initial plan.
Stop if you find an existing activation or a different database identity.

```sh
bookingctl check "$PWD/project"
bookingctl test "$PWD/project"
bookingctl package "$PWD/project" --output "$PWD/package"
bookingctl --format json plan --runtime-config "$PWD/runtime.yaml"
```

After reviewing the plan, apply it and load the synthetic supply records.
Recheck status and plan. Expect no pending changes. Read `GET /v1/booking`
and check `projectId` against the authored project. Hold the last place.
Require a second caller to receive `409` with `capacity.exhausted`, then
confirm as the original caller. Repeat the confirmation with the same
idempotency key and check that it returns the same appointment ID.

**Document Generation.** Preserve the authored project ID and template data.
Rename `render.yaml` to `document-generation.yaml` and declare
`DocumentGenerationProject` under
`id.registrystack.org/formats/document-generation/project/v1alpha1`.
For the letter starter, use the following fixed input on the converted copy.

```sh
registry-document-generation check --bundle "$PWD/project"
registry-document-generation package --bundle "$PWD/project" --output "$PWD/package"
registry-document-generation compile --bundle "$PWD/package" --type letter \
  --data "$PWD/project/fixtures/data.json" --issued-at 2026-01-01T00:00:00Z \
  --output "$PWD/letter.pdf"
sha256sum "$PWD/letter.pdf"
```

Repeat with the same package, binary, fonts, data and issue time. Compare
the unsigned PDF digests. Verify a sealed document separately with the
configured test trust anchors.

**Notifications.** Follow [Reuse an authored project](../../products/notifications/README.md#reuse-an-authored-project).
Verify the package and the runtime, then compare the plan with the intended
database and digest. Require an initial activation. After applying it, check
the active digest, database identity and grants with `notificationsctl status`.
Send a message to the local test provider. Repeat the request with its original
idempotency key. Expect the same receipt and only one provider request.
Submit a verified callback twice and check the message stays delivered.

## Record the result

Record the versions, checks, counts and outcomes without credentials or
message contents. Stop on any unexpected result. Keep the failed exercise
isolated and investigate before repeating with fresh data. Never replay a
real request or provider callback in the test installation.

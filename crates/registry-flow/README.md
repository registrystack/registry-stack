# Registry Flow runtime

The service runs a verified Registry Flow package with an embedded Duroxide worker. Use one database for one institution and project. The runtime has its own Cargo workspace and lockfile. SQLx and the root workspace currently link incompatible versions of the optional SQLite driver.

## Run a standalone project

Use the native authoring CLI to check and build the quote project. From the repository root, run

```sh
cargo run --locked -p registry-flowctl -- check products/flow/examples/quote --format json
cargo run --locked -p registry-flowctl -- build products/flow/examples/quote --output "$FLOW_PACKAGE_PATH"
cargo build --locked --manifest-path crates/registry-flow/Cargo.toml --bin flow-runtime
```

Have the operator independently approve the package digest. Provide an absolute path to the [example runtime file](../../products/flow/examples/runtime/runtime.yaml) and set its referenced environment variables. The service file uses the standard RStack service role format. The example grants the counter machine role access to the quote project and gives the supervisor a separate operator role. Each client also needs the scopes named in the runtime document.

```yaml
apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  counter-intake:
    actorKind: service
    accessProfiles: {flow: [intake]}
  flow-operator:
    actorKind: service
    accessProfiles: {flow: [operations]}
```

Keep the audit key private and stable. The runtime uses it to protect identifiers. Supply a static public JWKS under `authentication.jwksSource` and the exact token issuer URL under `authentication.issuer`. The local development listener and single-role deployment require explicit development posture. For verified PostgreSQL TLS, choose `verified-tls` and provide an optional `caBundleRef` pointing to a PEM root document. The single role must own both schemas.

```sh
flow-runtime --posture development --runtime "$FLOW_RUNTIME" migrate
flow-runtime --posture development --runtime "$FLOW_RUNTIME" plan
flow-runtime --posture development --runtime "$FLOW_RUNTIME" apply --approved-plan "$APPROVED_PLAN" --operator "$OPERATOR"
flow-runtime --posture development --runtime "$FLOW_RUNTIME" serve
```

Inspect the plan's ledger identity, project version, package digest, deployment bindings, active predecessor and `inventory.open` before approving its digest. Open runs retain their original bindings. If the old policy may no longer issue, stop and settle those runs with their owners before approving a replacement. Incompatible executions block activation.

The operator plan lists each exclusive action, its owner and its business key. A ledger reserves each provider action and destination action for one process. The activation transaction retires its predecessor and preserves its original admission scope across trigger and connection renames. The ledger cannot arbitrate another database. Enable a second deployment only where the target owner also enforces exclusive issuance and durable business uniqueness across all callers.

Use `serve --prior /absolute/path/to/previous-runtime.yaml` for each still-needed standalone deployment. Keep the corresponding approved artifact and role definitions intact. The standalone host accepts processes with zero external operations. A product host supplies maintained owner clients, authenticated installation facts, event sources and pinned bindings through `registry_flow::runtime::Providers` and calls `registry_flow::cli::run_with_provider`. A host which initializes adapters from `Runtime::service_roles` and `InstalledPlan::checked` can call `registry_flow::cli::run_loaded` with that same runtime.

For a signed record or proposal delivery, `HookField::Revision` selects the resource's actual version from `recordRevision` or `proposalRevision`. A proposal must match the installed action, exact proposal reference and data revision. The worker retains the verified source and subject in the private ledger. An authenticated document start uses the original token issuer and subject and opaque recipient and contact references. Only the authorized contact resolver turns those references into an address. Neither receipt lookup nor a retry may select a new recipient.

For the signed BReg `application_submitted` version 1 contract, the protected producer also carries `VerifiedEvent::predecessor`. Explicit null in `data.values["replaces-revision"]` means `FirstSubmission`. A positive integer below the signed record revision means `Revision`. Missing proof, legacy receipts and other contracts yield `Absent`. A host requiring the predecessor must refuse to proceed on `Absent` and check consistency with any available owner read. This evidence grants no authority and adds no field to the process input.

## Call the service

Give the client a short-lived access token through an enabled secret provider. Use the same identity and key for a retry of the same input. A successful admission returns a durable receipt and a status link. Only a terminal receipt confirms the process ended.

```sh
printf '%s' '{"level":3}' | flow-runtime --posture development --runtime "$FLOW_RUNTIME" call --token-ref secret:env/FLOW_TOKEN start quote --key "$REQUEST_KEY"
flow-runtime --posture development --runtime "$FLOW_RUNTIME" call --token-ref secret:env/FLOW_TOKEN status "$RUN_ID"
```

The `lookup` and `command RUN_ID` commands read their typed JSON document from standard input. A command requires the observed revision, command UUID, action and reason code. Choose `reconcile` after inspecting an interrupted execution. The worker fences its former generation, looks up unresolved reservations and uses the original checked plan to continue. Keep the item blocked if recovery cannot establish the required evidence.

For an exhausted notification, `cancel` requires a blocked item or a retired definition. After one last authorized receipt lookup, a still-uncertain delivery retains the reason `delivery-unknown` and its original operation identity. Use `reconcile` on that cancelled run with fresh operator authority. An authenticated receipt changes the reason to `delivery-accounted`. The original cancellation receipt remains and no new send occurs. This exception applies only to notifications.

### Delivery after document access ended

A verified delivery can arrive after the document grant has expired or been revoked. With `read-all`, the CLI and HTTP status show `delivered-access-inactive` and `operator-review-access`. The message reached its destination. The receipt gives no evidence that anyone opened the document. The run stays blocked. Check the original grant with the document owner and arrange any remedy through a separate authorised decision. Reconciliation cannot restore access or resend the notice. An authorised cancellation preserves the delivery fact. A receipt found after cancellation leaves the cancellation in place.

The adapter returns `Observation::DeliveredAccessInactive` only after checking terminal delivery for the original notification and inactive access for its exact grant. Keep the non-empty receipt in protected evidence. A failed access check alone still reports a denial.

## Retention

The operator plan includes the four retention periods and the policy for admission keys. Each period must cover at least 60 seconds and the longest installed recovery window. Activation records these settings. Changing them requires a new approval. A host opening a database directly through `Database::local` or `Database::verified` must call `with_retention` before activation and startup. The runtime configuration does this automatically.

Run `migrate`, `plan` and `apply` before serving an installation upgraded from schema version 3. Records without a previously approved retention policy remain intact. A new policy never applies retroactively.

The recovery sweep removes terminal payloads, references and provider history in bounded batches. The periods start at the later of termination and the last recorded check. A notification with reason `delivery-unknown` remains recoverable until owner reconciliation. The sweep never forces deletion of a running execution. The ledger keeps opaque deduplication keys, request digests and receipts indefinitely. An expired output is no longer available. Replaying its admission returns the original receipt.

Only exported audit intents are eligible for expiry. Configure the audit destination and backup system to retain their files for the approved periods. They are outside the database sweep.

## Backup and recovery

Stop incoming work and fence all writers before a consistent snapshot of both PostgreSQL schemas. Retain the matching packages, approved bindings, role versions and audit keys. Restore both schemas in a single transaction to an empty database. Verify the ledger identity and compatible histories with `plan` before restarting. Never run two writable restored copies. A snapshot older than acknowledged commands or product effects requires separate recovery of the missing interval from retained evidence before enabling any dispatch.

## Contract and test checks

Regenerate and compare the two contracts from the repository root.

```sh
cargo run --locked --manifest-path crates/registry-flow/Cargo.toml --features schema --example flow-contracts -- --output products/flow/generated
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml --features schema
```

For each integration test, set `FLOW_TEST_DATABASE_URL` to a separate fresh disposable PostgreSQL database on numeric loopback. The fault test intentionally damages an isolated engine history and observes the provider's terminal failure. Use no other database. To exercise TLS and restore in the HTTP test, also set `FLOW_TEST_CA` and `FLOW_TEST_RESTORE_URL` to the CA file and another empty database respectively. For local capacity measurements enable `FLOW_TEST_PILOT=1` on the recovery test. Set `FLOW_TEST_RETENTION=1` on the notification test to exercise two real 60-second retention periods.

```sh
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml --features postgres-test --test postgres_recovery -- --nocapture
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml --features postgres-test --test http_runtime
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml --features postgres-test --test notification
```

## Security invariants

| Boundary | Invariant | Verification |
| --- | --- | --- |
| Admission | A signed source or scoped machine identity supplies an exact typed input. Repeated keys cannot bind different content. | Signed event, HTTP refusal and duplicate admission tests |
| Activation | The package digest, role assignments, current ledger and original deployment bindings are pinned. A missing prior plan prevents startup. | Native permit, office and upgrade tests |
| Dispatch | The runtime records the exact protected preparation and operation identity under the same lock as withdrawal before any remote mutation. | Reservation race and response loss tests |
| Human decisions | Only the owner proves completion or expiry. An office answer conveys no approval authority. | Bound acceptance and strict deadline tests |
| Disclosure | Callers require a separate result permission. Provider history and audit logs exclude business payloads and credentials. | Restricted HTTP status, audit and history inspection |
| Recovery | A failed execution cannot authorize more dispatches. Recovery uses the same run and identities. | Provider poison, overdue wait and snapshot tests |

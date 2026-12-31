# Registry Flow runtime

The service runs a verified Registry Flow package with an embedded Duroxide worker. Use one database for one institution and project. The runtime has its own Cargo workspace and lockfile. SQLx and the root workspace currently link incompatible versions of the optional SQLite driver.

When several connections are installed, each can use one of the two workers at a time, including the check before a call. A busy connection costs no attempt. Another ready step can use its own connection.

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

For each earlier deployment needed by a run in `inventory.open`, repeat `--prior /absolute/path/to/previous-runtime.yaml` on `plan`, `apply` and `serve`. This list includes cancelled runs with reason `delivery-unknown`. They still need the original binding to look up a late receipt. Keep each prior until its open runs finish and its unknown deliveries are reconciled. Keep the approved artifacts, runtime files, service roles and installation inputs available. Check `priorBindingRevisions` before approving. The digest covers these revisions.

The installed host rebuilds prior plans against the proposed installation and checks current grants. A changed destination or event projection can prevent an exact match. If `inventory.incompatible` lists runs or a prior cannot load, keep the current version active. Use the original verified inputs where still authorized, or pause admissions, finish open runs and reconcile unknown deliveries on the active version. Then plan again and obtain a fresh approval. Apply waits for in-flight admissions and holds new admissions while it checks every required deployment again. If a late admission blocks activation, inspect a fresh plan before retrying.

The binding revision identifies an installation. An identical copy of the package or the service file in another folder keeps it: `package.root` and `service` are not part of it, but the approved package digest and the roles of the service are. A folder name with a version or a date is therefore no new installation, and its open runs go on without `--prior`. Every other member of the runtime file counts, also `auditFile`, the listener and `sweepSeconds`, and so does the whole installation file.

`serve` refuses an installation other than the one last applied to its database. Let open runs end or cancel them, or name their earlier runtime with `--prior` if `plan` accepts it. Then run `plan` and `apply`, and start again.

Embedded hosts pass the same verified plans to `Database::activate_with_priors` and `Flow::open`. `Database::activate` requires the candidate package to cover every run in `inventory.open`. Hosts using `Runtime::activation_plan` and `Runtime::apply` supply these plans through `Runtime::with_activation_priors`.

The standalone host accepts processes with zero external operations. A product host supplies maintained owner clients, authenticated installation facts, event sources and pinned bindings through `registry_flow::runtime::Providers` and calls `registry_flow::cli::run_with_provider`. A host which initializes adapters from `Runtime::service_roles` and `InstalledPlan::checked` can call `registry_flow::cli::run_loaded` with that same runtime.

For a signed record or proposal delivery, `HookField::Revision` selects the resource's actual version from `recordRevision` or `proposalRevision`. A proposal must match the installed action, exact proposal reference and data revision. The worker retains the verified source and subject in the private ledger. An authenticated document start uses the original token issuer and subject and opaque recipient and contact references. Only the authorized contact resolver turns those references into an address. Neither receipt lookup nor a retry may select a new recipient.

For the signed BReg `application_submitted` version 1 contract, the protected producer also carries `VerifiedEvent::predecessor`. Explicit null in `data.values["replaces-revision"]` means `FirstSubmission`. A positive integer below the signed record revision means `Revision`. Missing proof, legacy receipts and other contracts yield `Absent`. A host requiring the predecessor must refuse to proceed on `Absent` and check consistency with any available owner read. This evidence grants no authority and adds no field to the process input.

### Start a flow for a signed-in person

A portal calls Flow as a service, so its own token names no applicant. Add
`authentication.callContext` to accept Session's signed `Txn-Token` beside that
token, and set `mayNamePerson: true` for each client that may name a person:

```yaml
authentication:
  audience: urn:example:flow
  callContext:
    trustDomain: https://permits.example
    jwksSource: {type: static, documentRef: secret:file/session-context-jwks}
clients:
  permits-portal:
    role: counter-intake
    scopes: {"quote:start": start}
    mayNamePerson: true
```

Flow checks the signature, the times, its own audience and the exact bearer
token of the call. The run keeps the person's token issuer, sign-in provider and subject from its
start to its erasure. A repeat of the start under the same key must name the
same person. Each context has an identifier of its own (`jti`) and starts one
run. Without `callContext`, Flow ignores the header.

The keys belong to the deployment bindings. Changing them needs a new plan and
its approval.

### Let a page call Flow directly

Take the client that Session uses for its pages from `flow-page-calls.yaml`,
which `rstack identity generate thunderid` writes. It has `pageCalls: true` and
no `role`. Every call of this client must carry a `Txn-Token` that proves a
person and the roles they hold (`rctx.personRoles`). The person then is the
caller: the Idempotency-Key, the cases and the list belong to them and not to
the client.

| Route | A page gets |
|---|---|
| `POST /v1/flows/{flow}/runs` | A receipt, when the flow has `callers.page` and the person holds one of its roles |
| `GET /v1/runs/{run}` | The flow and a short status of an own case |
| `GET /v1/runs?cursor=` | The own cases, newest first, 64 on a page and without output |

Every other route refuses the client. It may hold only `start`, `read-own` and
`read-result`.

## Call the service

Give the client a short-lived access token through an enabled secret provider. The token must carry `registry_actor_kind: service`, unless you declare the client under `authentication.clientActorKinds` or the whole issuer under `authentication.actorKind`. Use the same identity and key for a retry of the same input. A successful admission returns a durable receipt and a status link. Only a terminal receipt confirms the process ended.

The local `call` command uses loopback. A wildcard listener resolves to
loopback inside its own network namespace. For a service bound to a specific
private address, send requests over HTTPS through the configured proxy.

```sh
printf '%s' '{"level":3}' | flow-runtime --posture development --runtime "$FLOW_RUNTIME" call --token-ref secret:env/FLOW_TOKEN start quote --key "$REQUEST_KEY"
flow-runtime --posture development --runtime "$FLOW_RUNTIME" call --token-ref secret:env/FLOW_TOKEN status "$RUN_ID"
```

A start whose input does not fit the flow is refused with HTTP 422 and `flow.request.invalid`. When a declared field is missing or has a value outside its type, `fieldPath` in the problem names it, for example `/level`. The problem never repeats a value.

The `lookup` and `command RUN_ID` commands read their typed JSON document from standard input. A command requires the observed revision, command UUID, action and reason code. Choose `reconcile` after inspecting an interrupted execution. The worker fences its former generation, looks up unresolved reservations and uses the original checked plan to continue. Keep the item blocked if recovery cannot establish the required evidence.

For a v2 run, one `reconcile` requests one check of each eligible held or interrupted operation. Retry the same command UUID and revision to retrieve the original response. An active lease defers that operation. Other accepted tasks keep their scheduled polls. If access is still denied or an owner remains unavailable, resolve the cause and issue a new command at the latest revision. A wait that was held with `owner-unavailable` before its first question gets its time again. An unresolved manual write without a close operation needs owner review.

Before every call Flow writes an audit entry and checks the current authority with the owner. The audit of the run also names the first question about an accepted task, and later ones only after a fault or an order to check. An answer that changes nothing has no entry there. If the owner gives no answer, nothing is sent. Flow repeats the check. The pause is as long as the absence so far, at least the retry delay and at most five minutes, with a random part that keeps the runs apart. A question that is already with its owner keeps its usual interval. The run stays `waiting` and shows `owner-unavailable`, or `audit-unavailable` if the entry could not be written. After an accepted `cancel` or `withdraw`, `stopping` names it, also while the run is still blocked. `checkExpectedAt` is the time of the next check. A receiver that asks to wait (429) gets the same request after that wait, up to the deadline of the run, and the reason is `owner-busy`. If the receiver is Notifications, the occurrence then has `limit` for a caller with `read-all`: its `name` is `recipient-limit`, `daily-limit` or `rate-limit`, and `until` is the time of the next try. The message goes by itself. Only if the run ends first does it stay unsent, so compare `until` with `cutoff`. When such a wait is longer than an hour, the log of the host has one line with the run, the step and the next check. With `read-all`, `occurrences.unanswered` names each connection that gives no answer and since when. After a failed audit write the host needs a restart, and then goes on with these calls. A check that a `reconcile` asked for is not repeated by itself. A retry that is already planned goes on as before.

When the contract leaves out `recovery`, the recovery time ends the sends alone. If the answer is still open, Flow goes on asking for the receipt: a twentieth of the time so far passes between two questions, at least two minutes and at most one hour. It stops after `evidenceSeconds`, at least one day, or at the deadline of the run. An owner that does not know the key ends the search, and a person decides about a new send.

The host signs in at each owner with `privateKeyJwt`, a client whose tokens it fetches and renews itself, or with `tokenRef`, a token that somebody else renews. All operations with the same client, scopes and resource share one token and one request for the next one. A token that states no lifetime, or 30 seconds or less, is not kept, so give the client a longer one. Before a request is reserved, the host makes sure that it has a token. If the sign-in service is away or refuses the client, the run stays `waiting` with `token-unavailable`, uses up no attempt, and goes on by itself. If an answer was already missing, its recovery time runs on meanwhile and can end with `recovery-expired`. After a failure the host asks again after five seconds at the earliest. A refused client is reported once as a warning. `plan` and `apply` first check every product that the steps use. If one is away or does not fit, they stop and name the operation and the cause. `serve` starts all the same and refuses only its own files, the package and the database. Nothing new goes to an owner before its check was right once in this process. Its steps wait with `owner-unavailable`, `token-unavailable` or `owner-incompatible` and go on by themselves. Until then only an office, a document store or a message service is asked about a sent request, at the address and under the account that the request keeps, and an answer that it does not know the request counts as none. `flow-host doctor` prints the same check. See the [operator guide](https://docs.registrystack.org/dev/operate/flow/#if-a-connection-cannot-be-used-after-the-start).

An owner knows a request only under the account that sent it. For a register, a document, a message and a direct HTTP request the host compares the account of each attempt with the one that prepared the request, by issuer and subject. If they differ and an answer is missing, Flow sends nothing and believes no answer. The run stays `waiting` with `account-changed`, also while it is being cancelled, and goes on by itself once the earlier account is back. A request that never left is prepared again under the present account. The host does not compare the account for Casework, Evidence and an adapter. They refuse the request of another account themselves, and the run stops with another reason, for example `authority-denied` or `unknown`.

The recovery time of a call begins when something of it may have left. Until then the call has the time of the whole run, so a long absence needs no operator. A wait for a proposal keeps the limit that its author set. Accepted work has `evidenceSeconds` from its first request, and the work of a person has the time of the run. When that time is over, Flow asks its owner once more and then holds the run with `recovery-expired`.

The `Wake` permission applies across the ledger. A hint names one run and can advance eligible observations there. It grants no access to results or permission to send. Flow still checks the current service authority at each attempt. Retrying an interrupted read consumes its original budget, even when another read is recovering independently.

After automatic recovery ends, an authorised check can still confirm an existing operation. Only matching owner evidence can release its expiry. Stopping prevents further business steps. For delivery reports, Notifications’ `expiresAt` limits sending. A submitted message awaits its owner's final report, for `evidenceSeconds` from the first request.

An authorised `cancel` stops remaining work on a blocked run or a retired definition.
If the register already confirmed a write, that write stands. The cancellation
receipt confirms the run stopped. Check the original register receipt before
arranging any correction. If the result of a reserved register write is
unknown, reconcile it with the register first. A caller's `withdraw` cannot
reverse issuance or abandon an uncertain write.

An operator can cancel a blocked withdrawal using the latest revision and a new command UUID.
An interrupted run fences the old worker generation for either stop command.
For a notification, the send deadline alone cannot establish what happened.
After one last authorised lookup at the recovery limit, a still-uncertain
delivery retains the reason `delivery-unknown` and its original operation
identity. Use `reconcile` on that cancelled run with fresh operator authority.
An authenticated receipt can change the reason to `delivery-accounted`.
The original cancellation receipt remains and no new send occurs.
This exception applies only to notifications.

### List runs for a reference

Use `call lookup` with the exact source, object type and reference on standard
input. `read-own` lists the caller's runs. `read-all` lists all matching runs.
Results also require `read-result`. The usual response is a complete JSON
array up to 64 visible runs and 1,048,576 bytes, including any results.

For longer histories, or after HTTP 422 with `flow.lookup.page-required`
(`Error::PageRequired` in Rust), add `"page": {}`. The same
`POST /v1/runs/lookup` returns `items` in admission order, using run ID to
break ties. Each item has a `statusLink`. Use `call status RUN_ID` to open
one run with your current permissions.

```sh
flow-runtime --posture development --runtime "$FLOW_RUNTIME" call --token-ref secret:env/FLOW_TOKEN lookup <<'JSON'
{"source":"desk","objectType":"service","reference":"request-7","page":{}}
JSON
```

If the response includes `nextCursor`, copy that value into `cursor` in the
next request. Keep the same caller and reference. Stop when `nextCursor`
is absent.

```sh
flow-runtime --posture development --runtime "$FLOW_RUNTIME" call --token-ref secret:env/FLOW_TOKEN lookup <<'JSON'
{"source":"desk","objectType":"service","reference":"request-7","page":{"cursor":"paste-nextCursor-here"}}
JSON
```

The Rust client reads one page per `lookup_page(&token, &reference, cursor)`
call. Start with `None`, then use `page.next_cursor.as_deref()` while
present. The list is live. Later admissions may appear and erased references
disappear. If visibility changes, start again with an empty page object.

### Delivery after document access ended

A verified delivery can arrive after the document grant has expired or been revoked. With `read-all`, the CLI and HTTP status show `delivered-access-inactive` and `operator-review-access`. The message reached its destination. The receipt gives no evidence that anyone opened the document. The run stays blocked until it is cancelled or, in format v1alpha2, its deadline ends it. Check the original grant with the document owner and arrange any remedy through a separate authorised decision. Reconciliation cannot restore access or resend the notice. An authorised cancellation preserves the delivery fact. A receipt found after cancellation leaves the cancellation in place.

The adapter returns `Observation::DeliveredAccessInactive` only after checking terminal delivery for the original notification and inactive access for its exact grant. Keep the non-empty receipt in protected evidence. A failed access check alone still reports a denial.

## Prepare a production database

Start with a fresh database on PostgreSQL 17 or later. Use two ordinary login roles, one for
migrations and activation and one for the worker. Neither role needs superuser,
role management, database creation, replication or row security bypass privileges.
The worker must have no role memberships and no permission to create objects in
the database or either schema.

Have the administrator grant the migration login permission to create schemas
in this database. Flow and Duroxide each create their own schema during
migration. Creating the schemas ahead of time does not remove this requirement.
Replace `flow_db`, `flow_owner` and `flow_worker` with the database, migration
login and serving login you provisioned.

```sql
GRANT CONNECT ON DATABASE flow_db TO flow_owner, flow_worker;
GRANT CREATE ON DATABASE flow_db TO flow_owner;
```

Set `runtimeUrlRef` and `migrationUrlRef` to separate secret references for the
same database. Run `migrate` with both available. It installs the tables and
grants the serving role its access. Run `plan` with the serving credential.
Review the digest before running `apply` with both credentials. Give `serve`
only the serving credential. Mount the same persistent audit destination for
`apply` and `serve`. The approval must survive the end of the activation job.
Stop the worker before applying a new plan. Only one writer can hold the
audit file. A production worker cannot serve a development
ledger, and a development worker cannot serve a production ledger.

The [deployment guide](https://docs.registrystack.org/dev/operate/flow/#deploy-a-reviewed-package)
shows the private listener settings and the command sequence for a project with owners.

## Upgrading an installation

First check the [Flow changes](../../products/flow/CHANGELOG.md#unreleased).
In a separate directory, check the candidate installation and verify every
package the new host will need, including each prior package, with its approved
digest. A prior package with the old collection map layout fails verification.
Changing its digest would break the link to the original approval.
If any prior package or binding is incompatible, pause admissions and let
the current workers finish the affected runs and reconcile unresolved
deliveries. Complete that work on the original version before shutdown.
Rebuild and approve the replacement package for new work separately.

Upgrade Notifications before Flow. A Notifications that does not know
`fixedRecipient` refuses each message to an address written in the step with
400 and sends nothing. Flow holds the step with `not-sent`, or takes the path
for `refused` if the author drew one. After the upgrade of Notifications,
`reconcile` sends a held message.

A ledger with a v2 run of interpreter `2.0.0`, open or ended, cannot be
upgraded. Every command that opens it for the new version reports
`flow.deployment.history-unsupported` and changes nothing. Finish its open
runs on the original version and start the new one with a new database.

Pause admissions and automatic restarts. Stop **every** worker and writer
for the ledger and wait for shutdown. Take a consistent backup as described
below. Keep the previous binaries or image digests, packages, installations, credentials, policy revisions,
audit keys and recovery windows available. Never migrate with an older
worker still serving. A worker holding a prior claim could send during the
change, even when the recipient deduplicates the business effect.

Run `migrate` once the ledger role has no other open sessions. For an
existing ledger, the migrator checks for connections using its role or a
recorded runtime role before changing the schema or adding an extension.
This includes idle connection pools. Close them cleanly and retry if
migration is refused. The check cannot stop a supervisor from starting a
new worker. Keep the deployment fenced until verification is complete.
The reference lookup migration builds two ordered indexes. Allow space and
time for both builds on a large ledger. Existing references need no backfill.
Running `migrate` again verifies the installed migration identifiers and
digests. Version 5 retains earlier scope and event identities and adds the
business identity ledger. Do not start an older binary on an upgraded ledger.

For an older run still marked `recovery-expired` after the owner confirmed the operation, use `reconcile`. The worker compares the saved result and receipt before continuing. For a notification marked `acceptance-mismatch`, recovery requires a fresh check of the original acceptance and evidence that the send deadline had passed at the recorded mismatch. Refer conflicting or inconclusive evidence to the owner. Keep the original operation key and ledger intact.

Use `plan` with the original prior runtimes, approve a fresh digest, then
`apply` and `serve` as described above. Check the original admission and
terminal receipts and compare each uncertain effect to its owner's receipt
before resuming work. For a changed native BReg model, regenerate exports
even if the selected fields are unchanged. Generated owner artifacts can
change the model revision. Retain the prior definitions or finish dependent
work before changing an incompatible binding. For interrupted uploads, see
the [handoff recovery guide](../registry-flow-delivery/README.md).

### If the upgrade fails

Keep both versions stopped. After a migration, the previous binaries cannot
serve the upgraded ledger. Restore the pre-upgrade snapshot to a fresh database
with the same login names and grants. Use the migration login to restore both
schemas together, including the grants to the serving login.

Point the previous binaries or image digests at that database with the matching
package, settings and audit keys. Use the serving login to check `plan`.
Compare the active installation and original receipts with the backup record.
Keep the upgraded database offline. If the office acknowledged requests or an
owner acted after the snapshot, recover that interval before starting a worker.
Restoring Flow cannot reverse an owner's action.

## Retention

The operator plan includes the four retention periods and the policy for admission keys. Each period must cover at least 60 seconds and the longest installed recovery window. Activation records these settings. Changing them requires a new approval. A host opening a database directly through `Database::local` or `Database::verified` must call `with_retention` before activation and startup. The runtime configuration does this automatically.

Run `migrate`, `plan` and `apply` before serving an installation upgraded from schema version 3. Records without a previously approved retention policy remain intact. A new policy never applies retroactively.

The recovery sweep removes terminal payloads, references and provider history in bounded batches. The periods start at the later of termination and the last recorded check. A notification with reason `delivery-unknown` remains recoverable until owner reconciliation. The sweep never forces deletion of a running execution. The ledger keeps opaque deduplication keys, the digest of the start request and receipts indefinitely. The digests of the input and of each owner request go with the content. An expired output is no longer available. Replaying its admission returns the original receipt.

For a formal correction, review `reviewReturns` in the operator plan. The
original filing's approved `historySeconds` limits how long an unclaimed
link survives. Casework's result expiry can end eligibility sooner. Agree
the correction window with Casework and the records owner before applying.
Payload cleanup still erases the filing display, answers and instructions.
The link retains the work and filing identity, initiator digest, acceptance,
result reference and digest. An admitted correction holds that link until
the new request takes it, the run ends or eligibility expires. Before a
fresh submission the host retrieves the original result from Casework and
checks the exact release again.

Schema version 10 migrates intact returns. If `unavailableReviewReturns`
lists a run or a correction stops with `return-proof-unavailable`, ask
Casework to verify the original return and remaining eligibility. A missing
proof cannot be recreated from an admission receipt. While the time for the
correction runs, `reconcile` asks Casework for the proof once more. It cannot
renew eligibility or turn the correction into a first filing.

Every run that waits for a person can be brought to an end. A run that an upgrade
holds first needs its earlier installation back. The status names
the command that helps in `nextAction`: `operator-reconcile`, `operator-cancel` or
`operator-close-unverified`. `actionFrom` says from when it is accepted, if it
has to wait. An ended run is erased like any other, and its key stays used.

A letter or a message can stop a run with one of these reasons. In each case
somebody may be waiting for it, so decide soon. The log of the host then has a
line with the run, the step and the reason. It never has an address or a value.

| Reason | What happened | What to do |
|---|---|---|
| `not-sent` | The owner refused the first request and took nothing. | Correct the cause, for example a withdrawn template or a missing right of the account, and reconcile. Or cancel, which asks nobody. |
| `recipient-issuer-unknown` | Document Store accepts no sign-in from the issuer of this person. Nobody got the access. The document is already stored. | Add the issuer to the runtime configuration of Document Store, and reconcile. Or cancel, and remove the document there. |
| `delivered-access-inactive` | The notice arrived after the access had ended. | [Check the grant](#delivery-after-document-access-ended), then cancel. |
| `authority-denied` | The owner, or the operator's list, does not permit this step any more. For a repeat, the first request may have been taken. | Give the permission back and reconcile. Or cancel. If Flow then cannot close the key, it asks for the permission again. |
| `owner-unavailable` | The owner gave no answer to a check that a `reconcile` asked for, or its proof could not be read. | Restore the connection to the owner and reconcile. |
| `account-changed` | The recovery time ended while Flow signed in at the owner with another account. Flow believes no answer that the owner gives to that account. | Put the earlier account back and reconcile. If it cannot come back, cancel, and end the step with `close-unverified` after the recovery window. |
| `token-unavailable`, `owner-incompatible` | A check that a `reconcile` asked for got no token, or the owner does not fit the installation. | Repair the sign-in or the owner and reconcile. |
| `unknown`, `recovery-expired`, `attempt-budget` | It is not known whether the message left. | Reconcile. Flow asks the owner with the first key. If the owner does not know it, decide whether to [send it again](#send-a-request-again). To give the message up, cancel: Flow closes the key, or learns that the message was taken. |
| `owner-refused:CODE` | The owner read the request and said that it does not do it. `CODE` is its public reason. | Nothing goes again. Cancel: the owner confirms that the key does nothing. |
| `invalid-evidence`, `evidence-mismatch`, `acceptance-mismatch` | The owner answered, and Flow could not accept the answer. | Reconcile once its cause is gone. Flow asks again and never sends because of it. Or cancel. |
| `untrusted-key` | An answer is signed with a key that the operator has not activated. | If the owner signed with it, activate the key and reconcile. If you revoked it on purpose, cancel. |
| `attempt-budget`, `recovery-expired`, `authority-denied` on a read | The source gave no answer in time. | Reconcile when the source is back. A read changes nothing, so each `reconcile` gives it its attempts and its time once more, until the deadline of the run. The audit entry `read-again` has who asked and how many attempts were used. |
| `evidence-conflict` | Two answers of the owner contradict each other. | Compare them with the owner's records, and use `close-unverified`. |
| `execution-mismatch`, `input-mismatch`, `request-mismatch`, `binding-invalid`, `unverified-result` | The saved run does not fit together. | Cancel. A request that may have left then needs `close-unverified`. |

After a cancel Flow asks each owner to close the open keys, and keeps asking
while the owner is away, for `evidenceSeconds` and at least one day after the
first request. An office that has the task of a review or an answer is asked
until it closes the task. If the owner cannot settle a key, a person ends the
step with [`close-unverified`](../../products/flow/README.md#close-an-unverified-write)
after the recovery window. A `reconcile` that would do nothing is refused with
`flow.reconcile.nothing-to-ask`. It changes nothing, and `notAsked` has the reasons. If
it does something, the answer has `reconciled`, with the number of requests in
`asked` and the reasons of the other steps in `notAsked`. The names of the steps
are only for a caller with `read-all`.

### Send a request again

After a `reconcile`, a caller with `read-all` sees `sendAgain` on each held
occurrence that can go again. It names the `connection`, the time of the first
request in `firstSentAt`, and the `risk`:

| Risk | What it means | Command |
|---|---|---|
| `none` | Every request was refused or never left. | `reconcile` sends it. |
| `may-have-arrived` | The owner answered that it does not know the key. If it was restored from a backup, the first request can still have had its effect. | `reconcile` with `"sendAgain": true` |
| `key-may-be-forgotten` | As above, and the owner may have forgotten the key, or answers the same for a key that it hides. | `reconcile` with `"sendAgain": true` |

Look in the records of the owner first. With `sendAgain` you state that a
second effect is acceptable or excluded. If something has happened to the run
since you read its status, the order is refused with `flow.run.changed`. The owner is asked once more. If it knows the
key or gives no answer, nothing is sent. The order covers this one answer. Flow
refuses `sendAgain` before the status offered it. After a cancel or the
deadline of the run there is no offer, and the command is refused with
`flow.reconcile.nothing-to-send`. There is also none for an operation without
a protected key, or after `evidenceSeconds` for a partner outside the products
whose contract does not declare `keepsEveryKey`.

Only exported audit intents are eligible for expiry. Configure the audit destination and backup system to retain their files for the approved periods. They are outside the database sweep.

## Backup and recovery

Stop incoming work and all writers. Use the migration login to take a
consistent snapshot of both PostgreSQL schemas together. Keep the grants
when dumping and restoring. Either `--no-acl` or `--no-privileges` would
remove access the serving login needs. Retain the matching packages,
approved bindings, role versions and audit keys.

Restore both schemas in a single transaction to an empty database using
the migration login. Verify the ledger identity and compatible histories
with `plan` before restarting. Never run two writable restored copies.
If the snapshot predates acknowledged commands or product effects, recover
the missing interval from retained evidence before enabling dispatch.

## Contract and test checks

Regenerate and compare the two contracts from the repository root.

```sh
cargo run --locked --manifest-path crates/registry-flow/Cargo.toml --features schema --example flow-contracts -- --output products/flow/generated
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml --features schema
```

Run the installed host carry tests separately, each on a fresh loopback database. Set `FLOW_TEST_DATABASE_URL` and set `TEST_NAME` to `changed_endpoint_must_not_strand_a_prior_run`, `changed_projection_must_not_strand_a_prior_run` or `open_runs_require_the_original_installation`.

```sh
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml -p registry-flow-host --features schema --lib "bootstrap::carry::$TEST_NAME" -- --ignored --exact
```

On a fresh database with `default_transaction_isolation` set to `repeatable read`, set `TEST_NAME` to `activation_rechecks_admission_under_repeatable_read`. This test verifies that activation sees the newly admitted run after waiting for it, leaves it open and keeps the original installation active. It stops before the worker starts.

To exercise the full worker at the same isolation level, repeat `open_runs_require_the_original_installation` on another fresh repeatable-read database. Concurrent worker polling can produce PostgreSQL serialization warnings during this run.

For each integration test, set `FLOW_TEST_DATABASE_URL` to a separate fresh disposable PostgreSQL database on numeric loopback. The fault test intentionally damages an isolated engine history and observes the provider's terminal failure. Use no other database. For local capacity measurements enable `FLOW_TEST_PILOT=1` on the recovery test. Set `FLOW_TEST_RETENTION=1` on the notification test to exercise two real 60-second retention periods.

The production HTTP test needs two empty databases on one server, with the
same login names and grants as above. Set `FLOW_TEST_DATABASE_URL` and
`FLOW_TEST_RESTORE_URL` to the serving login's URLs for the first and second
databases. Set `FLOW_TEST_MIGRATION_URL` to the migration login's URL for the
first. Put compatible `pg_dump` and `pg_restore` on your path. For TLS,
set `FLOW_TEST_CA` to the CA file. Run the production test on its own
before using fresh databases for the other tests.

```sh
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml --features postgres-test --test http_runtime production_quote_serves_and_recovers_without_migration_authority -- --ignored --exact
```

For the development tests, unset `FLOW_TEST_MIGRATION_URL` and
`FLOW_TEST_RESTORE_URL` unless testing a separate development restore.

```sh
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml --features postgres-test --test postgres_recovery -- --nocapture
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml --features postgres-test --test http_runtime
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml --features postgres-test --test notification
```

## Security invariants

| Boundary | Invariant | Verification |
| --- | --- | --- |
| Process posture | Production is the default. Only explicit development admits a development listener. The operator controls the private listener and terminates TLS upstream. A production caller refuses a marked development peer. | `offline_check` checks listener placement and trusted roles. `http_runtime` checks response marks, issuer, audience, client, actor kind, scopes and restart. |
| Database authority | Migration fixes the ledger posture. Older ledgers remain development only. In production the owner migrates and activates the approved plan. The worker verifies both schemas, uses a separate login and cannot change the approved package, activation or migration history. | `postgres_posture` checks both drivers, grants, delivery and role drift. `postgres_upgrade` checks the legacy ledger. `production_quote_serves_and_recovers_without_migration_authority` exercises the binary without the owner login. |
| Installed providers | The host checks trusted installation paths, secret providers and the transport allowed for each operation. Product bearers require HTTPS or numeric loopback. Evidence and Adapter require HTTPS in production. Prior installations remain subject to current grants. | The host's `installed_posture` tests cover offline checks, catalogue export, file permissions, destination restrictions and prior bindings. |
| Admission | A signed source or scoped machine identity supplies an exact typed input. Repeated keys cannot bind different content. | Signed event, HTTP refusal and duplicate admission tests |
| Person who applied | Only Session's signature establishes the person, and only for a service that the operator allows to name one. The person grants no permission and never replaces the caller. A flow that needs the person refuses a start without proof before it stores anything. Audit and logs carry a keyed reference. | `occurrence_tests::person` checks the audience, times, token binding, repeats, refused services, contexts that prove no applicant, a second use of one context, and erasure |
| Person on a page | The client of Session proves the person on every call and is never the caller itself. Only the proven roles admit a start. A person reads only their own cases. The routes for operators and programs refuse this client. | `occurrence_tests::page` checks roles, ownership, the shared key, the list and its cursor, proofs of other calls, a second use and the refused routes |
| Activation | The ledger, package digest, roles and bindings are pinned. Plan, activation after the admission fence and startup require exact deployment bytes for open runs and cancelled runs awaiting delivery reconciliation. The installed host checks current grants for each prior. | Host carry, PostgreSQL recovery and late receipt tests |
| Dispatch | The runtime records the exact protected preparation and operation identity under the same lock as withdrawal before any remote mutation. | Reservation race and response loss tests |
| Human decisions | Only the owner proves completion or expiry. An office answer conveys no approval authority. A case without a filed record names nobody who asked. | Bound acceptance and strict deadline tests, the host's `human::tests::run_case` |
| Reviewed changes | A deadline ends the wait only after a read that started at or after it answers that the change is still open. An unreachable register never counts as no answer. | `occurrence_tests::deadline` |
| Bounded returns | A new round has new request keys. An unsettled write stays with its original round. Only the current review can decide it. | `occurrence_tests::record_changed::rounds` and `occurrence_tests::absent_owner::review_rounds` |
| Formal corrections | One successor can claim a verified return. Cleanup preserves only the bounded lookup. Casework rechecks eligibility and decides the new round. | Return migration and competing claim test, renamed step and release checks, hosted formal return after erasure |
| Disclosure | Callers require a separate result permission. Provider history and audit logs exclude business payloads and credentials. | Restricted HTTP status, audit and history inspection |
| Reference lookup | Each request requires run visibility. Scope the query before paging. Summaries omit results and occurrence details. Mark status and lookup responses `no-store`. | `occurrence_tests::lookup` covers denial, byte and row limits, both index plans and typed page traversal. `tests/contracts.rs` checks the wire contract. |
| Recovery | Recovery keeps the original identities, retry limits and cutoffs. A failed execution cannot authorize more dispatches. A new execution continues from the ledger alone: it looks up or closes a request that may have left, and a write that only a person can settle gets none. Each explicit recheck settles once or remains leased. | Provider poison, overdue wait, snapshot, `occurrence_tests::{fair_lookup,independent,external,planned_stop,replaced_execution,database_faults}` and `notification` tests |
| Cancellation | A confirmed register write stands. An unknown write requires reconciliation. Only an authorised operator may retire an unresolved notification after a final lookup at the recovery limit. | Interrupted stop, late acceptance and hosted issuance with revoked access |

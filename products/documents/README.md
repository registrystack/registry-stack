# Registry Document Store

The Document Store holds document bytes in custody for an owning system.
It releases an exact, verified version to its custodian, a named grant
recipient, or an authorised representative of the party it was reserved for.
A document policy governs custody and access. A document grant names one
recipient, one version, and an expiry.

The product is in Beta and pre-1.0. Registry Stack releases ship `documents`
and `documentsctl` from v0.57.0, with an installer and an `rstack` component.
From v0.63.0, both are in the [shared container images](../../release/SERVICE-RUNTIME.md).
The reference Helm chart in `deploy/` has an
opt-in Document Store entry. Custody, PostgreSQL and S3 storage, upload with
digest and length checks, content verification on dispatch, document grants, and release of a verified
version are implemented and served behind OAuth access-token verification,
with removal from custody and erasure by a cleanup sweep, and document events
are delivered to after-commit URL observers.

## Routes

Every document route carries the API's major version, `/v1/`, in its path;
the probes `GET /health` and `GET /ready` are unversioned. Every route but
the probes takes a bearer access token one of the configured issuers signed.
The token's client, scopes, and actor kind select one access
profile in `documents.yaml`; the profile and the document policy decide what
the caller may do. The token is an RFC 9068 `at+jwt` access token (an issuer
that types its tokens `JWT` says so with `accessTokenType: JWT`) signed with
`RS256` or `ES256`, whose `azp` or `client_id` is in a profile's
`requesterClients`, whose scopes include the profile's `requiredScopes`, and
whose actor kind is the profile's `actorKind`. The kind comes from the token's
`registry_actor_kind`, or from the `actorKind` or `clientActorKinds` the
operator declared for the issuer entry. A caller with no kind is refused by
every profile. A service places custody only for subjects at its own issuer. A
grant names a subject at the caller's issuer, or at the issuer in
`grantee.issuer`. The Store refuses a grant to an issuer that no entry names, as
`document-grant.issuer-unknown` (422). A person who signs in through another
entry sees neither. The
[Deploy and operate the Document Store](https://docs.registrystack.org/operate/documents/#access-tokens)
guide states every rule.
The generated OpenAPI description is in `generated/registry-documents.openapi.json`.

| Route | Does |
|---|---|
| `POST /v1/documents` | Reserve a document with an `Idempotency-Key`. A service may name a `party` under a policy with `representation` |
| `PUT /v1/uploads/{uploadId}/content` | Send the reserved bytes once; the same bytes again answer the same view |
| `POST /v1/document-reservation-receipts` | Observe a reservation under the original caller, key and body without creating one |
| `POST /v1/documents/{documentId}/grant-receipts` | Observe a grant under the original caller, document, key and body without issuing one |
| `POST /v1/document-reservation-settlements` | Close the key of a reservation for ever, or answer the reservation it made |
| `POST /v1/documents/{documentId}/grant-settlements` | Close the key of a grant for ever, or answer the grant it issued |
| `GET /v1/documents` | List documents the caller reserved or holds in custody, or those covered by a mandate for the selected party |
| `GET /v1/documents/{documentId}` | Read metadata and available actions for the caller or the selected party |
| `GET /v1/documents/{documentId}/versions/{versionId}/content` | Download a releasable version as custodian, grant holder, or representative |
| `POST /v1/documents/{documentId}/grants` | Grant one named recipient one exact version until a fixed expiry; needs an `Idempotency-Key` |
| `GET /v1/documents/{documentId}/grants` | List every grant on a document, in any state; only the custodian may |
| `GET /v1/document-grants` | List the active grants naming the caller |
| `DELETE /v1/document-grants/{grantId}` | Revoke a grant |
| `POST /v1/documents/{documentId}/erasure` | Remove a document from custody; only its custodian may. Takes no `Idempotency-Key`: a repeat moves nothing and answers the same view |
| `GET /v1/document-policies` | List the policies the caller may reserve under, with their bounds |
| `GET /v1/operator/verification-jobs`, `/v1/operator/erasure-jobs`, `/v1/operator/hook-deliveries` | List stuck work of the policies whose `operatorProfiles` list the caller; each has a one-item read |
| `POST .../replay`, `POST .../discard` on an operator item path | Replay or discard one dead-lettered item; only a `recoveryProfiles` operator may, with an `Idempotency-Key`. An erasure job is never discarded |
| `GET /health` | No token; `200` while the process serves |
| `GET /ready` | No token; `200` while the database carries this release's schema, its activation ledger names the served package active for the configured database identity under the current runtime role, and the audit journal accepts writes; `503 service.unavailable` otherwise |

For [representative access](../../docs/site/src/content/docs/reference/documents-configuration.mdx#representative-access),
reservation fixes the party's lowercase UUID and register audience.
Only the reserving service and an authorised representative see `party`.
Session supplies `Registry-Acting-For` and the signed `Txn-Token`.
The three [reads for a selected party](../../docs/site/src/content/docs/reference/apis/registry-documents.mdx#read-for-a-selected-party)
never fall back to personal documents or grants.

The two routes that create a resource, `POST /v1/documents` and
`POST /v1/documents/{documentId}/grants`, refuse a request without an
`Idempotency-Key` of 1 to 256 visible ASCII characters as
`request.invalid` (400). A key belongs to its caller, by issuer, actor kind, and subject (the same subject at two issuers is two callers),
and to its operation, for a grant the document it names. A retry under the
same key with the same body, compared in canonical JSON after parsing,
answers `201` with the resource the first request created, changes nothing,
and reports no second event. The same key with another body is
`idempotency.key-reused` (409). The Store answers retries for
`retention.receiptRetentionDays`; after that the key stays spent and answers
`idempotency.expired` (410). To look up a lost answer, call the
corresponding receipt route with the original body and key. The owner
rechecks authority and returns `status: found` with the current resource
under `value`, or `status: absent` if it has no committed match yet.
A delayed first request can still commit. Keep the same key and body on
any authorized retry. Lookup creates no resource, grant or event.

To give up instead, call the corresponding settlement route with the original
body and key. `status: closed` is final: a request that arrives later under
that key answers `idempotency.expired` and creates nothing. `status: found`
returns what the key had already created and leaves it as it is, so revoke a
grant or erase a document separately. Settling asks only the key, its caller and
the body. A policy that changed since cannot prevent it. A settlement that
answers `idempotency.expired` never means closed: the key did create something,
and its answer is no longer kept. A closed key is a row that stays, so one
caller can close 100 keys in a minute. Beyond that the answer is
`idempotency.closing-limit-exceeded` (429) with `Retry-After`, and the key stays
open: send the same request again.

Who may issue or revoke a grant is set by the policy, and only the custodian
does so. The custodian is the institution (the `institution` rule) or the
person the document was placed for (`person`). The institution
as custodian grants only if its profile is listed in the policy's
`grantingProfiles`; the person as custodian grants only when
`personGrants` is `permitted`. A reserving service that is not
the custodian never grants, even if its profile is listed. `grantingProfiles`
is empty under citizen delivery: the citizen holds and shares the document,
and the issuing institution sees its metadata and status but cannot grant on
it, list its grants (so it never learns whom the citizen shared with), or read
its bytes. Under institutional custody the institution is the
custodian and lists its own profile there.

A grant names its recipient by subject and actor kind, not by access
profile, so issuing one does not check where the recipient's token will
resolve. Release is decided when the recipient reads: the token must then
resolve to one of the policy's `recipientProfiles`. A grant to someone whose
token resolves to another profile is issued (201) but releases nothing:
`GET /v1/document-grants` does not list it to them, and their download answers
`resource.not-found` (404).

A document the caller may not see answers `resource.not-found`, the same as
one that does not exist. Lists page by `cursor` and `limit` (at most 100) in a
stable order.

## Retention and erasure

A document is kept until its custodian removes it or the verifier rejects
it. Nothing expires on a timer: a grant that expires or is revoked erases
nothing held in custody, and there is no sliding expiry. A citizen-held
document is kept until the citizen removes it.

`POST /v1/documents/{documentId}/erasure` starts the custody clock. In one
transaction it suspends release, revokes every active grant on the document,
cancels any pending verification, and marks the version `erasure-pending` with
a due time of now plus the policy's `cleanupGraceHours`, which is at least one
hour, so the operator always has a window to restore from a mistaken request
(a project that sets it to 0 is refused). No grant, download, or verdict that
starts after the request commits releases the version. A download admitted
before the commit is not interrupted and may finish after it, bounded by its
transfer deadline.

A rejection schedules the erasure of the rejected bytes the same way, due
`cleanupGraceHours` after the verdict. The version reads `rejected` until its
bytes are erased and `erased` after; the record stays. A verification that
dead-letters is not a verdict, so its bytes are kept until an operator replays
it or the custodian removes the document. A rejection revokes no grant;
removing a rejected document revokes them and keeps the rejection's due time.

A cleanup sweep runs every minute. Each pass:

- expires uploads whose upload window lapsed, so a lapsed reservation takes
  no more bytes. The window is the reservation time plus the policy's
  `cleanupGraceHours`;
- prunes terminal hook delivery metadata one horizon after the delivery
  finished or was dead-lettered, the horizon being the longer of
  `retention.receiptRetentionDays` and `retention.hookPayloadRetentionDays`.
  A dead letter is pruned only once its payload retention has ended. This
  step runs whatever the erasure setting, but not in a process started
  without sending after a restore;
- arms an erasure job on `registry-platform-dispatch` for each version past
  its due time;
- on S3, deletes objects an upload staged but never committed once they are
  older than the longest transfer deadline plus ten minutes.

An erasure job retries for about seven days before it dead-letters; a
dead-lettered erasure stays `erasure-pending` until an operator replays it.
The version moves to `erased` only once erasure is confirmed:

- PostgreSQL `bytea`: the content row is deleted in the same transaction that
  records `erased`. No query reaches the bytes after that commit, but they
  stay on disk as dead tuples of the content table's TOAST table until
  `VACUUM` (or autovacuum) reclaims them. Vacuum only marks the space
  reusable, so the bytes remain until PostgreSQL overwrites those pages or
  `VACUUM FULL` rewrites the table, and WAL archives and replicas keep their
  own copies.
- S3: the object is deleted and a following read must answer 404. A delete
  the store accepts but does not honour leaves the version pending and is
  retried.

"Erased" means the Store can no longer serve the bytes. It does not reach
backups, WAL archives, replicas, database pages not yet overwritten, or
object-store versions the bucket keeps outside the Store's key. Records are
kept: documents, versions, grants, verification history, and the audit file
survive erasure, and every foreign key between them is `ON DELETE RESTRICT`.

Set `cleanup.erasure: paused` in the runtime configuration to halt erasure
without halting the rest of the runtime. A paused deployment still serves,
still takes removal requests, and still expires lapsed uploads; it arms no
erasure job, runs no erasure worker, and sweeps no orphan, and it logs a
warning at startup. Due versions wait and are erased on the first pass after
erasure is set back to `active` and the runtime restarts.

### Restore drill

If Registry Flow sends to this store, stop Flow before the restore. Before Flow goes on, look for its requests without an answer:
[a request that is sent again](../../crates/registry-flow/README.md#send-a-request-again) can have a second effect.

Rehearse a restore before relying on one:

1. Set `cleanup.erasure: paused` and stop serving traffic at the edge.
2. Restore the database backup. Keep the audit file the runtime wrote since
   the backup, and do not replace it with the backup's copy: it is the record
   of what the restored database lacks. If the host lost it, restore the
   newest copy shipped off the host.
3. Start the runtime. It serves no request you have not let through, and the
   sweep erases nothing while paused.
4. Compare the restored state with the audit file. The restored database
   no longer knows about revocations and erasure requests newer than the
   backup, so a grant revoked after the backup is active again and a
   document removed after the backup is in custody again. The audit file
   still records them. Have each original caller repeat them before you
   serve traffic. A
   removal repeated here gets a fresh due time, so its bytes stay for
   another full `cleanupGraceHours` after the repeat, not after the
   original request.
5. On S3, if the database was restored and the bucket was not, remove the
   objects uploaded after the backup: no row names them, so no sweep ever
   reaches them. Each object key is `documents/<scope>/<sha256>`, where
   `<scope>` is the lowercase hex SHA-256 of `<identity.databaseId>/<objectId>`
   with the object id in lowercase hyphenated form. Compute the scope of
   every `object_id` in `documents_staged_objects`,
   list the keys under `documents/`, and delete every key whose scope none
   of them produces. Run this only on a bucket the deployment uses alone:
   another deployment's keys under the same prefix are indistinguishable.
6. Set `cleanup.erasure: active` and restart. The next pass handles every
   version that became due after the backup was taken; the drill needs no
   step for them. Bytes erased after the backup are back in the restored
   database or bucket until their version is erased again. An S3 object
   erased after the backup stays gone if the bucket was not restored, and
   its restored version refuses download until it is removed again.

`restore_drill` rehearses these steps once on database storage, with
`pg_dump` and `pg_restore` on `PATH`:

```bash
DOCUMENTS_TEST_DATABASE_URL=<disposable database> cargo test --locked \
  -p registry-documents --features postgres-test --test restore_drill \
  -- --ignored --nocapture
```

It takes a custom-format dump of its schema, then revokes a grant, removes
and erases a document, and uploads a new one. It pauses erasure, drops the
schema, and restores the dump while keeping the audit file, as when the
journal is backed up apart from the database. On 2026-12-09 against
PostgreSQL 17.11, with `pg_dump` and `pg_restore` 18.7, the rehearsal found
what step 4 says, as it had on 2026-10-21 against PostgreSQL 17.10:

- the revoked grant was active again and its recipient could download;
- the document removed after the backup was `ready` in custody, its bytes
  back;
- the document uploaded after the backup was unknown (404); on database
  storage its bytes went with its row, so nothing was left for step 5;
- a version whose removal predated the backup stayed `erasure-pending`,
  and a paused sweep armed nothing even after it was made due;
- the audit file still recorded the lost revocation, removal, and erasure.

Repeating the revocation and the removal from the audit file worked. The
repeated removal was due 24 hours after the repeat, the starter policy's
full `cleanupGraceHours`, not after the original request. After erasure was
set back to `active` and the runtime restarted, the first sweep erased the
due version and kept the repeated removal's bytes. Step 5 is not rehearsed:
the rehearsal does not restore an S3 bucket.

### Volume fit

`volume_fit` measures what database storage costs at a given volume. It
places `DOCUMENTS_VOLUME_COUNT` documents (default 1000) of
`DOCUMENTS_VOLUME_BYTES` bytes each (default 262144) through the runtime's
router, each reserved, uploaded, and verified as the HTTP path does, then
reports the schema's size, the time and size of a custom-format `pg_dump`,
and the time of a `pg_restore` into a fresh database. The content is
incompressible, the worst case for both. It drops what it created before it
ends:

```bash
DOCUMENTS_TEST_DATABASE_URL=<disposable database> DOCUMENTS_VOLUME_COUNT=5000 \
  cargo test --locked -p registry-documents --features postgres-test \
  --test volume_fit -- --ignored --nocapture
```

`volume-fit.yaml` records the points measured. On 2026-12-09 against
PostgreSQL 17.11, on a shared development host whose timings are
directional, the schema held 1.06 to 1.07 bytes per stored byte at 1,000
and 5,000 documents of 256 KiB. At 5,000 documents (1.31 GB of content) the
schema was 1.40 GB, the dump 1.50 GB in 67 seconds, and the restore took
about 14 seconds. Plan backup space at about 1.15 times the content held, and
expect dump time to grow linearly with it.

## Crates

| Crate | Owns |
|---|---|
| `registry-documents-core` | Source-neutral naming, the problem vocabulary, wire DTOs, and the `DocumentsProject` model |
| `registry-documents` | PostgreSQL-backed runtime and the `documents` binary |
| `registry-documentsctl` | Configuration checks, packaging, activation, dead-letter replay, and the `documentsctl` binary |
| `registry-documents-client` | Bounded Rust client over the runtime's HTTP contract |
| [`registry-documents-client-node`](../../crates/registry-documents-client-node/) | Node.js binding for local `@registrystack/client-node` candidates assembled with `--include-documents` |

## Start a development run

Install the product with `rstack install documents` (v0.57.0 and later) or set
the binary overrides for a source build.
See [Build from source](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/#build-from-source) for the override names. Start Docker before running the example.

```sh
documentsctl init ./documents
rstack dev start ./documents
```

Copy the run ID and loopback URL from the report. Ask for the starter reader’s token
and use the header file the command prints.
Set `RUN` and `ORIGIN` to those reported values before running the commands.
Set `HEADERS` to the header file path before calling curl.

```sh
rstack dev token "$RUN" --as reader
curl --fail --header @"$HEADERS" "$ORIGIN/v1/document-policies"
rstack dev stop "$RUN"
```

## Configure a deployment you operate

Two operator documents configure a deployment:

- `documents.yaml`, a `DocumentsProject`: document policies, the access
  profiles they reference, and after-commit URL observers. See
  `examples/starter/documents.yaml`.
- the runtime configuration, a `DocumentsRuntimeConfig`: listener, database,
  authentication, audit, storage, content verification, cleanup, hook
  destinations, and retention. See the
  [configuration reference](https://docs.registrystack.org/reference/documents-configuration/)
  and `examples/starter/runtime.example.yaml`.

Check them offline, with no database, network, or secret. Pass `PROJECT`
alone, `--runtime-config FILE` alone, or both:

```bash
cargo run --locked -p registry-documentsctl -- check \
  products/documents/examples/starter \
  --runtime-config "$PWD/products/documents/examples/starter/runtime.example.yaml"
```

`documentsctl` exits 0 when every document is accepted, 1 when one is
refused, 2 for a usage error, and 3 when a file cannot be read. `--format
json` prints the `DocumentsCtlReport` envelope.

## Operate

`documentsctl init DIRECTORY` writes the starter project and runtime
configuration into a new directory and never overwrites one. A deployment
then runs in this order:

```bash
documentsctl package PROJECT --output PACKAGE_DIRECTORY
documentsctl plan --runtime-config ABSOLUTE_FILE
documentsctl apply --runtime-config ABSOLUTE_FILE \
  --operator-reference CHANGE --backup SNAPSHOT
documents --runtime-config ABSOLUTE_FILE serve
```

`documentsctl generate identity-facts --runtime-config ABSOLUTE_FILE --output
FILE` writes the identity facts the hosted identity generator reads: the
issuer, audience, admitted clients and each access profile's scopes, requester
clients and actor kind, from the runtime configuration and the package it
names. Pass `--issuer ISSUER_ID` when the runtime declares more than one issuer.
The command creates a new output file and refuses an issuer entry that declares
assertion issuers. Generate the facts from the runtime file the server runs.

`documentsctl package PROJECT` takes exactly one of `--output DIRECTORY` or
`--dry-run`. With `--output DIRECTORY`, it checks the project and writes the
deployable package `package.root` names. With `--dry-run`, it previews the
package with no output path and no writes, and reports the digest for
`package.expectedDigest`. `plan` reports what `apply` would change and writes
nothing. `apply` connects with `database.migrationUrlRef`, applies the schema,
records the verified package digest in the activation ledger, and grants the
runtime role what serving needs. Applying the active package again records
nothing. `status` reports the active package and the activation history.

`plan` and `apply` refuse a changed package that no longer declares a policy
that still holds documents, with `documentsctl.activation.policy-undeclared`.
There is one refusal for each policy, with its id and the number of
documents. A document counts until it is erased, and a reserved upload until
its window closes. A renamed policy is a dropped one: to give it another
name, keep the id and change `label`. The package that is already active is
never refused. `plan` then reports the finding as a warning, and `serve`
starts.

`serve` refuses a database with no active package, one recorded for another
`identity.databaseId`, and one whose active package is not the configured
one; apply the package first. It also refuses a runtime role that lost
`USAGE` on the schema or read access to the activation ledger, which it
names as `documentsctl.activation.ledger-unreadable` and the operator
commands report with that code at `database.runtimeUrlRef`; `apply` with the migration credential restores the
role's grants. The runtime listens on `127.0.0.1:8116` in the
starter.

After `apply` activates a successor, the old runtime answers new protected
requests with `503 service.unavailable` until restarted on that package.
It also refuses when it cannot read the activation ledger. A read admitted
before activation may finish, including a download within its transfer
deadline. Mutations recheck inside their transaction: they commit before
activation or refuse without committing. An upload still receiving bytes
when activation commits cannot finalize under the old package.

Verification, erasure, and cleanup stop admitting work under a superseded
package. A bounded verification attempt or object-storage write or deletion
already running holds activation back while its PostgreSQL session remains
live; `apply` waits at most five seconds for each lock, then fails without
activating. If old workers remain busy, drain or stop them and retry `apply`.
A hook delivery whose material was already admitted may finish its bounded
attempt.

Both database credentials must resolve the activation ledger in their first accessible
`search_path` schema; startup and apply refuse a ledger found only in a later
schema.

A verification job that dead-letters leaves its version pending and
suspended. `documentsctl verification list --runtime-config ABSOLUTE_FILE`
shows each such job with its generation, and

```bash
documentsctl verification replay --runtime-config ABSOLUTE_FILE \
  --version-id VERSION --expected-generation GENERATION \
  --reason-code dependency-restored --operator-reference OPS-1042
```

returns it to pending under the next generation, to be verified like any
other. A generation other than the current one is refused, and so is a
version whose erasure is pending or done or whose document has a removal
requested. The replay is written to the `documentsctl` companion audit
journal, with its reason code and operator reference.

An operator reads the same work over HTTP. An access profile with
`actsAs: operator` sees the verification jobs, erasure jobs, and hook
deliveries of exactly the policies that list it in `operatorProfiles`:
`GET /v1/operator/verification-jobs`, `/v1/operator/erasure-jobs`, and
`/v1/operator/hook-deliveries` page by `cursor` and `limit` and filter by
`state`, and each has a one-item read
(`/verification-jobs/{versionId}`, `/erasure-jobs/{versionId}`,
`/hook-deliveries/{eventId}/{deliveryId}`). A hook delivery belongs to the
policy of the document its event is about. Work under a policy the package no
longer declares is shown only while the document version is still held, by the
same rule `plan` and `apply` count by, and only to a profile that every policy
declared now lists in `operatorProfiles`, also when it never operated the
missing policy. To replay or discard it, they must all list the profile in
`recoveryProfiles` too. A caller that operates no policy,
an item under another policy, and an unknown item all answer
`resource.not-found`. The views carry identifiers, states, generations,
attempt counts, a failure class, and times, never content, a label, a
custodian, a grant recipient, a digest, a payload, or a URL. The reads write
no audit entry. `recoveryProfiles` names the operators that may replay or
discard that work, and each must also be one of the `operatorProfiles`. An
operator profile may appear in no other policy list and names no
`institution`.

A recovery operator acts on one dead-lettered item with
`POST .../replay` or `POST .../discard` on its one-item path, an
`Idempotency-Key` header, and the body
`{"expectedGeneration": GENERATION, "reasonCode": CODE, "operatorReference": REF}`.
The reason code is one of `dependency-restored`, `receiver-recovered`,
`configuration-corrected`, `destination-retired`, `reupload-required`,
`incident`, and `other`. `incident` and `other` require an operator
reference, the identifier of the change or incident record in your tracker.
An operator reference is 1 to 64 ASCII letters, digits, and
`.` `_` `:` `/` `#` `-`, starting with a letter or a digit, and is optional
otherwise. The reason uses the shared Registry Stack operator reason alongside
other products that adopt it. The body has no free-text field. Replay returns it to
pending under the next generation, with the same refusals as the
`documentsctl` replay. Discard ends it for good, keeping its row and
attempt count: a discarded verification job never releases its version,
even under a later verifier, though its custodian may still remove the
document, and a discarded hook delivery is never sent again. An erasure job
is never discarded, because an owed erasure cannot be abandoned: replay it,
or pause erasure. An operator that may read the item but not recover it is
refused with `profile.not-authorized`, any other generation answers
`operator.generation-mismatch` with the `currentGeneration`, and each action
is written to the audit journal, with its reason code and operator reference in
clear, before it changes anything. The response entry records what committed,
even when the caller was answered with an outage.

`documentsctl erasure status --runtime-config ABSOLUTE_FILE` reports whether
erasure is active or paused and counts the versions awaiting their grace, the
ones due, and the dead-lettered erasure jobs. A dead-lettered erasure is never
re-armed by the sweep: `documentsctl erasure list` shows each one with its
generation, and `documentsctl erasure replay`, with the same `--version-id`
and `--expected-generation` options, returns it to pending, audited the same
way. While erasure is paused a replayed job waits.

## Events and observers

A project may declare `hooks`: after-commit URL observers of three event
families. Each hook names a trigger, the document policies whose
documents it hears about, the fields it projects, and a destination id; the
runtime configuration binds that id under `destinations.hooks` to a URL and
a current HMAC signing key under `hmacSha256KeyRef`. Use distinct key bytes across
destinations. Each key contains 32 to 64 exact bytes. Generate a 64-byte file
with `openssl rand -hex 32 | tr -d '\n' > key`. The optional
`previousHmacSha256KeyRef` adds a second signature during rotation, with the
current signature first. The project file never carries an endpoint or a secret.

`policies` is required and lists at least one policy the project declares,
each once. A hook hears only about documents held under a policy it names,
so a hook for one owning system never reports another system's documents.
The list is a plain declaration the operator reviews with the package, not a
condition evaluated at run time; routing by custodian is not offered.

| Trigger | Emitted when | Fields a hook may project |
|---|---|---|
| `document-version.ready` | A verdict makes a version ready that was not ready, including a version approved again after a verifier binding change suspended it. | `documentId`, `versionId`, `versionDigest`, `policyId`, `policyVersion` |
| `document-version.rejected` | A verdict rejects a version. | the same five |
| `document-grant.changed` | A grant is issued or revoked, including each grant a removal request revokes. | the same five, plus `grantId`, `change` (`issued` or `revoked`), `actorKind`, and `expiresAt` |

`actorKind` is `service` or `human`: the kind of caller that issued or
revoked the grant, or that requested the removal which revoked it. A version
event carries no `actorKind`, because the verdict it reports is the
verifier's, not a caller's. `expiresAt` is the grant's expiry, as the API
reports it. No event carries content, a label, a media type, a name, a
subject, or anything else about the person a document describes.

Every grant event, an issue or a revocation, uses the one trigger
`document-grant.changed`, and `change` says which. A receiver that acts on
revocations only filters on `change: revoked`. A grant outcome the Store
records later, such as a recorded expiry, arrives as another `change` value
under the same trigger rather than as a new trigger, so a receiver reads the
grant's current state through the API on every event and does not treat an
unfamiliar `change` as an error.

The envelope's subject names the version or grant and its revision. Every
recorded change of a version or a grant, a verdict, a suspension, a
revocation, a removal, raises its revision by one, so two events about one
record arrive with strictly increasing revisions, and a receiver can drop
one older than what it already holds.

An event is captured in the same transaction as the transition it reports,
so a rolled-back verdict or grant change reports nothing, and a capture that
cannot be written fails the transition. A repeated verdict, an issue replayed
under its `Idempotency-Key`, a repeated revocation, and a repeated removal
request report nothing.
Delivery runs after commit. Each attempt carries a hook envelope signed with
Standard Webhooks. Its `source` is `urn:registrystack:documents:<project id>`,
its `type` is the hook id, and its `dataschema` names the family's published schema
under `generated/events/`. The HTTP POST carries `accept`, `content-type`,
`webhook-id`, `webhook-timestamp`, and `webhook-signature`. The id matches the
envelope and stays stable on retries. The receiver verifies the signature
over the id, attempt timestamp, and exact body bytes, checks freshness,
and compares the header id with the authenticated envelope id. A failed attempt is retried with backoff from 30
seconds to an hour until the destination's `maximumAttempts` are spent, then
dead-lettered; delivery never delays or undoes a transition. An observer may
not answer with a proposal: every proposal is refused and recorded as
`documents.hook.proposal-unsupported`, and nothing in the Store changes.

Hooks accept only `phase: after` and a `url` handler. A local handler,
a `when` condition, a `principal`, and any other phase are refused when the
project is read.

A grant reaching its expiry emits nothing. Expiry is not a recorded
transition: the grant stops releasing at its `expiresAt`, which the
`issued` event already carried, and no sweep records it as expired. A
receiver that needs to know when a grant lapses reads `expiresAt` from the
`issued` event. A removal request reports each grant it revokes; the
version's own erasure steps emit nothing.

Hooks are part of the package. Adding, removing, or changing a hook changes
the package digest, so run `documentsctl package` and `documentsctl apply`
before restarting; `serve` refuses a package that is not the active one.

Every captured delivery is pinned to its recipient: the destination id, URL,
signing key reference, and any private transport and ranges. If you change
one of those in place or remove the entry, the runtime starts, but the
deliveries already captured are blocked. The runtime does not start while a
hook of the active package names an entry you removed, so change or remove that
hook first. Blocked deliveries stay pending, spend no attempt,
and are sent nowhere. Startup logs a warning for them with the error code
`hooks.delivery.retained_blocked`, the reason `destination-binding-refused`,
the destination id, and the counts. They continue when the old recipient is
configured again, and otherwise expire at the end of
`retention.hookPayloadRetentionDays`. A changed timeout or attempt count
applies to new captures and blocks nothing. To move a hook to a new URL or
key without blocking anything:

1. Add a destination under a new id in `destinations.hooks` and leave the
   old entry exactly as it is.
2. Point the hook's `destinationId` at the new id, then run
   `documentsctl package` and `documentsctl apply`, and restart. New events
   go to the new destination; deliveries already captured keep their old
   one.
3. Remove the old entry only once its deliveries have drained: delivered,
   discarded by an operator, or expired at the end of
   `retention.hookPayloadRetentionDays`. A dead-lettered delivery can be
   replayed only while its old recipient is configured. It can be discarded
   either way.

There is no command that abandons pending deliveries.

## Generated files

Everything under `generated/` is reproduced by its generator and never
hand-edited:

```bash
cargo run -p registry-documents --features schema --example runtime-schema -- \
  --output products/documents/generated/runtime
cargo run -p registry-documents --features schema --example project-schema -- \
  --output products/documents/generated/project
cargo run -p registry-documents --features schema --example event-schemas -- \
  --output products/documents/generated/events
cargo run -p registry-documents --features schema --example openapi -- \
  --output products/documents/generated
```

The problem catalog published under
`https://id.registrystack.org/problems/registry-documents/` is exported by
`cargo run -p registry-documents-core --example problem-catalog` through
`products/identifiers/scripts/generate.py`.

## Verify

```bash
products/documents/scripts/check-checkpoint.sh
products/documents/scripts/check-contracts.sh
DOCUMENTS_TEST_DATABASE_URL=<disposable database> cargo test --locked \
  -p registry-documents --features postgres-test \
  --test postgres_startup --test postgres_operator --test postgres_operator_reads \
  --test postgres_operator_actions --test postgres_documents --test postgres_s3 \
  --test postgres_signed_in_reader \
  --test postgres_hooks --test postgres_content_verifier --test postgres_metrics \
  --test refusal_golden --test refusal_key_source --test staff_scope_guard
DOCUMENTS_TEST_DATABASE_URL=<disposable database> cargo test --locked \
  -p registry-documentsctl --features postgres-test --test postgres_cli
cargo build --locked -p registry-document-generation
DOCUMENTS_TEST_DATABASE_URL=<disposable database> \
  REGISTRY_DOCUMENT_GENERATION_BIN="$PWD/target/debug/registry-document-generation" cargo test --locked \
  -p registry-documents --features postgres-test --test postgres_journey
```

The checkpoint runs the dependency-direction and database-isolation gates,
the script tests, the contract validator, the schema drift test, and the
offline `documentsctl` refusal cases. The PostgreSQL suites need a disposable
database and fail, rather than skip, without `DOCUMENTS_TEST_DATABASE_URL`.
Each test runs in its own schema. `postgres_s3` runs the S3 storage branch
against a loopback fake object store and HTTP verifier it starts itself.
`postgres_content_verifier` runs the runtime in the production posture, where
`contentVerification.type: disabled` is refused, against a loopback stub
verifier it starts itself: the request the stub receives must match the pinned
request under `crates/registry-documents/tests/fixtures/content-verifier/`, and
the pinned approval releases the version while the pinned rejection never
does.
`postgres_journey` is the golden journey over a real socket under the
starter's `citizen-delivery` policy: a letter rendered by the
`registry-document-generation` binary is reserved by the owning system under the digest
Registry Document Generation reported and uploaded into a citizen's custody; the citizen
lists it and downloads it byte for byte, then shares that exact version with
one named recipient, who lists the grant and downloads it. After the citizen
revokes the share the recipient is refused, a second share is refused once it
expires, and the bytes are kept after the sweep runs. The journey also asserts
four refusals by their problem codes: the citizen can neither reserve nor
upload, the owning system is never released the bytes or shown the citizen's
grants, and the named recipient signed in under a profile the policy does not
list is shown nothing. It fails, rather than skips, without
`REGISTRY_DOCUMENT_GENERATION_BIN`. The database-isolation gate also refuses a suite that
reads its database variable without failing when it is absent, or that
ignores a test.

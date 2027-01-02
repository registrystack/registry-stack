# Registry Notifications

PostgreSQL 17 or newer is required for package activation and runtime startup.

Registry Notifications delivers operational messages, SMS and email, on behalf of
authorized callers. The caller decides why and when to send and who the
recipient is; Notifications owns rendering from reviewed templates, delivery
through operator-configured providers, and an accountable record of each
attempt. It is a native Rust runtime over PostgreSQL with no broker.

Install, run and operate it with the
[Registry Notifications guides](https://docs.registrystack.org/operate/notifications/).
The [provider examples](examples/providers/) cover the SMTP relay, Twilio SMS
(`form-sms-gateway`, with signed callbacks), AWS End User Messaging SMS
(`aws-sms`, see its [guide](examples/providers/aws-sms/README.md)) and the local
development transports.

## Product boundary

Notifications does not own why or when to send, recipient identity or contact
directories, consent to be contacted, or any registry mutation. Those stay
with the caller's source of record.

- No Notifications crate depends on a Base Registry Engine, Casework,
  Booking, or Evidence crate, and no crate of those products depends on the
  Notifications runtime or its tooling. Products reach Notifications over its public
  HTTP contract, like any external caller.
  `scripts/check_dependency_direction.py` enforces this on the forward
  closure of Cargo's resolved graph.
- Notifications inherits no authorization from a caller product. Being allowed to
  act on a Casework item does not make a caller allowed to send; the
  Notifications access profile decides.
- Notifications never writes to another product's database.

## Crates

| Crate | Owns |
|---|---|
| `registry-notifications-core` | Access profiles and their decisions, the package manifest, template checking and rendering, SMS segment counting, message visibility, the problem vocabulary, wire names and DTOs. No I/O. |
| `registry-notifications` | The runtime and the `notifications` binary: configuration, the package loader and digest, authentication, HTTP, metrics, the PostgreSQL store and shared activation ledger, and the audit journal. |
| `registry-notificationsctl` | Adopter and local operator tooling, the `notificationsctl` binary. |
| `registry-notifications-client` | The bounded Rust client over the runtime's HTTP contract. |
| `registry-notifications-client-node` | Node.js native binding for the client. |
| `registry-notifications-client-py` | Python native binding for the client. |

## Start a development run

`rstack dev` runs a package end to end on one machine from a development plan. It needs Docker for
PostgreSQL and, when a provider is `smtp`, Mailpit. `notificationsctl init` writes the plan, `dev.yaml`,
and a journey file with the starter:

```bash
notificationsctl init ./notices
rstack dev check ./notices
rstack --format json dev start ./notices --ttl 2h > run.json
RUN="$(jq -er '.run_id' run.json)"
ORIGIN="$(jq -er '.products.notifications' run.json)"
HEADERS="$(rstack --format json dev token "$RUN" --as case-system |
  jq -er '.credentials[] | select(.product == "notifications") | .header_file')"
printf '%s\n' '{"senderProfile":"reminders-sms","to":{"phone":"+15555550100"},"template":{"id":"appointment-reminder-sms","version":"1"},"locale":"en","data":{"name":"Ada","day":"2026-10-01","office":"North"}}' |
  rstack notifications api /v1/messages --url "$ORIGIN" \
    --header @"$HEADERS" --idempotency-key first --input -
rstack dev stop "$RUN"
```

The run owns everything it starts: a PostgreSQL server, a pinned Mailpit container every `smtp`
provider sends to, a mock gateway every `http` provider sends to, and the Notifications runtime on a
`loopback-plaintext` listener. The containers publish on 127.0.0.1 only and carry the run's label,
so `stop`, TTL expiry and `stop --recover` remove them with the run. The mock gateway answers each
send with `queued` and about a quarter of a second later posts a delivery report, signed with the
run's callback key, to the runtime's callback route, so an SMS reaches `delivered` and an email
reaches `submitted` with its message in Mailpit. The run report lists each sink under `sinks`.

The run's secrets, generated `runtime.yaml`, audit journal and logs live in its own directory
outside the project, which the project never writes to. `rstack dev token RUN --as PERSON` signs a
short-lived bearer token for a person the plan names, carrying the access profile's scopes and
actor kind, with the key the run's runtime trusts. The tokens and the key are for this run only;
nothing about a run is a production posture. A plan that lists BReg and Notifications runs both against
one issuer. [Run a project with rstack dev](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/)
describes the plan, the sinks and the run report.

To run the runtime yourself, `notificationsctl init DIRECTORY` creates an editable
project with `notifications.yaml`, `providers/`, and `templates/`. Check that
project, then use `notificationsctl package PROJECT --output DIRECTORY` to write a
separate installed package with the shared checksum envelope, or
`notificationsctl package PROJECT --dry-run` to validate and report its digest
without writing (`--output` and `--dry-run` are mutually exclusive, and
exactly one is required). Keep the runtime configuration and secrets
outside the installed package. Copy `runtime.example.yaml`, set `package.root`
to the installed directory, and configure explicit listener addresses and
secret references:

```bash
notificationsctl init ./notices
notificationsctl check ./notices
notificationsctl generate templates ./notices \
  --output ./notices-template-contracts.json
notificationsctl package ./notices --output ./notices-installed
notificationsctl check --package ./notices-installed
notificationsctl check --runtime-config /abs/path/runtime.yaml
notificationsctl preview --runtime-config /abs/path/runtime.yaml \
  appointment-reminder 1 --locale fr \
  --data ./notices/templates/appointment-reminder/1/sample.json
notificationsctl plan --runtime-config /abs/path/runtime.yaml
notificationsctl apply --runtime-config /abs/path/runtime.yaml
notificationsctl status --runtime-config /abs/path/runtime.yaml
notifications --runtime-config /abs/path/runtime.yaml serve
```

`notificationsctl generate templates PROJECT --output FILE` validates the
editable project, then creates a deterministic `NotificationsTemplateContracts`
JSON document for another tool. It contains one entry per template version,
with its `id`, string `version`, sorted `locales`, and checked `schema.json`
value as `dataSchema`. The export is separate from the immutable
package inputs and never changes the package digest; an existing output file
is refused rather than overwritten.

Use local JSON Pointer references, such as `#/$defs/name`, in template data
schemas. The current schema validator does not support named anchors or dynamic
references.

`--data` names a JSON file, read relative to the directory the command runs
in like any other relative path; each template version's `sample.json`
serves. `notificationsctl plan` and `status` use the runtime credential in
read-only transactions. `notificationsctl apply` uses the migration credential to
apply pending migrations, grant a separate runtime role only the required
runtime access, and append the activation in one locked transaction. `serve`
refuses an unknown schema, a different database identity or package, stale
runtime grants, or a weakened split-role boundary. A package change takes
effect on restart after `apply`. Every
`notificationsctl` command takes `--format human|json` and exits 0 on success, 1
on a refusal, 2 on a usage error, and 3 when a file, secret, or database could
not be reached. A human failure is one `error[CODE] PATH: MESSAGE` line on
standard error with a `next:` line after it. A `--format json` report opens with
`ok`, `command`, and `status`, then names its format: `apiVersion` is
`id.registrystack.org/formats/notifications/ctl-report/v1alpha1` and `kind` is
`NotificationsCtlReport`. A failure lists `diagnostics`; a successful
`preview` is the exception and prints the HTTP preview's body unwrapped.
`examples/formats/ctl-report.json` is the report `check` writes for the
starter project.
`NOTIFICATIONS_LOG` accepts `error`, `warn`, or `info` and nothing else.
At the default `info` level each running process logs a warning when it
cannot reach a provider or the provider refuses sign-in. It logs the end
of each problem once a later attempt shows recovery. Each line names the
configured provider and a fixed reason code.

`notificationsctl messages list` and `show` report messages with the recipient
masked, each with its derived status and its dispatch state. The list gives the
total matching `--status` before `--limit`. The local `show` command includes
the reason for a failed or retried attempt as `reasonCode` in JSON. An older
attempt may have no recorded reason. A permanent code outside the known set
appears as `provider.permanent` to keep provider replies private.

`retry` requeues a message whose dispatch failed as a new generation,
`settle --outcome sent|not-sent` resolves a message whose outcome is
unknown, and `cancel` cancels a queued one; each is decided on the dispatch
state, so a submitted message the provider reported undelivered is not
retried. Each action previews without
`--apply`, and an applied action uses its own request/response audit stream. A failed audit
response after commit reports unavailable while the database effect stays
authoritative. After recovery, inspect or retry according to the action
contract rather than assuming rollback. The
[configuration reference](https://docs.registrystack.org/reference/notifications-configuration/)
documents every key.

## Reuse an authored project

Use a fresh installation for v0.63.0. You can reuse the editable project from
Registry Messaging. Work in a copy of the source tree. Leave the earlier
installation, its database, installed packages and audit archive intact.
Do not start Notifications against a Messaging database or replay sends from it.

In the copy, rename `messaging.yaml` to `notifications.yaml`. Set each
`apiVersion` to `id.registrystack.org/formats/notifications/` followed by the
suffix in the table. Use the corresponding `kind`.

| File | Suffix | Kind |
|---|---|---|
| `notifications.yaml` | `project/v1alpha1` | `NotificationsProject` |
| `providers/ID/provider.yaml` | `provider/v1alpha1` | `NotificationsProvider` |
| `templates/ID/VERSION/template.yaml` | `template/v1alpha1` | `NotificationsTemplate` |

For the starter, replace `messaging:send` and `messaging:operate` with
`notifications:send` and `notifications:operate` in `requiredScopes` and the
issuer's grants. Issue tokens for those scopes. Review custom scopes, template
IDs, scripts and message content with their owners. Use `notifications` in the
dev plan and check any binary overrides (`RSTACK_NOTIFICATIONSCTL_BIN`,
`RSTACK_NOTIFICATIONS_BIN`, `NOTIFICATIONS_BIN`).

Test the copy with local sinks. Check the source, compare the dry-run digest
with the built package digest and verify the installed directory.

```bash
notificationsctl check ./notices
notificationsctl package ./notices --dry-run
notificationsctl package ./notices --output ./notices-installed
notificationsctl check --package ./notices-installed
```

Start from [the runtime example](examples/starter/runtime.example.yaml)
with `kind: NotificationsRuntimeConfig` and
`apiVersion: id.registrystack.org/formats/notifications/runtime/v1alpha1`.
Set `package.root` to the absolute installed directory and
`package.expectedDigest` to the verified digest. Configure a fresh PostgreSQL
database, its `identity.databaseId`, roles, secrets and a separate audit directory.
Verify the issuer, audience, grants, callback endpoint and provider credentials
before allowing sends.

With file audit, collect the service file and the operator file beside it.
For `audit.ndjson`, `notificationsctl` writes `audit.messagingctl.ndjson`.
Archive both active files and all sealed segments before local retention
expires. Keep readers for archived `registry-messaging-audit/v1` entries
alongside the reader for `registry-notifications-audit/v1`.

```bash
notificationsctl check --runtime-config /abs/runtime.yaml
notificationsctl --format json plan --runtime-config /abs/runtime.yaml
```

Stop on a refusal. Check the database target and identity, or verify the
package against its digest pin. Never drop the pin to clear a refusal.
On a fresh database, expect `activeDigest` to be null and `databaseId` to be
`not-recorded`. Stop if the plan shows an existing activation. Review
`packageDigest`, `pendingSchemaVersions` and the role grants before approving
the initial activation.

```bash
notificationsctl apply --runtime-config /abs/runtime.yaml
notificationsctl --format json status --runtime-config /abs/runtime.yaml
```

Confirm that `active.packageDigest` and `active.databaseId` match the runtime
file and `grantsCurrent` is true before starting the service.
Check `/ready` for HTTP 200. If a send has an unknown outcome, keep the original
request and `Idempotency-Key`. Check the [original receipt](#observe-an-original-receipt)
and [settle the attempt](https://docs.registrystack.org/operate/notifications/#settle-an-unknown-outcome)
with evidence from the provider. A submission does not prove delivery.
After a database restore, [park potentially sent messages](https://docs.registrystack.org/operate/advanced/back-up-and-restore/#restore-registry-notifications)
before the first restart.

## HTTP contract

`generated/registry-notifications.openapi.json` is the contract; it is generated,
never hand-edited. The
[Registry Notifications API contract](https://docs.registrystack.org/reference/apis/registry-notifications/)
describes the routes, limits and problem codes, and the
[configuration reference](https://docs.registrystack.org/reference/notifications-configuration/)
lists every runtime key.

## Verification

```bash
cargo build --locked -p registry-notificationsctl
products/notifications/scripts/check-checkpoint.sh
products/notifications/scripts/check-contracts.sh
NOTIFICATIONS_TEST_DATABASE_URL=<disposable database> cargo test --locked \
  -p registry-notifications --features postgres-test --test postgres_migrate
NOTIFICATIONS_TEST_DATABASE_URL=<disposable database> cargo test --locked \
  -p registry-notifications --features postgres-test --test postgres_package
NOTIFICATIONS_TEST_DATABASE_URL=<disposable database> cargo test --locked \
  -p registry-notifications --features postgres-test --test postgres_messages
NOTIFICATIONS_TEST_DATABASE_URL=<disposable database> cargo test --locked \
  -p registry-notifications --features postgres-test --test postgres_dispatch
NOTIFICATIONS_TEST_DATABASE_URL=<disposable database> cargo test --locked \
  -p registry-notifications --features postgres-test --test postgres_callbacks
NOTIFICATIONS_TEST_DATABASE_URL=<disposable database> cargo test --locked \
  -p registry-notifications --features postgres-test --test postgres_retention
NOTIFICATIONS_TEST_DATABASE_URL=<disposable database> cargo test --locked \
  -p registry-notificationsctl --features postgres-test --test postgres_messages_cli
products/notifications/scripts/test-dev.sh
products/notifications/scripts/test-dev-shared-issuer.sh
uv run --no-project --with PyYAML==6.0.2 python3 products/platform/scripts/test-rstack-dev.py \
  --bin-dir "$CARGO_TARGET_DIR/debug" --scratch-parent "$TMPDIR" --notifications
```

The checkpoint runs the database-free checks: dependency direction,
database-suite isolation, the contract validator and its tests, the generated
artifact drift test, `notificationsctl init` against the published starter,
`notificationsctl check` over the starter, a pinned digest, and five refusals,
`notificationsctl preview` byte stability, and `notificationsctl messages` refusing a
malformed id and an unreachable database. `test-dev.sh` needs Docker: it
starts `rstack dev` on a starter whose SMS provider is the example mock
provider, sends one email and one SMS, requires the SMS to be `delivered`
through one applied signed callback and the email to be `submitted` with one
message in Mailpit, and requires the stopped session to leave no container.
`test-dev-shared-issuer.sh` uses a fixture-owned ThunderID issuer and verifies
exact audience, operator submit refusal, SMS delivery, and one email in
Mailpit. It starts a fresh Notifications run after issuer key rotation to verify
key loading and refusal of stale tokens. That restart exercises fresh-start
key loading only. Live JWKS refresh and issuer outages are outside this journey.
The harness's `--notifications` mode needs Docker: it runs the starter under `rstack dev` with no other
product, requires the journey's SMS to reach the run's gateway, sends an email that reaches the
run's Mailpit, and requires the stopped run to leave no container.
Each PostgreSQL suite works in its own schema inside the database the
URL names and fails, rather than skipping, when the URL is absent. A test
binary that skips because its database is absent is not database
verification.

Regenerate the committed artifacts with:

```bash
cargo run -p registry-notifications --features schema --example runtime-schema -- \
  --output products/notifications/generated/runtime
cargo run -p registry-notifications --features schema --example authoring-schema -- \
  --output products/notifications/generated/authoring
cargo run -p registry-notifications --features schema --example openapi -- \
  --output products/notifications/generated
```

## Observe an original receipt

`POST /v1/messages/receipt` accepts the original request body and
`Idempotency-Key`. The caller authenticates as for any Notifications route: its
client resolves to an access profile, the token carries that profile's
required scopes, and the profile's `principalClaim` names the owner
principal. The route returns `200` with the retained original success
receipt only to the verified issuer and principal that submitted under the
key, for the same request. It needs no sender profile or template permission,
does not count against the caller's rate or daily limit, and never renders,
submits, dispatches, or writes anything. A caller resolving to another
principal cannot observe the receipt. `409 receipt.unresolved` covers
unavailable evidence such as a missing, expired, or changed receipt and does
not prove that no effect occurred.

To bind ownership to the token's subject, configure the caller's access
profile with `principalClaim: sub`. A profile that names another claim owns
its receipts under that claim's value, and cannot substitute a different
principal to observe one.

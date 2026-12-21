# Payment-gated service issuance

This synthetic example keeps the authoritative fee and issuance decision in
BReg while the Payment Adapter owns provider identifiers, retries, pending or
unknown outcomes, and its receipt-reporting journal in PostgreSQL. It does not
turn BReg into a provider queue.

`create-fee-bill` applies the service-owned `synthetic-licence-fee` tariff. It
creates one bill at version 1 for USD 25.00, represented exactly as 2500 minor
units with currency scale 2. The unique
`(institution-id, service-id, request-id, bill-version)` constraint prevents
a fresh workflow from creating another initial bill or a duplicate version. The BReg record
root UUID is the payment protocol's `billId`. The `bill-version` field is the
protocol's positive domain `billVersion`; it is not the BReg record revision or
HTTP condition.

Every Action that changes an existing bill also requires BReg target
conditions captured immediately before the attempted transition. That opaque
condition carries the current BReg document revision and prevents a concurrent
mutation from committing against a stale read. It is deliberately separate
from the service-owned `bill-version`, which remains an explicit Action input
and exact stored-field guard.

The authorised service supplies `bill-digest` as its opaque commitment to the
frozen bill facts. BReg requires exactly 64 characters, stores it, and compares it
exactly in every later Action. BReg does not recompute SHA-256 or RFC 8785 JCS.
The Adapter must independently hash and retain its full exact intent snapshot,
and the binding and receipt Actions compare every financial and identity fact
even when the digest matches.

## Guarded state transitions

The bill moves only through these Action-owned transitions:

1. `create-fee-bill`: absent to `due-unbound`.
2. `bind-payment-attempt`: `due-unbound` to `attempt-bound`, atomically
   freezing `payment-attempt-id` and `provider-binding-revision` before provider
   dispatch.
3. `record-payment-receipt`: `attempt-bound` to `paid`, after exact comparison
   of institution, service, request, tariff identity/version/digest, payer,
   payer financial address, bill version and digest, amount, currency, scale,
   simulation flag, payment attempt, and provider binding.
4. `issue-paid-service`: `paid` to `issued`, using only `billId`, expected
   `billVersion`, `requestId`, `paymentReceiptId`, and a new `issuanceId`. The
   Action reads the authoritative stored state and cannot replace or reassemble
   provider evidence.

No access profile has CRUD Create or Patch authority. Only the issuance service
can create the initial bill and issue the service. Only the Payment Adapter can bind an
attempt or report a receipt. One Adapter credential can carry both exact
scopes while selecting the separate binder and reporter profiles. The Adapter
can instead act as two clients: `payment-binder` holds only the bind scope and
`payment-reporter` holds only the receipt scope. The binder profile admits
only `payment-adapter` and `payment-binder`, and the reporter profile only
`payment-adapter` and `payment-reporter`, so the binder cannot report a
receipt and the reporter cannot bind. Both Adapter profiles read and act only
on bills whose `institution-id` equals the caller's `registry_institution`
claim. The Coordinator profile is read-only and citizens
have no profile. Once an attempt is bound, Adapter outcomes `pending` and
`unknown` both remain BReg `attempt-bound`; neither creates a route to bind a
second attempt. An exact retry uses the original BReg idempotency key. A new
idempotency key cannot replace the binding or receipt because the state guard
has already advanced.

## Continue after the payer cancels or declines

The original bill stays `attempt-bound` for its lifetime. Keep its attempt,
provider revision and failure history. Never delete the reservation to try again.

1. The original collection service reads status from the Adapter. After a
   confirmed `payer-cancelled` or `payer-rejected`, retry the collection
   request with the original bill and key. With `registry.failureReport`
   configured at binding, the Adapter reports the stored decision under
   `payment-decision-reporter`. Readback must match the unpaid binding.
   The report blocks a later receipt on that bill and grants no issuance.
2. The billing service reads the same record as `billing-successor`. Recheck
   the applicant's current authority before offering another payment. If
   `payerDecision` is absent, stop. A redirect, pending status, unknown outcome,
   expiry or generic failure cannot authorise another bill.
3. If `successorBillId` exists, resume that bill. Otherwise invoke
   `succeed-fee-bill` with the exact stored inputs and fresh target conditions.
   The plan creates a distinct `due-unbound` bill at the next version and links
   the original in one transaction. All copied fields and the link are
   restricted because the plan handles restricted payer data. The bill
   digest commits to the same frozen facts across versions.
4. After a lost response, replay the exact key, body and conditions. On a
   stale condition or a guard refusal, read the predecessor again. Follow
   the stored link or reconcile the mismatched facts before proceeding.
   Only a confirmed receipt for the successor can release the service.

Each failed version can have at most one successor. For example, after a
cancellation on version 1 and a decline on version 2, the application can
continue on version 3. Both earlier versions retain their own decision and
link. A second decision with a fresh key receives `412 precondition.failed`
under the invoke-only reporting grant. The receipt reporter sees
`412 action.guard-failed` with `decision-already-recorded` for a late receipt.

The decision reporter may invoke only its own Action within its institution.
BReg trusts this client to attest the provider decision. Keep its credential
separate from the binder, receipt reporter and billing service. Neither
Adapter nor Coordinator receives the billing service credential.

## Action routes and inputs

- `POST /v1/actions/create-fee-bill?accessProfile=service-biller`
- `POST /v1/actions/bind-payment-attempt?accessProfile=payment-adapter-binder`
- `POST /v1/actions/record-payer-decision?accessProfile=payment-decision-reporter`
- `POST /v1/actions/succeed-fee-bill?accessProfile=billing-successor`
- `POST /v1/actions/record-payment-receipt?accessProfile=payment-adapter-reporter`
- `POST /v1/actions/issue-paid-service?accessProfile=service-issuer`

The exact receipt can be recovered through the normal
`GET /v1/records/service-fee-bills/{billId}` route with
`payment-adapter-reporter`. The read includes `payerDecision` when present.

The HTTP input contracts use these authored camel-case names:

- `create-fee-bill`, profile `service-biller`, client `issuance-service`, scope
  `registry:fee-bill:create`: `institutionId`, `serviceId`, `requestId`,
  `payerId`, `payerFinancialAddress`, `billDigest`, `simulation`.
- `bind-payment-attempt`, profile `payment-adapter-binder`, client
  `payment-adapter` or `payment-binder`, scope `registry:payment-attempt:bind`: `billId`,
  `billVersion`, `billDigest`, `institutionId`, `serviceId`, `requestId`,
  `tariffId`, `tariffVersion`, `tariffDigest`, `payerId`,
  `payerFinancialAddress`, `amountMinor`, `currency`, `currencyScale`,
  `simulation`, `paymentAttemptId`, `providerBindingRevision`.
- `record-payer-decision`, profile and client `payment-decision-reporter`,
  scope `registry:payment-decision:report`, takes `billId`, `billVersion`,
  `billDigest`, `paymentAttemptId`, `providerBindingRevision` and `payerDecision`.
- `succeed-fee-bill`, profile `billing-successor`, client `billing-service`,
  scope `registry:fee-bill:succeed`, takes every bind input and `payerDecision`.
- `record-payment-receipt`, profile `payment-adapter-reporter`, client
  `payment-adapter` or `payment-reporter`, scope
  `registry:payment-receipt:report`: every bind input
  plus `paymentReceiptId`, `providerReference`, and `receiptDigest`.
- `issue-paid-service`, profile `service-issuer`, client `issuance-service`,
  scope `registry:paid-service:issue`: `billId`, `billVersion`, `requestId`,
  `paymentReceiptId`, `issuanceId`.

The successor Action returns `successor`. The other Actions return `bill`. Exact readback uses profile `payment-adapter-reporter`, client
`payment-adapter` or `payment-reporter`, and scope
`registry:payment-receipt:report`. The read-only
Coordinator profile is `coordinator-bill-reader`, client
`service-coordinator`, scope `registry:fee-bill:read`; it receives no Action
permission.

## Payment protocol mapping

| BReg field | Payment protocol field |
| --- | --- |
| record root UUID | `billId` |
| `bill-version` | `billVersion` |
| `amount-minor`, `currency`, `currency-scale` | exact `Money.value`, `currency`, `scale` |
| `payment-attempt-id` | `collectionId` |
| `provider-binding-revision` | `bindingRevision` |
| `simulation` | `simulation` |
| `payment-receipt-id` | `receiptId` |
| `provider-reference` | `providerReference` |

The Adapter converts minor units to canonical decimal text without binary
floating point. The fixture bounds positive minor units and bill versions to
9,007,199,254,740,991, matching the payment protocol's portable JSON integer
limit. Adapter provider configuration must independently allow the bill's
currency and currency scale before dispatch; the BReg Actions then require
those frozen values to remain exact.

`payer-financial-address` is a frozen synthetic provider address of at most 30
printable ASCII characters. BReg enforces that persisted pattern and exact
comparison, while the Adapter validates the provider-specific address grammar.
`receipt-digest` is exactly 64 lowercase hexadecimal characters, representing
the Adapter's SHA-256 commitment to its exact receipt object. `payerFiBic`
remains in the provider connection configuration and is not a bill fact.

## Synthetic and live operation

The authored journey uses `simulation: true` and synthetic references. BReg
freezes and compares that flag, so a receipt with a different flag cannot
satisfy the bill. BReg trusts the restricted Adapter reporter for provider
facts and cannot detect a compromised reporter relabelling synthetic data.
Live rejection therefore also belongs to Adapter configuration: a live binding
must refuse the simulator or any receipt marked as simulation before invoking
the BReg reporter Action.

Validate the authored project and its journey with the pinned `bregctl` build
for this branch:

```sh
bregctl check products/breg/examples/payment-fee-issuance
```

The 35-step journey covers duplicate bill creation, unauthorised binding and receipt
reporting through missing scopes (refused at admission with `403
profile.not-authorized`, the same answer for a bill that does not exist), changed bill/version/amount/attempt facts,
simulation mismatch, exact idempotent recovery, pending or unknown guards,
a mismatched decision attempt and a successor without a recorded decision,
receipt readback, and single-use issuance. Its bind steps run as
`payment-binder` and its receipt steps as `payment-reporter`. A second,
seven-step journey creates a bill for another institution. The binder,
receipt reporter and billing service cannot read it. The binder, decision
reporter and billing service cannot obtain target conditions for it. The journey
reader intentionally refuses a requester client outside the selected profile
even for an expected 404, so native acceptance separately probes the
Coordinator credential and an unauthenticated citizen against the Adapter
and successor Actions. It checks each restricted client against all three
other Actions. Compiler validation does
not prove PostgreSQL uniqueness, authorization, transaction atomicity, or
idempotent replay; those require the native real-PostgreSQL fixture run.

## Native acceptance and runtime handoff

[`run-native.sh`](run-native.sh) is the maintained synthetic acceptance helper.
No CI lane runs it: a maintainer runs it, then the Adapter's
[joined acceptance](../../../adapter/examples/payment-collections/README.md#run-the-native-acceptance),
before a release that changes payments.
It requires a caller-owned TLS PostgreSQL cluster and absolute paths supplied
through these environment variables:

- `PAYMENT_FEE_BREGCTL_BIN`: the pinned normal `bregctl` executable.
- `PAYMENT_FEE_BREG_BIN`: the matching normal `breg` executable.
- `PAYMENT_FEE_DATABASE_ADMIN_URL`: an administration URL for the isolated
  cluster with one TCP host, one database, and only an `sslmode` query
  parameter. Use `verify-full`. The legacy input spellings `require` and
  `verify-ca` are still accepted and run as `verify-full`. Supply valid UTF-8
  URI components and percent-encode reserved characters. An omitted port
  means `5432` for every connection. Inject credential-bearing values without
  placing them in shell history.
- `PAYMENT_FEE_POSTGRES_CA_FILE`: the PEM trust root for that server.
- `PAYMENT_FEE_ACCEPTANCE_ROOT`: an existing private directory under which the
  helper may create `payment-fee-issuance/runs/`.
- `PAYMENT_FEE_DYLD_FALLBACK_LIBRARY_PATH`: optional macOS dynamic-library
  directory required by the pinned binaries.
- `PAYMENT_FEE_DYLD_LIBRARY_PATH`: optional macOS dynamic-library directory
  for a preserved binary whose FIPS library is referenced through `@rpath`.
- `PAYMENT_FEE_LISTENER`: optional `127.0.0.1:PORT` override. Otherwise the
  helper chooses an available loopback port.
- `PAYMENT_FEE_KEEP_RUNNING`: optional `0` or `1`, default `0`. Set it to `1`
  for a joined Adapter and Coordinator run that must retain BReg after the
  helper publishes its handoff.
- `PAYMENT_FEE_BREG_FEATURE_PROFILE` and
  `PAYMENT_FEE_BREGCTL_FEATURE_PROFILE`: optional bounded provenance labels,
  default `unspecified`. Set these from the pinned build metadata rather than
  inferring compile-time features from a filename.

All five administrative `psql` calls and all native BReg connections use the
same host, port, and run-local copy of the supplied CA. Both clients require
TLS and verify the certificate for that host. Administrative calls clear
`PGSERVICE`, `PGHOSTADDR`, and `PGPORT`, disable GSS encryption, and set a
10-second libpq connection timeout and a 30-second deadline per call. They
skip psql startup files and password prompts and report a fixed failure if
the command fails or times out. A URL password is passed in the psql child
environment, which privileged local processes may be able to inspect. An
omitted user or password retains libpq's normal identity and password defaults.

The helper creates unique schema-test and runtime databases, with separate
non-administrative migration and runtime roles. It preserves all existing
databases and services and deliberately does not delete its own databases or
roles after a run. It executes `check`, `project action-test`, `test`,
`package`, `plan`, `apply`, and `status`, then starts the matching `breg`
process. Every command report is retained under the private run directory.
The private `reports/binary-provenance.json` and handoff record each binary's
absolute path, SHA-256 digest, version output, and supplied feature-profile
label.
With `PAYMENT_FEE_KEEP_RUNNING=1`, the helper prints the completed handoff and
then waits in the foreground for its own BReg child. Keep that terminal or
managed session open for the joined run. Sending `TERM` or `INT` to the helper
forwards the signal only to that owned child PID and waits for it to finish.
Closing the retained terminal can send `HUP` to the helper. Because its
`nohup`-launched child ignores `HUP`, the helper deliberately maps parent
`HUP` to child `TERM`, then waits for that same owned PID to finish. The
default `0` preserves the non-waiting handoff behavior.

On success, the helper prints only the path to its owner-readable
`handoff.json`. The stable pointer
`payment-fee-issuance/latest-run` contains the private run-directory path. The
handoff names the loopback base URL, package root and digest, schema
fingerprint, runtime configuration, process ID file, action routes and
profiles, selected helper lifetime mode, and these credential references:

- `secrets/payment-adapter-token`: client `payment-adapter`, purpose
  `payment-processing`, with only `registry:payment-attempt:bind` and
  `registry:payment-receipt:report`.
- `secrets/payment-binder-token`: client `payment-binder`, purpose
  `payment-processing`, with only `registry:payment-attempt:bind`.
- `secrets/payment-reporter-token`: client `payment-reporter`, purpose
  `payment-processing`, with only `registry:payment-receipt:report`.
- `secrets/payment-decision-reporter-token` grants `payment-decision-reporter`
  only `registry:payment-decision:report` for `payment-processing`.
- `secrets/billing-service-token` grants `billing-service` only
  `registry:fee-bill:succeed` for `service-billing`.
- `secrets/issuance-service-token`: client `issuance-service`, purpose
  `service-issuance`, with only `registry:fee-bill:create` and
  `registry:paid-service:issue`.
- `secrets/service-coordinator-token`: client `service-coordinator`, purpose
  `service-orchestration`, with only `registry:fee-bill:read`.

These are synthetic acceptance credentials, not deployment credentials. The
helper generates a run-local Ed25519 key and static JWKS, writes every key and
token owner-only, and issues JWTs for at most 7,200 seconds. Tokens bind the
configured issuer and audience plus `client_id`, `sub`, `jti`,
`registry_actor_kind`, `registry_principal`, `registry_purpose`, and the exact
space-separated `scope` claim. Every Adapter and billing service token also carries
`registry_institution: institution-a`. The Coordinator receives no bind or
receipt scope. The issuer entry declares `actorKind: service`, because every
client it signs for is a service; without it, a token that grants no scope is
identity-only and the missing-scope steps cannot run. The runtime additionally
checks cross-role admission refusals for the Adapter, billing service and
Coordinator with `403 profile.not-authorized`, and that an unauthenticated caller
receives `401`.

The schema test uses one-scope token files for each Action profile, including
the split `payment-binder` and `payment-reporter` tokens, so every journey
step proves its declared authority without relying on a broader combined
runtime credential.

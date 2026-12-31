# Registry Evidence changelog

## Unreleased

- Before upgrading, check the first segment of each subject's `valueClaims`
  paths. Rename any protocol or issuer-owned root at the issuer and in the
  authority document, then validate the replacement authority. `sub` and
  `identity` stay valid, as do paths such as `identity.person_id`.

- BREAKING: For the opt-in [private operations profile](fixtures/private-operations/README.md),
  upgrade the embedding and client together. Send the approved fingerprint
  as `expectedGeneration` alongside the original request. Check `generation`
  on every reply and receipt, including a reply reporting no operation.
  Keep the original generation for outstanding operations. Confirm with
  `cargo test --locked -p registry-evidence-client private_operations_verify_generation_on_absence_and_receipts`.
  The shipped delivery binary leaves this profile disabled.
- A `protocol` error of the Evidence client for a private operation carries the
  `code` with which the owner refused. Without a code, the answer can be the page
  of a proxy, and the client no longer advises to upgrade the owner.

- The client of the opt-in [private operations profile](fixtures/private-operations/README.md)
  now accepts a receipt whose `verifiedAt` lies up to 60 seconds ahead of its
  own clock. `Receipt::usable_at` follows the same rule. A later `verifiedAt`
  is reported as a verification error of time instead of a protocol error, so
  a caller can ask again. The exclusive `usableUntil` stays exact.
- BREAKING: `listener.tlsTermination` is now required in the runtime files of
  `evidence-oid4vci` and `evidence-oid4vp`, and both services refuse a
  `listener.bind` that it does not allow, with `evidence.oid4vci.public-bind`
  or `evidence.oid4vp.public-bind`. The files now state where the unencrypted
  listener sits. v0.62.0 refuses the new member, so change each binary and its
  runtime file together, including on rollback.

  1. For a loopback `bind`, add `tlsTermination: loopback-plaintext`.
  2. For a private address behind your TLS proxy, add
     `tlsTermination: operator-controlled-upstream`.
  3. For `0.0.0.0` or `[::]` in a private container network, add
     `tlsTermination: operator-controlled-upstream` and
     `networkExposure: container-private`.
  4. Move a public address to one of these layouts.

  Confirm with `evidence-oid4vci check --runtime-config FILE` and
  `evidence-oid4vp check --runtime-config FILE` of the new release.

  `evidence-oid4vci`, before:

  ```yaml
  listener:
    bind: 127.0.0.1:8090
  ```

  After:

  ```yaml
  listener:
    bind: 127.0.0.1:8090
    tlsTermination: loopback-plaintext
  ```

  `evidence-oid4vp` in a container, before:

  ```yaml
  listener:
    bind: 0.0.0.0:8095
  ```

  After:

  ```yaml
  listener:
    bind: 0.0.0.0:8095
    tlsTermination: operator-controlled-upstream
    networkExposure: container-private
  ```

- BREAKING: `allowedClients` is now required in every entry of
  `authentication.oidc.issuers` in an `EvidenceTarget`. `evidencectl` refuses a
  target without it, with `config.missing-key`. A package that is already built
  is not affected, because its bundle states the decision. v0.62.0 also reads
  the member, so you can add it before you upgrade.

  1. In each `target.yaml` and `local-target.yaml`, list the client identifiers
     that each issuer entry admits. Include every client named in
     `requesterClients` of the target's authority file.
  2. To keep admitting every client, write `allowedClients: unrestricted`. The
     package is then the same as before. `check` reports the setting as
     `platform.posture.unrestricted-clients`.
  3. A project from `evidencectl init` without `--transport` or `--openapi`
     now lists `example-caller`. Add the client of each person you add to
     `dev.yaml`.
  4. `evidencectl init` with `--transport` or `--openapi`, and
     `evidencectl target new --local`, write `allowedClients: unrestricted`,
     because they know no client yet. List your clients before you use such a
     target outside local development.

  Confirm with `evidencectl check PROJECT --target FILE`.

  Before:

  ```yaml
  authentication:
    oidc:
      issuers:
        primary:
          issuer: https://issuer.example.org
  ```

  After:

  ```yaml
  authentication:
    oidc:
      issuers:
        primary:
          issuer: https://issuer.example.org
          allowedClients: [records-reader]
  ```

- Fixed: `evidence check` accepts a runtime file whose
  `sourceConnections.<name>.id` is a `${...}` expression that the check does not
  fill. Before, it refused the file because the expression differs from the
  name. A refusal of the value now points at `id`.
- Fixed: the language server no longer reports a compiled package as an authored
  project of the wrong kind.
- Fixed: `credentialForHolderKey` in the Node.js client refuses a position that
  is not a whole number, as a `configuration` error. Before, `1.5` and
  `2 ** 32 + 1` read as 1 and answered another holder key's credential.
- `evidence check-policy` and the verify commands refuse a verification policy
  or holder-bound verification policy whose text the published contract refuses,
  with `evidence.policy.invalid-text` at the member. It covers the pinned URIs,
  the purpose, the configuration revision, the nonces, the subject role and
  binding, the output handle and the key thumbprints. Before, `check-policy`
  accepted such a policy, and verification then refused every credential under it,
  also for an entry of `revokedKeyIds` that is no thumbprint.
- `evidence` refuses a package whose bundle has an access-token issuer or JWKS
  URI above 512 characters, or an empty OAuth `scope`, `audience`, `resource` or
  `clientAssertionAudience`, or one above 512 characters, in a reviewed source
  connection. The published bundle schema already refused them.
- `evidence-oid4vp` refuses a policy list outside its published size with
  `evidence.oid4vp.invalid-count`: 1 to 8 `credentials`, 1 to 16 `vctValues`,
  1 to 4 `trustedAuthorities` with 1 to 16 `values` each, and 1 to 2
  `acceptedResponseEncryption`. Split a longer list over several policies.
- `evidence check` names a source connection `baseUrl` with a query or fragment,
  and `evidencectl check` a target with no issuer. Before, only a later step
  refused them.
- `evidencectl source mock` refuses a dataset name in a plan that is no local
  identifier.
- Fixed: `evidence-oid4vci` and `evidence-oid4vp` say why the audit file cannot be
  opened, for example that another process holds it or that a permission is missing.
  Before, every cause read the same.
- A refusal of the `audit` block of `evidence-oid4vci` or `evidence-oid4vp` states the
  rule and what to write instead. A missing `path` or `retentionDays` is reported at
  `/audit`, with its line. The codes stay the same.
- Fixed: when Evidence refuses an audit file name, for example one that ends in
  `.lock`, the fix states the rule the name breaks. Before, it asked for an absolute
  path.
- Fixed: a migration of the credential status ledger stops after 5 seconds when
  another session holds a lock on one of its tables. Before, it could wait without
  limit and block every query that came after it. The log names the lock. End the
  other session and start Evidence again. Nothing is changed until then.
- A failing fixture case names why its acquisition stopped: the header that
  differs from the recorded request, the pack script that failed, or the schema
  and member the data does not satisfy. It prints no value.
- The refusal for a source's undeclared 404 links to
  [the pack steps that answer `no-match`](https://docs.registrystack.org/configure/adapter-routes/#answer-no-match-for-a-404).
- A lookup whose value a source's request path cannot carry is no longer logged
  and counted as a changed source response, nor counted in
  `evidence_source_requests_total`. The operator log says that no source request
  was sent. The caller still receives `source.unavailable`.
- `evidencectl ask` says that Evidence received too many requests when it answers
  429, instead of sending the reader to check grants.
- `evidencectl verify` says which check refused the response: a file that is not
  a response, an untrusted key, a signature or disclosure that does not match,
  another request, an expired response, or a wrong `--context` file. It prints
  no value from either file.
- When Evidence refuses a compiled definition, for example for an
  `observationTimezone` that is not an IANA time zone, `evidencectl test` and
  `package` name that definition in `evidence.yaml` with the code
  `evidence.definition.invalid`, not the target's `publication` member. The file
  path is also right when the project is given by a relative path.
- `evidencectl artifact inspect` refuses a relative `audit.path`, as the service
  does.
- `evidence doctor` and `check --require-runtime-dependencies` name the part that
  is unavailable: the token issuer's key set, the signer, or the source whose
  credential, extract or connection is not usable, with the matching next step.
- Metrics count the four credential status operator routes under their own names,
  not as `unmatched`.
- `evidencectl check` refuses a definition whose `representations` its
  `subjectBinding` does not offer, at its own file and line, without a target.
- An Evidence client made from a profile refuses `prepare`, `send`,
  `request_and_verify`, `discover` and their batch and holder-bound forms with a
  configuration error before it sends anything. It sent placeholder text as the
  access token, and the 401 looked like a wrong key. Use `request`, or build the client with its token and trusted
  keys.
- The Evidence OID4VCI refusal of a zero listener port says which port to bind
  when a TLS proxy serves the published origin.
- `evidencectl` help offers `--format junit` only for `test` and `fixtures run`, the
  commands that accept it.
- After a rotation of the status pseudonym key, a suspended credential issued
  under the earlier key appears in the pending reinstatements list again when
  its source reports valid. The next source change or reconciliation run that
  reports on a person moves that person's live entries to the current key,
  also for entries an earlier release left behind.
- The status ledger registers the highest `credentialStatus.pseudonymKeys`
  version that was used with it. A process whose `current` key has a lower
  version does not start. If it is already running, it issues no credential
  with status, answers 503 to source changes, and a reconciliation run that
  starts after the rotation fails without a change. Stop every process before
  a rotation, and do not go back to the earlier runtime file after one.
- A reconciliation run stops with `guard-stopped` (exit 4) and changes nothing,
  whatever the percentage, when it would suspend a valid credential as absent
  and its key ring lacks the pseudonym key that credential is under. The report
  and the audit record name the versions in `guard.missingPseudonymKeyVersions`.
  Restore the key under `retained`, or accept the count with `--accept-guard`.
  Startup and every `evidence credential-status` command warn about such a key.
- `GET /v1/operator/credential-status/pending` reads one page from the ledger
  for each request instead of the whole list.
- The first start, `evidence credential-status` command or
  `--require-runtime-dependencies` check of this release adds an index and a table to
  the `evidence_status` schema. Stop every process of the earlier release
  first, because v0.62.0 or earlier does not start with that schema. To go back to
  the release you came from without losing a status change, stop every Evidence
  process, run the statements below in the status database with the migration
  login, and start that release with the same key rings, including every
  `retained` key:

  ```sql
  BEGIN;
  DROP INDEX evidence_status.allocations_suspended;
  DROP TABLE evidence_status.pseudonym_key_versions;
  DELETE FROM evidence_status.schema_migrations WHERE version = 4;
  COMMIT;
  ```

  Do not restore an older status database instead: it can show a revoked
  credential as valid.
- Usage errors of `evidencectl` are consistent with those of the other
  operator CLIs. They name the declared argument that is wrong with its value
  name, list the accepted values or the range where these are declared, show
  the usage except when only a value was refused, and point to `--help`. They
  do not repeat what was typed as a value. Before, every mistake gave the same
  sentence.
- `evidencectl init` writes an `AGENTS.md` that leads an AI coding tool to the
  documentation of the installed version. You can edit or delete it. When a
  `service.yaml` already exists in the parent directory or in the directory
  given, `init` links to the steps that add the new project to that service.
- Fixed: local dates and times follow the current clocks. Evidence contained the
  time zone data of March 2025 and now contains IANA 2026f. The hour before or
  after midnight could give the wrong date in Morocco and Western Sahara since
  20 September 2026, in British Columbia, Alberta, the Northwest Territories,
  Manitoba and Cuba since 1 November 2026, and for one hour on each day that
  the clocks change in Moldova.
  Upgrade all replicas together. Assertions already signed do not change.

## 0.61.0

- BREAKING: `audit.retentionDays` (1 to 36500) is now required whenever
  `audit.destination` is `file` (or omitted).
- BREAKING: `sourceAcquisition.maximumDataOperations` is now capped at `100`,
  `sourceAcquisition.maximumResponseBytes` at `16777216`, and
  `source-endpoint-binding.attemptTimeoutMilliseconds` at `300000`.
- Admit all five JOSE access-token algorithms (`EdDSA`, `ES256`, `ES384`,
  `RS256`, `RS384`) consistently across Evidence runtime, authoring target
  bindings, and OID4VCI offer validation.

- BREAKING: Operator credential-status `Idempotency-Key` now accepts 1 to 256
  visible ASCII bytes (`0x21..=0x7e`), rejects duplicate headers, and answers
  `400 idempotency.key-invalid`.

- BREAKING: Omitting `authentication.oidc.issuers.<id>.assertionIssuers` now
  refuses exchanged access tokens carrying `registry_assertion_issuer` instead
  of accepting any authority. List each exchange client and its permitted
  assertion authorities under `assertionIssuers` (updated invariant `V1-I55`).
- BREAKING: `evidence-oid4vci` and `evidence-oid4vp` now refuse access tokens
  carrying `registry_assertion_issuer`. Neither has an `assertionIssuers`
  setting, so give their callers a token the issuer grants directly, without a
  token exchange. Tokens without the claim are unaffected.

- Import and review a linked Tracker status lookup separately from the
  existing single-read recipe. Synthetic examples also cover a repeated
  event search, household membership and residence across two registers.
  The public request and verification protocol are unchanged.
- An Adapter source projection can bind a generated script to an experimental
  `evidence` mapping with `projection.mapping`. The approved package covers
  the model, schema, script and source pack. An invalid child or reference
  stops projection before signing. Upgrade the authoring and runtime tools
  together before opting in. Existing handwritten projections need no change.

- The wallet delivery guide records how walt.id 1.3.1 and Inji Mobile
  v1.0.0-rc.1 handle suspended and revoked SD-JWT VC credentials.
- On PostgreSQL, the OID4VCI adapter refreshes the store-entries gauge every 30 s during periodic cleanup rather than on every request.
- Credential status for SD-JWT VC credentials follows the IETF Token Status
  List, pinned to draft-ietf-oauth-status-list-22
  (`products/evidence/contracts/status-list-profile.yaml`). Version 2 of the
  SD-JWT VC, holder-bound and OID4VCI profiles and of both verification policy
  schemas carry the status reference. A requirement may declare
  `credentialStatus: {}` and the runtime file takes a `credentialStatus`
  block with the status ledger's PostgreSQL database and two key rings. Such
  a requirement offers only SD-JWT VC representations. Every SD-JWT VC it issues carries a
  random entry in a status list that Evidence signs and serves at
  `GET /status/v1/lists/{list_id}`. The entry is written in the signing
  transaction, and a ledger failure answers 503 with nothing released.
  Startup creates the `evidence_status` schema with the migration URL and
  grants the runtime URL's login what it needs on its tables. A
  deployment without status behaves as before and needs no database. The
  credential status formats are new in v0.61.0 and may change.
- A version 2 verification policy checks a credential's status and takes an
  optional `credentialStatus` block (`whenUnavailable: refuse` by default).
  A list token is read up to 1 MiB. The one-call `verify_sd_jwt_vc` and
  `verify_sd_jwt_vc_presentation`, and retained verification (including
  `evidencectl verify`), fetch no list and judge the status unavailable under
  that rule. `evidence verify` and `evidence verify-presentation`
  read a saved list with `--status-list FILE` and print a `status:` line. The
  Rust client fetches the list once from the origin of the credential's `iss`,
  with no access token, no redirect and no cache. A version 1 policy still
  refuses any credential that carries `status`.
- A requirement may set `validitySeconds` up to ten years instead of one.
  Above one year without `credentialStatus`, `evidencectl check` warns with
  `evidence.project.credential-status-long-validity`, naming the definition,
  its validity and the remedies it can take (declare status where it offers
  only SD-JWT VC, or shorten the validity), and the check still passes: such
  a credential cannot be withdrawn before it expires.
- BREAKING: A refused `evidence serve` start now prints the diagnostic
  `check --require-runtime-dependencies` gives the same failure, with its
  code and fix, after the unchanged class line. A start refused for an
  unavailable dependency (the audit destination, secrets, sources, the
  signer, the call-context keys, rate limits or the status database) exits 3
  instead of 1. Other start refusals still exit 1. A supervisor or script
  that treats exit 1 as the only start failure must treat any non-zero exit
  as one.
- BREAKING: In `registry-evidence-verifier`, `StatusUnknown` is now
  `StatusUnavailable`, `StatusOutcome::Invalid` is `Revoked` and
  `StatusOutcome::Unknown` is `Unavailable`. Both verification policy
  documents gain an optional `credential_status` field. Rust code that builds
  either document with a struct literal adds `credential_status: None`, and
  exhaustive matches add the renamed variants and `VerificationError::Status`.
- `evidence credential-status suspend`, `revoke` and `reinstate` change status
  entries as a stated operator, by `--entry` or by subject, with a required
  `--operator-reference`, `--case-reference` and `--reason`. The ledger and
  audit keep only keyed references. `pending` lists suspended entries whose
  source now says valid, and `reinstate` approves them.
- Collect the separate audit stream for status changes and reconciliation
  commands. With file audit, ship `evidence.credential-status.jsonl` beside
  `evidence.jsonl`. With `stdout`, collect the commands' standard error.
  A second writer to the same file exits 3. `pending` opens no audit file.
- The same pending list, suspend, revoke and reinstate are served under
  `/v1/operator/credential-status/` when the runtime file lists clients in
  `credentialStatus.operatorClients`. Only a person through a listed client
  that the issuer's `clientActorKinds` declares human is admitted, and the
  ledger records the verified subject. A change takes an `Idempotency-Key`,
  and a repeat within 24 hours gets the first answer.
  `check` refuses a listed client no issuer declares human with
  `evidence.runtime.status-operator-not-human`.
- Under `/v1/operator/credential-status/` use `GET pending` to list entries
  and `POST suspensions`, `POST revocations` or `POST reinstatements` to
  change one. Handle both HTTP 409 responses.
  `idempotency.key-reused` means the same caller used the key for another
  body on that action. `credential-status.transition-refused` means the
  entry's current status prevents the change.
- Rust and Python clients add `pending_reinstatements`, `suspend_status_entry`,
  `revoke_status_entry` and `reinstate_status_entry`. Node.js exposes
  `pendingReinstatements`, `suspendStatusEntry`, `revokeStatusEntry` and
  `reinstateStatusEntry`. The TypeScript operations are `listPendingReinstatements`,
  `suspendCredentialStatus`, `revokeCredentialStatus` and `reinstateCredentialStatus`.
  Progressive verification results expose `credential_status()` in Rust,
  `credential_status` in Python and `credentialStatus` in Node.js. An assertion
  or a credential without a status reference has no status value
  (`None` in Rust and Python, `null` in Node.js). A verified
  credential with a reference reports `valid` or, if policy allows it,
  `unavailable`.
- `evidence credential-status reconcile` compares one requirement's entries
  with a complete source extract
  (`products/evidence/contracts/status-reconciliation-extract.yaml`). A run
  only suspends, stops with exit 4 when it would suspend more than the
  mapping's `maximumChangePercent` until a person reruns it with
  `--accept-guard <count>`, an upper bound for that one run. Evidence
  tries to remove the extract even on an early exit, including exit 4.
  Prepare a fresh extract for a retry. Each run writes a run audit record.
  `confirm-revoked-run` and `reinstate-run` record a person's decision on
  what a run suspended. The report counts credentials whose data may be
  newer than the extract, which a run leaves as they are, and lists by entry
  those that were already suspended when the source said revoked, which a
  person revokes one by one.
- Signed source changes at `POST /status/v1/source-changes`, from publishers
  listed in `credentialStatus.hookSources`, revoke only for a value the
  mapping names `revoked`. A tombstone only suspends, and no source change
  reinstates.
- The staleness clock of a requirement that declares `sourceChanges` starts
  when the serving process registers its mapping, so a deployment whose
  reconciliation never completes reports `credentialStatus: stale` once
  `stalenessBoundHours` passes. Evidence stops signing fresh lists until
  reconciliation brings every mapped source up to date.
- Once an hour, the serving process deletes a subject's source observations
  once the subject holds no live credential and
  `credentialStatus.observationRetentionDays` has passed. The default is the longer
  of 30 days and the minimum the extracts need. The same cleanup removes
  request idempotency claims older than 24 hours. After a pseudonym key
  rotation, observations are kept until the credentials under the earlier key
  have expired. Startup and `check` refuse a
  retention below what the deployment's extracts need with
  `evidence.runtime.observation-retention-below-floor`.
- To enable `credentialStatus` on the deployment target, choose the
  PostgreSQL database and separate `pseudonymKeys` and `holderDigestKeys`.
  Choose the publishers to accept in `hookSources` and any human operator
  clients in `operatorClients`. Review the defaults for opening a fresh list
  (`listMaximumAgeDays`, 30), publication (`publicationIntervalSeconds`, 300),
  list lifetime (`listLifetimeSeconds`, 86400) and source freshness
  (`stalenessBoundHours`, 36). `evidencectl package` copies the block into
  the runtime file. Check it with
  `evidence check --runtime-config FILE --require-runtime-dependencies`.
- BREAKING: `principalClaim`, `requesterTagsClaim`, `evidenceAudienceClaim`
  and `actorClaim` refuse a protocol claim (such as `azp`, `act`, `scope`,
  `nonce`, `scp` or `sid`) and an issuer-owned claim (`identity`,
  `registry_approver`, `registry_posture`, `registry_assertion_issuer` or a
  `registry_grant_*` name), with the same refusal as before.
  `principalClaim` may still be `sub`. Before upgrading, rename the claim at
  the issuer and in the bundle.
- BREAKING: The bundle and the authoring target no longer accept
  `authentication.oidc.claims`, and the OID4VCI runtime file no longer accepts
  `offers.claims`. Evidence and the OID4VCI service read the task-grant and
  contextual claims only under their fixed `registry_*` names
  (`registry_actor_kind`, `registry_purpose`, `registry_approver` and the six
  `registry_grant_*` claims), the names the Casework task-grant signer and the
  generated exchange write. Upgrade in this order: make the issuer write
  these names, or stop issuing task grants during the change; then delete the
  member from the target, rebuild the package, delete `offers.claims` from the
  OID4VCI runtime file, and upgrade. Once they are gone, a token that carries
  the grant under other names is not recognised as a grant: Evidence reads it
  as an ordinary token and the OID4VCI offer check no longer refuses it. A
  file that keeps either setting is refused with `config.removed-key`. The
  `evidence.generate-identity-facts.claim-name-unsupported` refusal of
  `evidencectl generate identity-facts` and the `offers.claims` refusal of
  `evidence-oid4vci generate identity-facts` are gone with the settings.
- `evidence-oid4vp`: when the issuer network policy refuses an issuer or a `jwksSource.uri`, the startup diagnostic now names the endpoint and the fix, never the address, under the existing codes. A `jwksSource.uri` on a cloud metadata or link-local address now refuses startup instead of the first key fetch (#2138).

## 0.60.0

- BREAKING: Definition and Output labels now require 1 to 256 characters
  per text. Authenticated callers see these labels for definitions they can
  use, even without wallet delivery. Before repackaging, remove empty labels,
  shorten any over the limit and move reviewer notes to `description`.
  [Update closed schema readers, Rust struct literals and exhaustive patterns](https://docs.registrystack.org/operate/advanced/upgrade-and-retire/#review-evidence-labels-before-repackaging).
  Review existing labels and identifiers for public use. OID4VCI 1.0 Final
  metadata publishes claim identifiers and labels, using readable definition
  IDs and Output names where labels are absent. The optional
  [wallet display settings](reference/authoring-projects/CONFIG.md#wallet-display)
  support translations, fact order, branding and `service.issuerDisplay`.
  Display changes preserve `configurationRevision`, the signed payload and
  Draft 13 metadata. They change the bundle digest, so repackage the project.
  If you run the adapter, stop it and discard outstanding offers before
  updating Evidence. Inspect the public metadata before restarting the adapter.

- BREAKING: Evidence reserves `subjectBinding` for the credential's binding mode.
  If a structured Output uses `subjectBinding` as its `sdJwtVc.claim`, choose
  another claim name before repackaging and update readers that use that name.

- BREAKING: `GET /v1/evidence-definitions` now requires `maximumAggregateBytes`
  on every primary and alternative selector, with no default. Upgrade Evidence,
  its clients, the wallet adapter and downstream services together. Refresh
  reviewed contracts and signed source pins using the
  [Evidence selector upgrade procedure](https://docs.registrystack.org/operate/advanced/upgrade-and-retire/#upgrade-evidence-selectors).

- BREAKING: In the Node TypeScript declarations, `EvidenceClientConfig` is now
  an exclusive union type alias requiring exactly one of `token` or
  `authorization` (instead of an interface with both optional), and
  `EvidenceExchangeAuthorizationConfig` forbids `grantId` with `firstParty` and
  requires `grantId: string` with `remote`, matching runtime rules. There are
  no runtime changes. Migration: omit `grantId` for `firstParty` contexts, pass
  it for `remote` contexts, and replace `interface ... extends EvidenceClientConfig`
  with a type intersection:

  ```ts
  // Before
  interface ServiceEvidenceConfig extends EvidenceClientConfig { deploymentName: string }
  // After
  type ServiceEvidenceConfig = EvidenceClientConfig & { deploymentName: string }
  ```

- `evidencectl status --runtime-config FILE` reports the package the runtime
  binds and the target-authority activation history, like `status` in the other
  products. The read-only offline command delegates to the version-matched
  `evidence` binary, verifies the package at `package.root` for its actual
  `packageDigest`, reports `authority: "unbound"` or `authority: "bound"` with
  `activeBindsPackage` and oldest-first `activations`, takes no locks and writes
  no audit entries, and leaves `evidence authority history --runtime-config FILE`
  (and `evidencectl runtime -- authority history --runtime-config FILE`)
  unchanged for inspecting committed history after package removal.

- BREAKING: Before upgrading, update closed audit readers to accept optional
  `callContext` and `traceId` on `access-attempt` records in
  `registry.evidence.audit/v3` and `registry.evidence.audit.request-batch/v3`.
  For `registry.evidence.audit.public-check/v1` access attempts, accept
  optional `traceId` only. Schema versions stay the same. Omit absent fields
  instead of writing `null`.
- BREAKING: Before upgrading, update closed audit readers to accept optional
  `record.traceId` on `registry-evidence-oid4vci-audit/v1` and
  `registry-evidence-oid4vp-audit/v1` records. Both front ends write it for
  audited HTTP calls. Schema versions stay the same. The field is omitted when
  absent, never written as `null`.
- BREAKING: Rust callers constructing `EvidenceAuditEvent` or
  `EvidenceRequestBatchAuditEvent` must supply `call_context` (`Option<CallContextAudit>`).
  Only `EvidenceAuditEvent` also gains `trace_id` (`Option<TraceId>`).
  For existing struct literals without these values, add `call_context: None`
  to both and `trace_id: None` to `EvidenceAuditEvent` alone.
  The batch writer adds `traceId` separately.

- Set `authentication.callContext` in the Evidence target to verify Session calls. `rstack dev` supplies the verifier automatically.
- BREAKING: Evidence now refuses an authenticated request carrying `Registry-Acting-For` or `Registry-Acting-For-Actor` with HTTP 403 `acting-for.unsupported`, where 0.59 ignored both headers. Migration: remove them from requests to Evidence.
- BREAKING: `evidence-oid4vp` does not support representation and now refuses
  any protected request (`POST /v1/sessions`, `GET /v1/sessions/{reference}`,
  and `POST /v1/presentations/read`) carrying either `Registry-Acting-For` or
  `Registry-Acting-For-Actor` with HTTP 403 `acting-for.unsupported`
  (`https://id.registrystack.org/problems/registry-evidence-oid4vp/acting-for/unsupported`).
  The refusal runs after bearer authentication succeeds and before rate
  limiting, body parsing, session lookup or creation, audit, or presentation
  consumption. Wallet routes (`GET /v1/requests/{request_id}` and
  `POST /v1/responses/{request_id}`) are unchanged. Migration: remove
  `Registry-Acting-For` and `Registry-Acting-For-Actor` headers from personal
  requests to `evidence-oid4vp`.
- BREAKING: `evidence check --runtime-config <file>` now checks ownership
  and permissions and requires a regular file named `runtime.yaml`.
  Keep the file unchanged while the check reads it. Name the file by a path
  without `..` components or symbolic links. The check exits `1` for a wrong
  name or directory and `3` for a missing or unreadable `runtime.yaml`. You
  can still stage the file at mode `0600`. Startup and the optional `--require-runtime-dependencies`
  check require frozen inputs. See
  [offline runtime file checks](../../docs/site/src/content/docs/reference/configuration-files.mdx#offline-runtime-file-checks).

## 0.59.0

- BREAKING (approved Version 1 SQLite extract contract): Evidence now refuses
  an extract whose `publishedAt` is more than 10 minutes after the evaluation
  instant. The 10-minute clock-skew allowance is inclusive. Deployment
  preflight reports `evidence.deployment.future-extract`, naming only the
  governed extract profile and the allowance. Check the publisher's clock or
  the extract's publication time, republish the extract, and restart Evidence.

- Deployment preflight reports `evidence.deployment.stale-extract` once per
  stale extract profile, naming the governed `extractProfile` instead of the
  source ID.

- BREAKING: Startup freshness warning log fields replace `source_id` with
  `artifact`. Log pipelines must read `artifact`, whose value now names the
  governed extract profile (or reviewed statement artifact) instead of the
  source ID. The warnings use a distinct message for future-dated extracts.

- BREAKING: Evidence, `evidence-oid4vci`, and `evidence-oid4vp` refuse an
  access token that carries `act` or `may_act` with HTTP 401 under the
  `delegation` check, because none declares delegation. `evidence-oid4vci`
  and `evidence-oid4vp` also refuse an access token that carries `cnf` with
  HTTP 401 under the `sender-constraint` check, as Evidence already did,
  because none checks a proof of possession. A standalone portal opens
  OpenID4VP sessions with a token whose `sub` is the resident and that carries
  no `act`.

## 0.50.0 to 0.58.0

- BREAKING: `evidence-oid4vp` refuses `POST /v1/sessions` when the verified
  applicant token has a missing or empty `sub` claim, answering HTTP 403
  `forbidden` under the `token-subject` refusal check
  (`evidence_oid4vp_request_refusals_total{check="token-subject"}`) instead of
  opening an unreadable 201 session. Migration: ensure every applicant token
  (per-resident via Session `asCaller` for native sign-in kinds, an `act`-free
  token from a standalone portal, or shared service actor) carries a non-empty
  `sub` claim.

- BREAKING (attribute-match subject linking): `holderPresented` definitions
  using `wallet-presentation-v1` with `subjectLink: attribute-match` must now
  declare `comparedClaim` and `comparedSelector` (and optional
  `normalisationProfile`) under `acquisition.holderPresented`. An
  attribute-match comparison mismatch now returns 422 `evidence.unavailable`
  (releasing no signed assertion and passing
  `{"lookup": "no-match", "values": {}}` with no PresentedFacts to the pack
  route) instead of passing disclosed claims to a derivation to emit a signed
  false boolean assertion. Pack route scripts for attribute-match routes must
  handle `exchange.body.lookup == "no-match"` (returning
  `#{lookup: "no-match"}`). Migration: add `comparedClaim` and
  `comparedSelector` to each attribute-match definition, update the pack route
  script to return `no-match`, repackage the project, and update callers to
  handle 422 `evidence.unavailable`.

- From v0.56.1, `evidence-oid4vp` ships as a release binary (Linux amd64,
  Linux arm64, and macOS arm64) and container image
  (`ghcr.io/registrystack/evidence-oid4vp`), and the reference Helm chart
  (`deploy/helm/registry-stack`) adds an opt-in `evidenceOid4vp` workload
  (`enabled: false` by default). From v0.56.1, an `rstack` Evidence install
  also places the `evidence-oid4vp` binary.

- BREAKING: Delete `testOnlyPlaintext` from the `database` block of an `evidencectl` store provisioning file.
  v0.56.0 refuses the key with `config.unknown-key`, even when it is `false`.
  See the Platform changelog for the replacement transport and the
  [upgrade steps](../../docs/site/src/content/docs/operate/advanced/upgrade-and-retire.mdx#move-a-retained-breg-database-to-v0560).

- Evidence authoring names Derivation scripts outside the snapshot layout,
  shows structured fixture preflight refusals in human reports, and names the
  owner-only Source import directory and mode. Source updates handle a closing
  brace after a trailing inline comment in YAML flow mappings. The standalone
  example includes a requester-scoped definition discovery journey.

- BREAKING: Evidence runtime YAML and authored codelists use
  `id.registrystack.org/formats/evidence/runtime/v1` and
  `id.registrystack.org/formats/evidence/codelist/v1`. Migrate the runtime header
  before startup. For a fresh package, migrate authored codelist headers, keep
  their semantic versions, and rebuild and activate the candidate with the
  matching release. Retained sealed codelists are read in place after package
  verification. See the [operator upgrade steps](OPERATOR-CONTRACT.md#upgrade-runtime-and-codelist-headers-from-v0520).
- Evidence, the OID4VCI delivery service and the OID4VP verifier refuse
  `secretProviders.file.mountPolicy`, keeping the Version 1 rule that a key
  file is never readable by other users. `evidencectl doctor` reports the same
  refusal, and the store-provision document does not accept the member.
- BREAKING: Rename EvidenceProject `functions` to `derivations` and each
  `derive.function` reference to `derive.derivation`. Apply the same names
  when reading `evidencectl check` and `explain` JSON reports. Existing Rhai
  `assertion-derive/v1` scripts and their asset paths carry over. Run
  `evidencectl check PROJECT` after updating the authored project. Regenerate
  TypeScript and Python with `evidencectl types` and replace imports of
  `FunctionBindings` with `DerivationBindings`.

- BREAKING: Replace `evidence.project.function-*` authoring codes with
  `evidence.project.derivation-*` and `evidence.project.duplicate-function-label`
  with `evidence.project.duplicate-derivation-label`. Editor asset checks now
  use `evidence.derivation.*`, for example `evidence.derivation.compile`.
  Replace `function` and `function-file` in editor reference codes with
  `derivation` and `derivation-file`.

- BREAKING: Generated OID4VP clients use `sessionReference` and `requestId` in
  `path` arguments. Replace `reference` for session status and `request_id`
  for wallet requests and responses. Operation names and concrete HTTP URLs stay the same.

## 0.49.0 - 2026-12-01

- BREAKING: Evidence project, bundle, authority, audit, and client lookup declarations use `lookups` and single references use `lookup`. Migration: From v0.48.0, keep the previous binary, bundle, runtime file, authority store, and the active and numeric sealed files for both the service audit and its activation companion (`evidence.jsonl` and `evidence.activation.jsonl` for an `audit.path` of `evidence.jsonl`). Read authority with the v0.48.0 `evidence authority history --runtime-config OLD_RUNTIME`. Inspect the production audit JSON Lines using the matching release's audit schema and activation contract. Copy the authored project and target without the generated authority state. Set fresh `package.root` and `audit.path` values in the copy before packaging, and preserve or explicitly bind its referenced secrets and source extract. Rename `selectorProfiles` to `lookups` and `selectorProfile` (Python `selector_profile`) to `lookup` where the contract renamed those fields. Migrate the target issuer into `authentication.oidc.issuers`. Run `evidencectl package --target TARGET --output CANDIDATE PROJECT` and install the rebuilt bundle at the new package root. The fresh authority root is derived from the copied target directory. Run `evidence authority activate --runtime-config FILE --document CANDIDATE/compiled-authority.yaml`. Confirm sequence 1 in `evidence authority history --runtime-config FILE`, run `evidence check --runtime-config FILE --require-runtime-dependencies`, and start Evidence with `evidence serve --runtime-config FILE`. Verify a fresh signed assertion, its access and disclosure records in the new service stream, and the activation pair in the new activation companion before resuming traffic.
- BREAKING: Evidence, `evidencectl doctor --runtime-config`, `evidencectl artifact inspect`, OID4VCI serve and inspect, and OID4VP serve require a configured file secret root to be a real directory that the process can read and search. Migration: Point at the directory itself, set its owner to root or the runtime account, and clear the group and other write bits.
- BREAKING: A valid token whose caller is not admitted (its actor kind, its client, or a missing required scope) answers HTTP 403 `evidence.denied` instead of HTTP 401 `auth.invalid-credential`, and both live key-source outages and configuration-refused issuer key sources (`KeySourceUnavailable`) answer HTTP 503 `service.unavailable`. Migration: Treat HTTP 403 on valid tokens as caller admission failure, and inspect issuer key-source configuration alongside network availability when diagnosing HTTP 503 key-source refusals.
- BREAKING: OID4VCI offer endpoints (`POST /offers` and `POST /protocol/oid4vci/draft-13/offers`) answer HTTP 403 OAuth JSON `access_denied` (without `WWW-Authenticate`) for caller admission refusals (unlisted client, actor kind, or missing scope) instead of HTTP 401 `invalid_token`, and configuration-refused offer key sources (`KeySourceUnavailable`) answer HTTP 503 `temporarily_unavailable`. Wallet `/token`, `/nonce`, and `/credential` endpoints are unchanged. Migration: Treat HTTP 403 `access_denied` on offer creation as caller admission failure rather than re-authenticating, and inspect offer issuer key-source configuration alongside network availability when diagnosing HTTP 503 key-source refusals.
- BREAKING: OID4VP bearer endpoints (`POST /v1/sessions`, `GET /v1/sessions/{reference}`, and `POST /v1/presentations/read`) answer HTTP 403 `forbidden` (`https://id.registrystack.org/problems/registry-evidence-oid4vp/forbidden`, without `WWW-Authenticate`) for caller admission refusals (unlisted client, actor kind, or missing scope) instead of HTTP 401 `unauthorized`, and configuration-refused issuer key sources (`KeySourceUnavailable`) answer HTTP 503 `issuer-unavailable`. Wallet `/v1/requests/{request_id}` and `/v1/responses/{request_id}` endpoints and concealed 404 `session-not-found` answers are unchanged. Migration: Treat HTTP 403 `forbidden` on bearer routes as caller admission failure rather than re-authenticating, and inspect issuer key-source configuration alongside network availability when diagnosing HTTP 503 `issuer-unavailable` refusals.

- Add the TypeScript client for the OpenID4VP verifier API.

- OID4VCI reports loopback HTTP offer token issuer and JWKS endpoints as explicit production settings.

- The Node and Python clients accept development peers by default and offer a configuration option to reject them.

- Offline fixture source replay follows the command's declared posture.
- Production-only offline Evidence commands and `evidence-oid4vci openapi` reject invalid `REGISTRY_STACK_POSTURE` values.

- BREAKING: Rust client configurations take a peer policy in `EvidenceClientConfig::new` and `EvidenceClientConfig::without_verification`. Migration: pass `PeerPolicy::AcceptDevelopmentPeer` in application code and the runtime's policy in runtimes.
- `evidencectl client contracts fetch` accepts `--posture`.
- `evidencectl request prepare` accepts `--posture` with `--profile`.

- `evidencectl init --starter` copies the development plan and the journey named by `journeyFile`.

- BREAKING: Evidence declares inbound token issuers under `authentication.oidc.issuers`. Each entry owns its issuer URL, audience, key source, HTTP policy, algorithms, token lifetime, revoked key IDs, client admission, assertion authorities and TLS trust profile. `accessTokenType` selects the media type and accepts both RFC 9068 spellings by default. Migration: Move these settings into a named issuer entry and replace `tokenTypes` with `accessTokenType: at+jwt`.
- Evidence accepts a token without a caller kind as an unspecified caller when the token has an applicable scope. That caller can reach profiles and grant ceilings that pin no kind.
- BREAKING: Evidence refuses identity-only tokens unless the issuer configuration declares the caller kind. Migration: Request an Evidence resource scope or declare the caller kind for the issuer or client.
- Evidence reports `allowedClients: unrestricted` as an explicit production setting for the issuer entry.
- `evidencectl generate identity-facts --issuer` selects the issuer entry to describe when a target lists multiple issuers.
- Evidence refusal bodies include `failedCheck` in development posture.
- BREAKING: OID4VCI declares offer issuers under `offers.issuers`. Each entry owns its issuer, key source, HTTP policy, audience, algorithms, clients and token lifetime. Each issuer has one audience. Migration: Move each issuer's settings into an entry with `jwksSource` and a single `audience`.
- BREAKING: OID4VCI refuses identity-only tokens without a declared caller kind, and refuses ID tokens when an issuer states `accessTokenType: JWT`. Migration: Request an offer resource scope or declare the caller kind for the issuer or client, and present access tokens.
- OID4VCI refusal bodies include `failedCheck` in development posture.
- BREAKING: OID4VP declares issuers in `applicantTokens.issuers` and `evidenceCredentials.issuers`. Applicant entries state their client rule, and evidence credential entries list one client. Migration: Move issuer settings into each role's issuer entry and state its `allowedClients`.
- BREAKING: OID4VP refuses identity-only tokens without a declared caller kind, and refuses ID tokens when an issuer states `accessTokenType: JWT`. Migration: Request a role's resource scope or declare the caller kind for the issuer or client, and present access tokens.
- OID4VP refusal bodies include `failedCheck` in development posture.

- BREAKING: An undeclared posture is production. Migration: Set `REGISTRY_STACK_POSTURE=development` for laptop and test runs. `rstack dev` sets it for you.
- BREAKING: Evidence, OID4VCI and OID4VP checks and `evidencectl check`, `test` and `package` report development settings as errors under the default posture. Migration: Pass `--posture development`, or set `REGISTRY_STACK_POSTURE`, when checking a laptop file.
- BREAKING: Evidence runs local assurance in development and production or evidence-grade assurance in production. Migration: Use `assuranceProfile: local` under development, and build a production bundle for production.
- BREAKING: Credential-free Evidence source bindings require development. Migration: Bind an `mtlsIdentity` or an authenticated endpoint for production sources.
- BREAKING: OID4VCI supervised validation requires development. Migration: Declare development for `validationMode: supervised-local-development`.
- BREAKING: OID4VCI `offers.issuers.<id>.allowInsecureHttp: true` and unrestricted offer gates require development. Migration: Match `evidence.posture.unrestricted-offer-gate` in place of `evidence.oid4vci.offer-gate-unrestricted`. For a called origin using HTTP beyond loopback, match `evidence.oid4vci.https-required` in place of `evidence.oid4vci.supervised-endpoint`. Loopback HTTP called origins need no opt-in.
- BREAKING: Successful `/ready` responses include `posture` and `developmentSettings`. Migration: No change for probes that read the status code.
- BREAKING: Audit lines include `posture`. Migration: Audit readers with a closed line parser accept the posture member.
- BREAKING: Development responses carry `Registry-Posture: development`. Production runtimes refuse development task assertions with `platform.task-grant.development-assertion`, and production peers refuse marked development responses where peer policy is configured. Migration: Point production runtimes at production peers.
- Added `--posture` to the runtime configuration commands and to the corresponding `evidencectl` commands. Tool reports include the declared posture.
- OID4VCI called origins and OID4VP issuers permit loopback HTTP in either posture. Strict OID4VCI requires HTTPS for `tokenClient.clientAssertionAudience`.

- The local assurance profile accepts loopback HTTP OIDC issuers and JWKS endpoints without `allowInsecureHttp`.
- BREAKING: `evidencectl doctor --format json` preserves each runtime diagnostic's code, path and artifact. Migration: Read `diagnostics[].code` on each entry.
- Doctor checks the configured audit path after any runtime posture refusal.
- Production Evidence refuses development-marked signed-source and wallet-presentation responses.
- Supervised OID4VCI accepts loopback HTTP credential issuer origins with an explicit port matching the listener.
- The public check route's CORS preflight allows the `Registry-Client` request
  header beside `Content-Type` for cross-origin public checks. The route
  continues to admit the configured origins and methods without credentials.

- `evidencectl artifact inspect` judges referenced secret files with the runtime's rule. It accepts modes other than `0400` or `0600` when the shared file rule permits them, and relative link chains that stay below the secret root.

- Evidence counts every `401`, `403` and `429` answer by the check that failed
  in `evidence_request_refusals_total{check}` on the private metrics listener,
  and writes one `request refused` log line with the check and the request's
  trace id, at most five per check per minute. In production posture, no
  response status, header or body changes.
- BREAKING: Evidence OID4VCI and Evidence OID4VP count each refused request in
  `evidence_oid4vci_request_refusals_total{check}` and
  `evidence_oid4vp_request_refusals_total{check}`, published at zero for every
  check, and log it once as `request refused` with the failed check, at most
  five lines per check per minute. This bounded `INFO` line replaces the
  key-source `WARN` line of both services. Migration: Alert on the counter under
  `key-source-unavailable` instead. Production responses are unchanged.
- Evidence names the refusal check more precisely, with no change to any
  production answer. An expired task grant counts under `task-grant-expired` at the
  request as it does at release, a grant bound to another principal counts
  under `task-grant-binding`, and a caller whose actor kind or audience falls
  outside a definition's grant ceiling counts under `actor-kind` or
  `access-profile` unless it presented a task grant. The key-source `WARN`
  line now follows the same classification as the `key-source-unavailable`
  count.
- The `request refused` line of Evidence, Evidence OID4VCI and Evidence OID4VP
  names the configured scope claim and the scope or scopes the configuration
  requires when the failed check is `scope`, as `scope_claim` and
  `required_scope`. Nothing the caller's token carried is written. In
  production posture, no response status, header or body changes.
- Evidence OID4VP states the rule a refused static key set broke in its
  startup message, still under `evidence.oid4vp.issuer-unavailable`. A request
  whose `Authorization` header is present but unreadable as text counts under
  `credential-malformed`. The production answer is unchanged.
- Evidence counts an `Authorization` header that names another scheme, such as
  `Basic`, under `credential-missing`, and a header that is only the start of
  `Bearer` under `credential-malformed`. Evidence OID4VCI counts an unreadable
  header, or `Bearer` with no token, under `credential-malformed`. The
  key-source `WARN` text says the key set could not be retrieved or used, and
  no longer says every request is rejected. No answer changes.
- `evidencectl suggest` accepts an IPv4-mapped IPv6 loopback address, for
  example `[::ffff:127.0.0.1]`, for a plain-HTTP base URL or OpenAPI URL, as
  the shared loopback rule does. The name `localhost` is still refused there.

- BREAKING: On the experimental surface, `evidencectl check` and `evidencectl package`
  refuse a `publicCheck` definition whose Source facts schema states more than
  types (`public-check-facts-content`). A bound, a pattern, a vocabulary or a
  non-empty `required` list would fail one record's content before the check
  code is compared, and the resulting `503 source.unavailable` would show a
  caller without the code that the record exists. Migration: Keep only `type` on each
  fact and check content in the derive Function. The diagnostic names the
  first such member as a JSON pointer. The runtime bundle loader does not
  repeat this check. For a BReg Source, export it with
  `bregctl generate evidence-source --public-check`.

## 0.47.0 - 2026-11-21

- BREAKING: an `EvidenceProject`'s human `label` and `description` move from
  the top level into the shared `project` block, as `project.label` and
  `project.description` (pre-1.0 cleanup, so every product accepts them in the
  same place). A top-level `label` or `description` is refused with
  `config.removed-key` and the fix "Move label to project.label." Neither
  enters a behavior revision. `project.version` stays a human release label
  outside the compiled bundle. Validation findings on them now point at
  `/project/label` and `/project/description`.

- BREAKING: `EvidenceProject` names the project in a `project` block, as the
  other products' project files do (pre-1.0 cleanup). Top-level `id` ->
  `project.id`, and `project.version`, a human release label, is a new
  required member. A file that still carries the top-level `id` is refused
  with `config.unknown-key`. The check, explain and inspect reports show the
  version under `projectPresentation`; the compiled `EvidenceBundle` still
  carries only the project id, so bundle bytes and definition revisions do not
  change.
- BREAKING: `EvidenceProject` `functions` is a map keyed by the Function id
  instead of a list of entries that each carry an `id`, like `sources`,
  `selectorProfiles` and `assertionDefinitions` (pre-1.0 cleanup).
  `functions: [{id: X, ...}]` -> `functions: {X: {...}}`. A duplicate
  Function id is now refused by the reader as a duplicate key, so the
  `evidence.project.function-unique` finding is gone. Diagnostic paths name
  the Function by id, for example `/functions/derive-status/source` instead of
  `/functions/0/source`.
- A `requestNonce` that is not 32 random bytes in unpadded base64url (43
  characters), or that repeats within a batch, is now refused as
  `request.nonce-invalid` (400) instead of `evidence.invalid-request`. The
  static problem detail states the expected format; it never carries the value
  sent. Clients that branch on `evidence.invalid-request` for this case must
  also accept the new code; the Evidence clients already classify it as
  `invalid-request`.
- A synthetic consumer verification vector under
  `fixtures/conformance/consumer-verification/` gives a relying party's own
  test suite a signed response, the key to pin, the expectations, and the
  cases it must accept or refuse. See
  [Verify an Evidence answer](https://docs.registrystack.org/configure/verify-an-evidence-answer/).

- BREAKING: the metrics listeners of the OID4VCI and OID4VP services refuse
  link-local and IPv4-mapped IPv6 addresses. Migration: a deployment that
  bound metrics to an address such as `169.254.1.1:9090` moves it to a
  loopback or private address, or sets `networkExposure: container-private`.
- The Evidence, OID4VCI and OID4VP metrics listeners accept
  `metricsListener.networkExposure`, and all three apply the address rule the
  other products use. Set `metricsListener.networkExposure: container-private`
  to also allow the unspecified address (for example `0.0.0.0`), for a
  container whose network is private to the deployment. The default,
  `private-address`, keeps the loopback-or-private rule.

- `rstack dev` runs Evidence projects, alone or with BReg. An Evidence project
  with its own `local-target.yaml` runs on that target, with the development
  secrets it references generated for the run. See
  [Run a project with rstack dev](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/).
- BREAKING: `evidencectl dev` is removed. Run an Evidence project with
  `rstack dev`, and get a caller token with `rstack dev token RUN --as PERSON`.
  `evidencectl check --file` now checks the ThunderID task-connection and
  session files that `evidencectl dev check` checked; the `evidence/dev-state`
  format is gone.
- BREAKING: `evidencectl source add` is removed. Prepare the BReg side with
  `bregctl dev prepare-source`, write the source handoff with `bregctl generate
  evidence-source`, and add it to the Evidence project with `evidencectl source
  import`.
- BREAKING: `evidencectl access client add|list|revoke` and `evidencectl audit
  show` are removed with the local session they managed. A run's people and
  grants live in `dev.yaml`.
- BREAKING: `evidencectl request prepare` no longer takes `--client`. Pass the
  Evidence origin with `--evidence-url`, the caller's bearer token as an
  owner-only header file with `--header @FILE` (as `rstack dev token` writes
  it), and the runtime configuration with `--runtime-config FILE`.
- BREAKING: `evidencectl api --client` is removed. Pass `--url URL --header
  @FILE`, or use a saved `--connection`.
- BREAKING: `acquisitionDeadlineMilliseconds` has a maximum of 300000 (300
  seconds) in the authored target
  (`sourceAcquisition.acquisitionDeadlineMilliseconds`) and in the runtime
  configuration file. A longer deadline fails to load with a range error that
  names the field and the maximum; nothing is clamped. Migration: write a value
  of at most 300000.
- BREAKING: Evidence refuses to release an acquisition result after the caller's
  task grant has expired, even when the acquisition deadline has not passed. The
  caller receives `403 evidence.denied` and the audit records a failure with
  safe error category `grant-expired`. Migration: issue grants that outlast the
  source round trip and signing.
- BREAKING: `offers.allowedClients: unrestricted` and
  `offers.requiredScopes: unrestricted` are refused with
  `evidence.oid4vci.offer-gate-unrestricted` unless `validationMode` is
  `supervised-local-development`. This supersedes the 0.46.0 migration advice to
  write `requiredScopes: unrestricted` where the member was absent: that
  configuration no longer loads outside local development. Migration: list the
  clients that may request an offer and the scopes they must hold.
- BREAKING: every private_key_jwt client identity states its client assertion
  audience, with no default: `clientAssertionAudience` on an
  `oauth2-private-key-jwt` source credential in the runtime configuration and
  the bundle, and on an `oauth2-private-key-jwt` connection in the authored
  target, `oauth.clientAssertionAudience` in an Evidence client profile,
  `audience` in the Node and Python client's `privateKeyJwt` and exchange
  `client` objects, and `tokenClient.clientAssertionAudience` in the wallet
  delivery (`evidence-oid4vci`) configuration. The client assertion carries it
  as its only audience and has the header `typ: client-authentication+jwt`
  (RFC 10070 section 4). A configuration, target, bundle or profile without it fails to
  load, and a Node or Python client without it is refused when it is
  constructed. `evidencectl client profile create` requires
  `--client-assertion-audience`. Migration: set the audience member
  to the authorization server's issuer identifier, exactly as its metadata
  publishes it.

- BREAKING: `evidencectl tooling language-server` is removed. Registry Stack
  navigation is served by `registry-language-server`, a release asset of its
  own that Studio runs; no desktop editor integration replaces the command.
  `evidencectl tooling editor` still writes schema mappings for a stock YAML
  language server. See the platform changelog.

## 0.46.0 - 2026-11-08

- Experimental public certificate check. An assertion definition may declare
  `publicCheck` (`checkCodeFact`, `statusOutput`, `fieldsOutput`) and a target
  authority may activate it with `publicCheck.definition`. Once activated,
  `POST /v1/public-check` answers, without authentication, the status, printed
  fields and evaluation time of one certificate from a `documentNumber` and a
  24-character `checkCode`, under the answer schema
  `registry.evidence.public-check/v1alpha1`. A wrong number and a wrong code
  return the same `404 resource.not-found`. A `documentNumber` that the Source
  inputs schema refuses answers `400 request.selector-invalid` before any audit
  entry or registry read. Startup refuses a `publicCheck` definition whose
  status Output has values outside `valid`, `suspended`, `revoked` and
  `expired`, or whose check code fact is not a string fact of its Source or is
  a Source input, and the answer refuses a status outside the four. The code is compared only after the
  Source returns a record, so a pack keeps its facts schema to types, treats a
  returned record whose number does not match as no-match, and checks record
  content in the derivation. The answer is unsigned, the route
  writes its own audit entry, and Evidence has no rate limiter on it: expose it
  only through a path-restricted proxy that limits each client and keeps no
  client addresses. The route, the answer schema and the new keys are
  experimental surfaces. A static page, a code generation recipe and a runnable
  project are in `examples/public-check/`, and its packaged form is the
  `public-check-evidence` deployment reference. `evidencectl check` and package
  loading refuse a `publicCheck` definition that declares an entity-reference
  Output (`public-check-entity-reference-output`), since a public check has no
  relying party to scope it to. Both, and startup, also refuse a definition
  whose selector field is `integer` or `boolean`, since the route presents the
  number as text. `evidencectl audit show` and the local audit view list public
  check entries.

- The problem contract and the security invariant matrix now state what the
  runtime does with a selector value that passes its profile but that a Source
  binds to a request path segment the value cannot occupy: it is refused after
  the durable access-attempt audit entry and before credential acquisition or
  any source request, as `503 source.unavailable`, and it does not count
  against the caller's selector-failure budget.

- BREAKING: On the single and batch evaluate routes, a selector value that
  passes its profile but that the inputs schema of the requirement's Source
  refuses now answers `400 request.selector-invalid`, as a profile refusal
  does, instead of `503 service.unavailable` (category `source-inputs`). It is
  refused during selector resolution, before any audit entry or source
  request, it counts against the caller's selector-failure budget, and one
  such item refuses the whole batch. The public check route already answered
  this way. A caller that retried that 503 should correct the selector
  instead.

- `evidencectl target new --local` carries the source extract bindings the
  project's `local-target.yaml` declares, beside its connections, and names
  both. A fresh SQLite-extract project's target used to lack them, so
  `check --target` refused it with `evidence.runtime.source-extract-unbound`.

- `evidencectl target new` accepts a bare file or directory name, such as
  `--settings local-target.yaml` or a destination with no path separator,
  instead of failing while it resolved the parent directory.

- The starter fixture `evidencectl init --openapi` writes passes the `check`
  and `test` commands its README gives. It used case fields that `check`
  refused.

- BREAKING: `evidencectl check`, `test` and the other project commands
  refuse a directory with no `evidence.yaml` with exit 1 and
  `evidence.project.not-found`, naming the path given and pointing to
  `evidencectl init`. They used to fail with exit 3, "Evidence could not
  inspect the selected authoring project", and a private temporary path.
  Update scripts that match exit status 3 for a missing project.

- A malformed `adapter-packs/<id>/pack.yaml`, or one with an unknown key, is
  reported at its file, line and key. A Source `route` the pack does not
  declare is reported at that `route` member as `evidence.pack.route-missing`,
  naming the routes the pack declares. Both used to give the generic
  inspection failure.

- The refusal for an extract profile with no bound file says to bind it under
  `extracts`, the target's key, not `sourceExtracts`.

- BREAKING: `evidencectl check` and bundle loading refuse a fixture file
  without a `common` or `privacyExpectation` mapping as
  `evidence.fixture.missing-block`, located in the fixture file. A coequal
  acceptance fixture needs only `privacyExpectation`, and the fixture JSON
  Schema lists the blocks as required. `check` used to pass such a fixture and
  `test` then refused it without a location. `evidencectl package` already ran
  every fixture, so packaged bundles carry both blocks; a hand-assembled
  bundle without them is now refused when it loads. Add `common: {}` and
  `privacyExpectation: {}` to a fixture that lacks them.

- When a fixture case fails during evaluation and declares no `error` or
  `publicProblem`, the report names the stage that failed, its internal
  category and its public problem, for example that the derivation script
  failed or that the output gate refused the derived values. It used to say
  only "reference failing case has no exact expectation".

- Each target-authority access profile may carry an optional `label` and `description`, accepted for authoring and tooling; compilation drops them and Evidence does not serve them. Neither is matched against a caller, and a profile that writes neither reads as before.

- A definition with `holderPresented` acquisition now answers only as a signed
  JWS assertion. Startup already refused an SD-JWT VC representation there; it
  now refuses unsigned JSON too, and `evidencectl` refuses both before
  deployment, with one message naming `signed-jws`. Wallet facts never travel
  unsigned.
- The holder-presented channel accepts `maximumCredentialAgeSeconds` up to
  315,360,000 (ten years, the verifier's cap) instead of one year. The age is
  measured from the credential's `iat`, so a one-year cap refused long-lived
  identity credentials. Choose a smaller value when you want freshness.
- `name-match-v1` keeps the marks that are part of a spelling. It used to drop
  every nonspacing mark, so Devanagari names differing only by a virama, nukta
  or anusvara compared equal, a false subject match. It now strips nonspacing
  marks only in the generic combining blocks (U+0300 to U+036F, U+1AB0 to
  U+1AFF, U+1DC0 to U+1DFF, U+20D0 to U+20FF, U+FE20 to U+FE2F), the Arabic
  vowel signs (U+064B to U+065F, U+0670) and the Hebrew points and cantillation
  (U+0591 to U+05C7). Latin, Greek and Cyrillic accents still fold; Arabic and
  Hebrew spellings with and without vowel marks still match; Brahmic and Thai
  marks are kept. The profile is unreleased, so the name stays and its pinned
  fingerprint changed.
- Shared-code cleanup in the Evidence runtime, `evidence-oid4vci` and
  `evidencectl`. The access-token algorithm roster comes from
  `registry-platform-oidc` (accepted values unchanged: `EdDSA`, `ES256`,
  `RS256`, and the same `config.unknown-variant` refusal and schema). A stop
  signal handler that cannot be installed now refuses startup with a value-free
  error in `registry-evidence`, `evidence-oid4vci` and the `evidencectl` source
  mock, instead of serving with no way to shut down cleanly. `evidence-oid4vci`
  seals prepared requests through the shared XChaCha20-Poly1305 primitive (stored
  form unchanged; records sealed by earlier releases open, including after key
  rotation), and both services write their Prometheus scrape through the shared
  exposition writer (byte-identical output).
  Security note: `evidence-oid4vci` now sends the shared security headers on every
  response, bounds request bodies, and rate limits requests with token buckets.
  An exceeded budget is answered `429` with `Retry-After` and
  `{"error": "temporarily_unavailable"}`. The new optional `rateLimits` block
  sets the budgets (`offersPerPrincipalPerMinute` 600, `offerBurst` 60,
  `walletRequestsPerMinute` 3000, `walletRequestBurst` 300 by default); a
  runtime file without it stays valid. Offers are budgeted per authorized
  principal (token client, else subject); the token, nonce and credential
  endpoints each have one budget shared by all wallets. The offer budget is
  keyed on a digest of the principal, so a client id with a space or a subject
  over 256 bytes is limited like any other and not refused; a limiter fault is
  logged and answered `500 server_error` without `Retry-After`. Behaviour change: a
  framework rejection is now answered in the service's
  `{"error", "error_description"}` JSON shape instead of the framework's plain
  text. `400`, `413` and `415` keep their statuses; a token form that cannot be
  decoded, which was `422`, is now `400` with `invalid_request`, as OAuth 2.0
  token errors require. Check that the default
  budgets suit your wallet traffic before upgrading a busy deployment.
- `wallet-presentation-v1` is a new built-in host protocol, a sibling of
  `signed-evidence-v1`, that reads a holder's presentation from the wallet
  protocol service (`POST /v1/presentations/read`, a closed request of session
  reference and presenting principal), verifies it in Evidence with the pure
  `registry-evidence-presentation` crate, and hands the route only the declared
  claims plus a closed verification object. Trusted `PresentedFacts` carry the
  credential members and an expiry of the earlier of `exp` and the maximum
  credential age. Its pinned configuration states the channel policy and client
  identifiers, the DCQL query id, the issuer allow-list, an explicit deny-list,
  the channel policy, the disclosed claims, `status` (`required` is refused until
  status checking is available; `not-checked` must be stated), the maximum
  credential age and the subject-link mode. Holder binding is always required.
  The protocol sits behind the default `wallet-presentation` feature; without it
  a pack that names the protocol fails to compile. The presentation crate gains
  an issuer and certificate-fingerprint deny-list checked before the allow-list.
  An ignored device-run harness (`tests/device_run.rs`) and a value-free receipt
  format record a real-wallet run; no wallet is claimed until a reviewed receipt exists.
- `registry-evidence-verifier` reads the SD-JWT VC issuer JWS and the Status
  List Token through the shared compact JWS parser, and resolves SD-JWT VC
  disclosures through the shared RFC 9901 resolver with the Evidence issuance
  profile kept on top. The verifier accepts and refuses the same credentials
  and tokens, with these reclassifications of already-refused input: a segment
  that cannot be decoded or exceeds its size bound draws `MalformedJws` (SD-JWT
  VC) or `MalformedToken` / `TokenTooLarge` (Status List Token) instead of the
  class of the later check that would have read it; a Status List Token header
  carrying `b64` is refused with `UnsupportedCriticalHeader` instead of being
  ignored; a disclosure whose name is `_sd`, `...` or `_sd_alg`, or whose value
  carries a `_sd` or `...` member, is refused as `Disclosure`.
- `registry_evidence_verifier::holder_proof` is the home of the holder-bound
  profile's proof of possession check (`validate_holder_proof`,
  `validate_holder_proof_for_confirmation`), moved from
  `registry-platform-sdjwt` with unchanged rules. Its failure type is
  `HolderProofError`. Its fuzz target is `verifier_holder_proof` in
  `products/evidence/fuzz`, moved from the platform fuzz crate as
  `sdjwt_holder_proof`.
- `acquisition` accepts an optional `holderPresented: {source, selectorProfiles}`
  block beside `source`. A request's selector profile selects exactly one
  acquisition channel with no fallback; `source` is optional only when the block
  lists every selector profile the subject roles allow. Startup refuses a
  holder-presented Source that does not use `wallet-presentation-v1`, a
  source-channel Source that does, an empty, repeated, unknown or both-channel
  profile list, an SD-JWT VC representation on a holder-presented definition,
  and a `channels` member on a grant. A holder-presented channel without
  verified presented facts is a dependency failure; a source channel that
  receives them is a protocol refusal. Definitions without the block keep their
  configuration and revision. Authoring accepts and checks the same block,
  including that a Source reads only selector profiles of its own channel
  (`acquisition-channel-profile`).
  Discovery stays one entry per handle for a definition granted on both
  channels: the entry states its `channel`, the source channel's shape is its
  own `subjects`, and an additive `alternatives` member carries the
  holder-presented shape (`channel`, `subjects`, `responseFormats`) only when
  the caller is entitled to it. Source-only entries are unchanged. The Rust
  client parses and validates both members and selects a shape with
  `EvidenceDefinition::request_shape`; the Node and Python `discover` results
  carry them.
  A caller entitled to the source channel alone receives the entry without a
  `channel` member, exactly as for a source-only definition. A
  `wallet-presentation-v1` read whose `receivedAt` is later than the read plus
  the policy clock skew, or earlier than the read less 3600 seconds and the
  skew, is a dependency failure, and startup refuses `subjectLink:
  attribute-match` with an empty `disclosedClaims`.
- `normalise_name(profile, value)` is a new Rhai primitive and the one stated exception
  to exact string comparison in derivation scripts. The only profile is
  `name-match-v1` (NFKC, full case fold, mark removal, a declared
  transliteration table, and removal of invisible shaping characters, hyphens,
  apostrophes and spaces). It returns the normalised text for one exact
  comparison with one expected value; it performs no search, ranking or
  scoring. An unknown profile, input over 1,024 bytes, or growth past 8,192
  bytes in any step fails the invocation. The profile fingerprint (steps, table
  digest, Unicode data version) is pinned by a test, so an ICU upgrade is a
  reviewed change. The global primitive rule that strings are compared as exact
  UTF-8 names this exception.
- Assertion construction takes the `channel` and `presentedCredential` members
  from trusted facts a host protocol attaches to its verified response
  (`registry_evidence::presented::PresentedFacts`), and from the source path
  (`channel: source`, no credential) otherwise. Nothing a source script emits
  can set them. With presented facts the assertion's `validUntil` is capped by
  the credential's `exp` as well as the source deadline. Host protocol
  verifiers receive the acquisition's evaluation instant; `signed-evidence-v1`
  still judges the upstream assertion at the wall clock when its response is
  verified, because that assertion is issued after the request was sent.
- `signing.certificateChainFile` is a new optional member of the bundle's
  signing block. It names `public-keys/<kid>.chain.pem`, a PEM certificate
  chain (leaf first, at most three certificates) for the active signing key,
  so wallets and verifiers that resolve issuer keys through `x5c` (HAIP 1.0
  mandates it) can verify the SD-JWT VC credentials Evidence issues. With the
  member, SD-JWT VC credentials carry the chain as `x5c` in the issuer JWT
  header and the served JWKS entry for the active key carries the same chain
  as its `x5c` member; the signing key, algorithm, `kid`, and the flattened JWS
  format do not change. Without it, issued headers and the key set are
  byte-identical to before. Startup refuses a chain that does not parse, is
  longer than the platform chain policy allows, has a leaf for a different key,
  or has a certificate that is not valid at startup; the file name must carry
  the active key's thumbprint, so a rotated key's chain is never reused. The
  chain is not validated to a trust anchor by Evidence; relying parties do
  that. Evidence's own verifier now accepts an `x5c` header on an SD-JWT VC
  only when the pinned key selected by `kid` carries an `x5c` member whose first
  certificate equals the header's, and still verifies with the pinned key. A
  pinned key set whose entries carry an `x5c` member is now a usable key set;
  an `x5c` header against a key with none is refused as before, and the
  flattened JWS profile still refuses `x5c`.
- BREAKING: `registry.assertion-evidence/v1` gains a required, signed member
  `channel` (`source` or `holder-presented`). A holder-presented assertion
  also carries `presentedCredential` (`trustEntry`, `issuer`, `type`,
  `issuedAt`, `subjectLink`); a source assertion must not. Every assertion the
  runtime constructs today is `source`, and a verified SD-JWT VC maps to
  `source`; the runtime refuses to serialize a holder-presented assertion as an
  SD-JWT VC. Payloads signed before this change lack `channel` and are refused
  as malformed payloads; reissue them. Verification policies and
  holder-bound verification policies gain optional `acceptedChannels`
  (default `[source]`) and `maximumCredentialAgeSeconds` (holder-presented
  only, measured from `presentedCredential.issuedAt` to `observedAt`). A
  credential issued after `observedAt` is always refused.
- The relying-party Rust client and the Node and Python bindings expose the
  verified assertion's `channel` and `presentedCredential`, and accept
  `acceptedChannels` and `maximumCredentialAgeSeconds` on a request. The
  default policy accepts `source` only, so a holder-presented assertion is
  refused unless the caller opts in. Rebuild bindings and regenerate golden
  fixtures that carried assertions without a `channel`.
- `evidence-oid4vci` gains an optional OpenID4VCI Draft 13 compatibility
  profile for wallets that accept third-party issuance only over Draft 13
  (the France Identité Partenaires test wallet). It is off unless the runtime
  file carries `draft13Profile: {}`, and then it is served beside the 1.0 Final
  profile at its own issuer identifier, the `credentialIssuer` followed by
  `/protocol/oid4vci/draft-13`: plain JSON issuer metadata, offer creation, a
  form-encoded token endpoint returning lowercase `bearer` with `c_nonce` and
  `c_nonce_expires_in`, and a credential endpoint taking `format`, `vct` and a
  singular `proof` and returning one `credential`. Every configuration there
  advertises `cose_key` as its binding method for the Android 1.3.5078 build;
  the credential still binds the holder key in `cnf.jwk`. The 1.0 routes,
  metadata and wire behaviour are unchanged with the profile on or off, an
  offer, access token or nonce of one profile is unusable in the other, and the
  service still signs nothing. The service OpenAPI document gains the profile's
  four paths and the runtime schema gains `draft13Profile`. See
  `contracts/oid4vci-profile.yaml`.
- Add the `registry-evidence-oid4vp` OpenID4VP verifier front end. It lists
  `clientIdentifiers` of four types (`x509-san-dns`, `x509-hash`,
  `decentralized-identifier` for `did:web`, and `pre-registered`); every policy
  names one with `clientIdentifier`. The did:web and pre-registered types sign
  request objects with EdDSA for Inji, and the service then serves
  `GET /.well-known/did.json` and `GET /v1/jwks`. `sessions.maximumHeldPresentationBytes`
  (default 268435456) bounds held presentations; a response past it is refused
  with 503. `GET /v1/sessions/{reference}` adds `failureCategory` when the wallet
  reported an error. Every response carries one canonical W3C `traceparent` (a valid
  inbound one keeps its trace id) and never a `tracestate`. Repeated object members in wallet responses and caller
  bodies are refused. The HTTP contract is
  `generated/registry-evidence-oid4vp.openapi.json` and the profile is
  `contracts/oid4vp-profile.yaml`; it implements OpenID4VP 1.0 and the HAIP 1.0
  verifier flow profile and is not certified. A presentation is consumed by
  its first successful read (a later read is a 404), `/ready` reports not ready
  once a client identifier certificate has expired, and a deployment must rate
  limit the wallet-facing paths per source at its ingress.
  The example `examples/wallet-presentation` and the composed gate
  `tests/evidence_journey.rs` run the service and Evidence together over loopback,
  from a simulated wallet to a verified `holder-presented` assertion. A policy's
  credential query may omit `claims` to request no claim (an empty list is
  refused), and a `wallet-presentation-v1` configuration may list no
  `disclosedClaims`, so a possession-only check discloses nothing.
- The language server now supports `evidence-oid4vp` runtime files: a project marker
  product, section symbols, client identifier and policy declarations, and the policy
  `clientIdentifier` reference check. Secret references are not navigable.
- `evidencectl generate identity-facts <PROJECT> --target <FILE> --output <FILE>`
  writes a `registry.identity-facts/v1` document from the target's OIDC
  settings, its access profiles and the project's task-exchange client
  registrations, so a token issuer can be configured from what Evidence
  expects. It refuses an existing output, names no path or secret, and refuses
  a target whose `requiredScopes` is `unrestricted` or an exchange client that
  names no bootstrap resource. `evidencectl dev` issues its local clients'
  claims through the same claim names. Each profile lists under
  `requiredClaims` `registry_actor_kind`, the audience claim, the
  requester-tags claim and a principal claim other than `sub`, which the facts
  also declare, so the generator refuses a principal granted the profile
  without them. The command refuses an `authentication.oidc.claims` member
  that renames the actor kind, the purpose, the approver or a grant claim,
  since the token issuer writes those under their default names. It also
  refuses two task authorities whose issuers differ but derive the same
  assertion issuer identifier. A standing profile that names no actor kind
  lists `admittedActorKinds: [human, service]`, so the generator refuses an
  agent granted it, and every profile that is not delegated lists the actor
  claim under `refusedClaims`, so it refuses a principal that carries one.

- BREAKING: Source pack scripts run on the Adapter's deterministic engine, so
  the acquisition deadline holds for every call a script can make. A pack
  script that calls `timestamp`, `elapsed`, `sleep`, `exit`, `take`, `tag`,
  `set_tag`, `parse_json` or `get_fn_metadata_list`, or pads a string with an
  empty padding string, now fails its call, and a pack script that uses the
  `curry` keyword no longer compiles. Remove those calls.

- BREAKING: the `evidence-oid4vci` runtime member `offers.authorizedClients` is
  renamed `offers.allowedClients`, the name every other product uses for its
  client restriction. The value is unchanged: a nonempty list or
  `unrestricted`. There is no alias; a file that still states
  `authorizedClients` is refused as an unknown key. Rename the member in each
  `runtime.yaml`.

- `evidencectl target new --local` now declares the source connections of the
  project's `local-target.yaml` in the new target, so a fresh starter packages
  against it. Previously the target declared none and `package` refused every
  Source.
- When `package` refuses because a Source names a connection the target does
  not declare, the first line of the refusal names the Source, the connection
  and the fix. The code `evidence.target.publication-invalid` is unchanged.
- The `evidencectl package --format json` report now carries
  `requirements[]`, each entry with the requirement `id` and its
  `configurationRevision`. Read requirement revisions from this report; the
  field is additive.
- BREAKING: A source that answers 409 or 422 is now recorded as a status
  answer: the request log and audit `safeErrorCategory` read `source-status`
  instead of `source-protocol`, and the `evaluate --explain` trace names the
  endpoint that "answered a 4xx client error". A 409 or 422 no longer counts
  toward `evidence_source_shape_drift_total`. Every other 4xx with no closer
  meaning, such as 400 or 415, stays `source-protocol` and still counts toward
  it. Update audit readers, log queries and alerts that match `source-protocol`
  for a source 409 or 422 to match `source-status`. The caller still receives `source.unavailable`, and
  the `evidence_source_requests_total` outcome labels are unchanged.
- When a pack source does not compile against its reviewed connection and
  runtime binding, startup and `evidence check --require-runtime-dependencies`
  (and so `evidencectl doctor`) now name the source id, the endpoint id and the
  rule it broke, for example ``source `population-tracker` endpoint `tracker`:
  the runtime `baseUrl` differs from the reviewed `baseUrl` ``. The reason is a
  fixed sentence and never carries an origin, a secret reference or trust
  bytes. The check reports it as `evidence.deployment.refused`; startup no
  longer reports the bare `runtime source initialization failed`.

## 0.45.0 - 2026-11-03

- BREAKING: Source acquisition moves into reviewed Adapter packs. Authored
  Sources now declare `pack`, `route`, `connection` and `inputs`; the tagged
  `http-json`/`sqlite-extract` form and `source-prepare/v1`/`source-extract/v1`
  Functions are retired. Keep `assertion-derive/v1` Functions for requirement
  derivation. Rebuild projects and packages with a matching compiler/runtime;
  the 0.44.0 tools cannot read the pack form. Follow the
  [migration steps](reference/authoring-projects/CONFIG.md#migrate-a-retired-source-project)
  before importing current source exports.
  0.45.0 is the migration boundary for the retired form: a project authored
  by 0.44.0 (for example with `evidencectl init --transport sqlite-extract`) is
  refused with `evidence.project.source-acquisition-retired` and has no in-place
  upgrade, so the upgrade rehearsal skips its Evidence leg for a run that crosses
  it. Migrate by hand with the steps above and verify a fresh synthetic
  assertion before cutover. The project and bundle `apiVersion` values are
  unchanged; a 0.44.0 bundle read by this runtime is refused with
  `config.removed-key` at each retired Source member: the full fix at the
  Source's `type` and a link to the migration steps at each other member.
- BREAKING: a target connection binds each pack endpoint under
  `connections.<id>.endpoints.<endpoint id>`. Move the flat 0.44.0 members
  `origin`, `authentication` and `tlsTrustProfile` into the endpoint entry;
  `maximumConcurrency`, `admissionTimeoutMilliseconds` and
  `tokenTimeoutMilliseconds` are retired, with per-attempt time on the
  endpoint (`attemptTimeoutMilliseconds`) and the acquisition budget in
  `sourceAcquisition`. A flat connection is refused with `config.removed-key`
  at each retired member, naming where it moved.
- BREAKING: an Evidence source route can no longer turn a source failure into
  a lookup answer. Pack compilation refuses a `doCatch`, or an `onException`
  clause with steps, `handled` or `continued`, that names an `upstream` class,
  `breaker.open`, `throttle.rejected`, `script` or `validation`, and a
  `circuitBreaker` that declares `onFallback`, `ignoreException` or
  `recordException`. These shapes answered `no-match` for a 503 or a refused
  connection. Retry-only clauses are unchanged. To answer a declared 404 as
  `no-match`, catch `upstream.http` with an `onWhen` status test; the
  `registry-lookup-v1` host protocol answers its declared Problem Details 404
  as `unresolved`.
- A coequal fixture run now evaluates every case and prints one `case <id>:`
  line per failing case instead of stopping at the first; the exit status and
  the final `evidence:` message are unchanged, and `--explain-format json`
  traces every case. Each failing case line is followed by indented,
  value-free details: for `expectedFacts`, the fact names the source schema
  does not declare or requires, the names whose values differ from the pack
  facts, or the lookup answer the pack route gave instead of a match.
- `evidencectl check` reports `source-route-input-alternative` at
  `sources.<id>.inputs` when a Source maps no complete alternative of a route
  whose input schema offers `oneOf` lookup keys, instead of the package loader
  refusing it later without a location. Target authority activation now says
  whether a grant supplies too few route inputs or enough for more than one
  alternative.
- BREAKING: `acquisitionCapabilities` is retired from the bundle and the
  runtime configuration, and the `source-batch` gate with it. Delete the
  member. An empty list
  (`acquisitionCapabilities: []`) is still accepted, and ignored, for one
  release; any non-empty list is refused. The bundle `apiVersion` is unchanged.
- BREAKING: new singular and request-batch authorized-material audit entries use
  `registry.evidence.audit/v3` and
  `registry.evidence.audit.request-batch/v3`. Every `/v3` access-attempt record
  requires a closed `executionBounds` object containing the effective positive
  `maximumDataOperations`, `acquisitionDeadlineMilliseconds`, and `maximumResponseBytes`
  captured from immutable runtime configuration before credentials or source
  effects. Terminal records omit the object. Retained authorized-material
  `/v2` entries remain readable history and must omit it;
  `registry.evidence.audit.authorization-refusal/v2` and
  `registry.evidence.local-audit-operation/v2` are unchanged. Update semantic
  audit readers before routing traffic to this runtime.
- The acquisition deadline now also gates admission to the terminal
  disclosure-release append, which is the disclosure-begin boundary. No release
  append is admitted after expiry. An append admitted before expiry completes without
  cancellation, and the exact audited
  response bytes may return afterward, so the deadline is not a hard response
  wall-clock cutoff. A signed source's verified `validUntil` remains an
  independent data-validity bound.
- BREAKING: The Node and Python clients rename the `requirement` member of a
  `request` to `handle`.
- BREAKING: The clients add error kinds `invalid-request` and `unavailable`, with
  Python `InvalidRequestError` and `UnavailableError`. A 4xx answer outside the
  `denied` and `not-available` cases is now `invalid-request` and a 5xx answer is
  `unavailable`; both were `protocol`. A 422 carrying `evidence.not-available` or
  an unregistered problem code is `not-available`.
- BREAKING: A downstream assertion is capped at the earliest `validUntil` of its
  verified signed sources, and an already expired cap is refused.
- BREAKING: Transit `key_version` policy pins are quoted strings.
- BREAKING: `evidencectl` adopts the shared report envelope. Machine-readable
  reports open with `ok`, `command`, `status`, `apiVersion` and `kind`, command
  members are flat, and every report carries the binary's displayed `version`
  and a `diagnostics` array. `status` is `complete`, `domain-refusal`,
  `usage-error` or `operational-failure`, matching exit codes 0 through 3.
  Command-specific results such as `declined` or `ready` move to `outcome`. An
  internal failure is reported as `evidencectl.internal-error` and exits 3.
- BREAKING: A runtime configuration file is refused with
  `platform.runtime-config.unsafe-file` when it or an ancestor directory is not
  owned by root or the runtime user, or is writable by group or others. A
  root-owned sticky ancestor stays allowed. This also covers OID4VCI
  configuration and bundle paths.
- The OID4VCI `jwt` proof ignores payload claims it does not use, such as
  `jti`, as RFC 7519 section 4 directs. `aud`, `iat` and `nonce` stay required,
  `exp` stays optional, `iss` stays refused, and header rules are unchanged. A
  refused proof now names the failed check in the `invalid_proof`
  `error_description` and in the service log (for example "the proof was not
  accepted: required claim `nonce` is missing"), without echoing nonces, keys or
  tokens.
- The SD-JWT VC verifier accepts a presentation that withholds whole outputs.
  A signed digest with no presented disclosure is a withheld output: refused
  when the policy marks the output `required`, otherwise absent from the
  result. A disclosed output must still match its concept and form, and a
  structured value is disclosed whole or not at all, so presenting some fields
  of one is refused. Duplicate, unreferenced and unknown disclosures are still
  refused, and a key-binding JWT still covers exactly the disclosures
  presented. Presentations that carried every disclosure verify as before.
- `evidencectl oid4vci` checks the `evidence-oid4vci` helper's reported
  version against its own before running it, as the Evidence runtime commands
  already do. A helper of another version, or one that does not identify
  itself, is refused with the path found, the version found and the version
  expected, instead of being run with the operator's configuration.
- `evidencectl explain` JSON reports each assertion definition's
  `validitySeconds` beside its `representations` and `subjectBinding`. The
  field is additive; the report `apiVersion` is unchanged.
- `evidencectl fixtures record-facts PROJECT --target TARGET --fixture FIXTURE
  --write` refreshes optional coequal `expectedFacts` from the matching
  Evidence runtime's final offline Adapter pack matches. It accepts editable
  synthetic projects only, preserves ordinary fixture expectations, omits
  facts for non-matches, and keeps fact values out of reports and diagnostics.

## 0.44.0 - 2026-10-27

- A normalized target document accepts an optional
  `signing.maximumAssertionValiditySeconds` (1 to 31,536,000, default 300) so a
  definition with a longer `validitySeconds`, such as a seven-day holder-bound
  credential, can be checked and built. Targets that omit it compile exactly as
  before.
- `evidencectl check` reads an optional `check-acceptances.yaml`. An exact,
  reasoned acceptance keeps its advisory warning visible while allowing
  `--deny-warnings` to pass; errors remain refusals.
- `evidencectl source suggest --map-selector` generates fixed path, query, and
  simple JSON request bindings from declared selector fields, with explicit
  mappings and validation of the supported request schema and preparation bounds.
- Rhai provides typed `to_string` overloads for canonical signed-integer and
  Boolean request text; opaque values and other types remain unconvertible.
- Human `evidencectl explain` output shows the Source-to-Output flow, fixed HTTP
  operations, named connections, Functions, private fact names, and limits.
- The downloadable source recipe catalogue includes checksum-covered DHIS2
  Tracker and OpenCRVS examples with reusable identity checks and synthetic
  fixture projects, using the existing source import and update lifecycle.
- BREAKING: the OID4VCI wallet delivery runtime requires an `audit` block. It
  records each offer's creating client and subject as keyed pseudonyms, and
  each wallet delivery outcome, in a durable journal. To upgrade, store a
  random audit hash key of at least 32 bytes under an enabled secret provider
  and name it in `audit.hashKeyRef`; set `audit.destination: file` with an
  absolute `audit.path` on durable storage, or `audit.destination: stdout`
  when a collector retains the stream; then run `evidence-oid4vci check
  --runtime-config FILE`. `serve` resolves the key and opens the journal as it
  starts and refuses to start if either fails. Back up the journal and the key
  together: without the key, its pseudonyms cannot be matched to new entries.
  Offer creation answers 503 and `/ready` reports not ready while the journal
  cannot be written.
- `evidencectl dev` retains redacted one-shot issuer setup logs in its private
  log directory and includes that directory in failed-start guidance.
- First library building blocks of the approved credential status profile
  (`CONCEPT.md` section 15.9): `registry-evidence-verifier` adds a
  `status_list` module with the Token Status List codec and a pure
  `check_status`; `registry-evidence` adds the status ledger module; and the
  OID4VCI adapter serves exchanges through a store interface that gains a
  PostgreSQL backend. The served runtime does not call the first two, no
  configuration selects the PostgreSQL store, and no credential carries
  `status` yet.

## 0.43.0 - 2026-10-21

- BREAKING: authored display fields reject prohibited Unicode controls, and
  checked project, target, authority, runtime, and fixture definition namespaces
  reject identifiers differing only by `-` versus `_`. Equivalent peer labels
  produce warnings. Run the applicable checks before upgrading; see
  [the upgrade notes](../../release/notes/v0.43.0.md#authored-text-and-identifier-checks).

## 0.42.0 - 2026-10-20

- `authentication.oidc.allowInsecureHttp` permits plain HTTP to the issuer and
  JWKS endpoint beyond loopback under the `local` assurance profile only.
  `production` and `evidence-grade` bundles still require HTTPS for both: a
  deployable bundle that sets the key to `true` is refused with a message naming
  it. The fixed `jwksSource.uri` is operator-declared, so it may resolve to a
  private or loopback address on any origin; cloud-metadata and link-local
  addresses stay refused.
- BREAKING: `EvidenceFixture` control keys use camelCase and both fixture forms
  reject unknown control keys. In an existing fixture, rename snake_case keys
  directly under the root, `common`, each `cases` item and `privacyExpectation`
  to camelCase, including `synthetic_only` to `syntheticOnly`,
  `coequal_acceptance_definition` to `coequalAcceptanceDefinition`,
  `privacy_expectation` to `privacyExpectation`, `observed_at` to `observedAt`,
  and `expected_value` to `expectedValue`. Use the
  [complete control-key mapping](../../release/notes/v0.42.0.md#evidence-authoring-and-local-development)
  for each location. Preserve nested source, response, selector, claim, fact and
  expected-value payload keys and Rhai ABI names. Run `evidencectl test PROJECT
  --target TARGET --deny-warnings`, then rebuild any package that captures these
  fixtures. Old control spellings report `config.removed-key` with the replacement;
  they are not aliases. Local client file checks now share the public 1 MiB
  document limit and positioned structural diagnostics with native registration.
- BREAKING: authoring uses one normalized `evidence.yaml` project with named
  Sources and Functions, AssertionDefinitions and declared Outputs, plus a
  separate target and complete target authority. Retired question/source/selector
  documents and local access policies are rejected. See the authoring reference
  and standalone example for the current model.
- BREAKING: use `evidencectl dev start PROJECT` to launch local development.
  The bare `dev --detach` and hidden `dev --project` spellings are removed.
- Each local issuer generation owns distinct private bind-mount paths derived
  from its retained session identity. Stop and clean remove its generated state.
- Targets now have closed nested schemas and field-addressed diagnostics.
  Production check refuses a missing governed public signing key before runtime
  delegation. Check and explain accept a target file or its containing directory.
- Target reading validates secret references, digest pins, issuer identifiers,
  direct claim names and assertion-issuer admission bounds before runtime
  delegation. Extract-only targets retain explicit empty HTTP bindings.
- Authoring Function checks use the same 64-level expression-depth ceiling as
  startup and evaluation, consistently across debug and release builds.
- `evidencectl check --file` accepts the standard `--deny-warnings` policy,
  as project checks do. Source suggestions name the actual project file and
  require authored fixtures before recommending fixture evaluation.
- Local audit inspection recognizes normalized authority metadata, every retained
  Output form and bounded holder-batch release sets while preserving minimized
  presentation and refusal on incoherent records.
- Token refusals name the supported RFC 8707 `invalid_target` code without
  exposing authorization-server descriptions. Local issuer startup reports the
  setup process exit status while discarding credential-bearing upstream output.
- Source import compares consumed Function dependencies independently of
  declaration order, so provenance-only updates do not spuriously affect definitions.
- BReg-backed source setup invokes BReg's native `--record-type` option for
  preparation and export. Use matching current BReg and Evidence tooling;
  Evidence's own `source add --entity` selection remains unchanged.
- The maintained authoring reference, generated configuration reference and
  first-hour tutorial chain use the normalized project and complete-grant model.
- Compiled Functions, generated source adapters and schemas use distinct artifact
  namespaces. Packaging refuses conflicting content, reserved output paths and
  file/directory aliases before writing a bundle. Rebuilt projects receive the
  revisions derived from their exact compiled artifact closure.
- Local assurance permits focused synthetic fixture suites. Production and
  evidence-grade still require complete case coverage; every present suite keeps
  the same structural and synthetic-data checks at load, with the same evaluator
  and privacy checks when run.
- Active consumer verification, role-bound assertions and FHIR credential
  tutorials use the normalized model. The FHIR example includes reviewed fixed
  HTTP sources, minimized Facts and Outputs, complete grants and offline proofs.

## 0.41.0 - 2026-10-13

- BREAKING: the published `registry-stack-client` Python package, which carries
  the Evidence client, requires Python 3.11 or later: its `Requires-Python` is
  `>=3.11` (was `>=3.10`), and its wheels are built against the Python 3.11
  stable ABI and named `cp311-abi3` (was `cp310-abi3`). Python 3.10 is no
  longer supported. Migration: run Python 3.11 or later. The
  `registry_evidence_client` wheels of an Evidence development build carry the
  same requirement and name, and `editors/README.md` names Python 3.11 or newer
  for `editors/configure.py`.

- BREAKING: the published `@registrystack/client` Node.js package, which
  carries the Evidence client, requires Node.js 24.11.0 or later: its
  `engines.node` is `>=24.11.0` (was `>=22.12.0`). Node.js 22 is no longer
  supported. Migration: run Node.js 24.11.0 or later.
  `editors/install.sh vscode` likewise needs Node.js 24 or later to package
  the VS Code extension.
- BREAKING: `evidencectl` drops two spellings it had stopped acting on. Each
  is now refused as any unknown command or argument is, as the usage error
  `evidencectl.usage` (exit status 2), before a project is read or written.
  - `evidencectl build` is an unknown command, where it was refused as
    `evidence.build.retired` (exit status 1). Run `evidencectl package` with
    the project directory as its positional argument and the same `--target`
    and `--output`.
  - `evidencectl init` and `evidencectl new` no longer accept
    `--generate-keys`, which was accepted beside `--openapi` and did nothing:
    a local project always generates its disposable keys. Drop the flag.

## v0.40.0 - 2026-10-11

- BREAKING: `evidence-oid4vci check`, `inspect`, and `serve` take
  `--runtime-config FILE` instead of `--config FILE`, and
  `EVIDENCE_OID4VCI_RUNTIME_CONFIG` instead of `EVIDENCE_OID4VCI_CONFIG`.
  Replace the flag and variable in scripts and deployment configuration.
  Neither old spelling is accepted.

### Local development

- `evidencectl dev start PROJECT --target TARGET --issuer-project OWNER
  --preserve-target-authenticated-context` explicitly preserves a selected
  local target's reviewed human `authenticated-context` bindings for a
  borrowed BReg issuer. The option compiles and validates the local target
  and accepts it only when its allowed clients and assertion issuers exactly
  match the borrowed owner's active first-party registrations, its authority
  otherwise matches the generated local access policies, and each
  `valueClaims` mapping covers the exact selector-field set. Human selectors
  use request-origin by default. Institutional-grant exchange is not a human
  substitute. A retained session refuses a restart in the other mode; run
  `evidencectl dev stop PROJECT` and `evidencectl dev clean PROJECT`
  before switching modes.

### Protocol words

- BREAKING: four transport and token words the Node.js and Python clients
  pass through from the shared HTTP primitives are kebab-case (CFG-NAME-2):
  the transport kind `response-too-large` (was `response_too_large`), the
  token kinds `invalid-credential` and `scope-narrowed` (were
  `invalid_credential` and `scope_narrowed`), and the refused-token code
  `unregistered-error-code` (was `unregistered_error_code`). The codes
  RFC 6749 section 5.2 registers keep the specification's spelling.
  Migration: change what a consumer of a client error compares. No file an
  adopter writes changes.
- BREAKING: five Evidence problem codes and the `type` URI derived from each
  are spelled in kebab-case: `evidence.invalid_request` is
  `evidence.invalid-request`, `request.selector_invalid` is
  `request.selector-invalid`, `auth.invalid_credential` is
  `auth.invalid-credential`, `evidence.rate_limited` is
  `evidence.rate-limited`, and `resource.not_found` is `resource.not-found`.
  The `error` label of `evidence_http_requests_total` carries the
  same words. The Version 1 problem contract and the generated schema and
  OpenAPI document state the new codes. The clients register the new codes
  only and report a body in the old spelling as a protocol failure.
  Migration: upgrade the gateway and every client in one step, and respell
  any match on `code`, `type`, or the `error` label. See "Protocol words" in
  [`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md).
- BREAKING: an unavailable item of the request-batch response states
  `result: evidence-not-available` in place of `evidence_not_available`. The
  Version 1 request-batch response contract and the generated schema and
  OpenAPI document state the new word, and the verifier, the client, and
  both bindings refuse a response that carries the old one. Migration:
  upgrade the gateway and every client in one step; code of your own that
  reads the envelope matches the new word.
- BREAKING: five error kinds are spelled in kebab-case. The verifier's
  `malformed_jws`, `protected_header`, and `key_binding` are `malformed-jws`,
  `protected-header`, and `key-binding`; the client's `not_available` and the
  nonce error's `not_canonical` are `not-available` and `not-canonical`. The
  Node.js and Python bindings carry the same words in `kind` and, for a
  verification failure, in `code`. Migration: a caller that catches by error
  class changes nothing; a comparison with one of the five words is
  respelled.
- BREAKING: `evidencectl audit view` prints each `reason=` word as the
  audit record spells its decision: `not_authorized`, `no_match`,
  `fact_missing`, `dependency_failure`, `evaluation_failure`, and
  `signing_failure` are `not-authorized`, `no-match`, `fact-missing`,
  `dependency-failure`, `evaluation-failure`, and `signing-failure`. The
  `artifact` of a deployment-target refusal in an `evidencectl` diagnostic is
  `deployment-target` in place of `deployment_target`. Migration: a script
  that matches the view's output or a diagnostic's `artifact` matches the
  new spelling. No audit record changes.
- BREAKING: the five fixed problems of the local source mock that
  `evidencectl` serves state their `code` in kebab-case:
  `source-mock.not-found`, `source-mock.method-not-allowed`,
  `source-mock.unsupported-route`, `source-mock.generation-failed`, and
  `source-mock.busy`. Migration: a local script that matches a mock
  problem `code` matches the new word.
- BREAKING: the metric label values Evidence defines are spelled in
  kebab-case. The `status` label of `evidence_http_requests_total`,
  `evidence_http_request_duration_seconds`, and the two
  `evidence_oid4vci_http_*` series is `client-error` or `server-error` in
  place of `client_error` or `server_error`, and so is the `status` field
  of a structured request log. The `outcome` label of
  `evidence_oid4vci_outcomes_total` carries its eighteen words with hyphens
  (`nonce-tampered`, `credential-issued`, `evidence-not-available`, ...).
  Metric names, label names, and the OAuth and OID4VCI error codes the
  delivery front end passes through its `error` label are unchanged.
  Migration: respell the label values in every dashboard query, recording
  rule, alert rule, and log filter. See "Protocol words" in
  [`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md).
- BREAKING: `evidencectl dev` reads the `mapping` of an exchange issuer in
  the borrowed Base Registry Engine owner's `.breg/dev/clients.json` in the
  spelling the owner writes: `institutional-grant` and `first-party`. It
  matched `institutional_grant` and `first_party`, which the owner no
  longer accepts, so every borrowed exchange registration was refused.
  Migration: none for a `clients.json` already upgraded for the Base
  Registry Engine; an owner file in the old spelling is refused by
  `bregctl` first.

### Stable move

- BREAKING: `evidence.yaml` opens with `apiVersion:
  id.registrystack.org/formats/evidence/bundle/v1` and `kind: EvidenceBundle`
  in place of `version: 1`, which is refused as `config.removed-key` with the
  two lines named. Migration: replace the first line of a hand-written bundle
  with the two members, regenerate `SHA256SUMS`, and re-pin
  `configurationRevision`; rebuild a compiled bundle with `evidencectl build`.
  See "Stable move" in [`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md).
- BREAKING: the runtime file declares `apiVersion:
  id.registrystack.org/formats/evidence/runtime/v1alpha1`. The earlier
  `registry.registrystack.org/evidence-runtime/v1alpha1` is refused as
  `config.retired-api-version` with the new value named. Migration: replace
  the `apiVersion` line of `runtime.yaml` and of the `runtime` member of each
  target settings file.
- BREAKING: a code list opens with `apiVersion:
  id.registrystack.org/formats/evidence/codelist/v1alpha1` and `kind:
  EvidenceCodelist`, names its identifier `uri`, states its form with `type:
  code-list` or `type: mapping`, and spells a mapping's outputs
  `allowedOutputs`. `id` and `allowed_outputs` are refused as
  `config.removed-key` with the replacement named, and
  `evidence.codelist.invalid-form` is no longer reported. Migration: add the
  two envelope lines and the `type` member, rename the two keys, regenerate
  `SHA256SUMS`, and re-pin `configurationRevision`.
- BREAKING: a code list `uri` holds no whitespace and no control character,
  and its limit of 512 is counted in characters, as the code list schema
  states it. An identifier with a space, tab, or line break at either end or
  inside is refused with `config.invalid-value` at `/uri`; it was accepted and
  kept as written while the URI parser read it without the character. An
  identifier of at most 512 characters that takes more than 512 bytes is now
  read; a `bucketScheme` that cites one uses the same character bound.
  Migration: remove the character from the identifier, regenerate
  `SHA256SUMS`, and re-pin `configurationRevision`.
- BREAKING: bundle URI validation and client profile URI identities count
  at most 512 Unicode characters, matching the frozen Version 1 `uri` schema.
  Code list versions count 1 through 128 characters and refuse control
  characters, also stated in their authoring schema. Valid multibyte values
  within those bounds are accepted; frozen schemas and request preparation
  bounds are unchanged. Migration: remove controls from versions, regenerate
  `SHA256SUMS`, and update package and configuration pins.
- BREAKING: the policy files `evidence verify --policy` and `evidence
  verify-presentation --policy` read open with `apiVersion` and `kind`
  (`id.registrystack.org/formats/evidence/verification-policy/v1` with
  `EvidenceVerificationPolicy`, and
  `id.registrystack.org/formats/evidence/holder-bound-verification-policy/v1`
  with `EvidenceHolderBoundVerificationPolicy`). A file without them is
  refused as `config.missing-envelope`. Migration: add the two lines at the
  top of every retained policy file. Rust, Node.js, and Python prepared
  requests and batches now return the complete enveloped policy document;
  retained contexts carry that same document under `verificationPolicy`.
  Prepare fresh retained contexts with the updated client. With independently
  pinned subject expectations, write `verificationPolicy` directly to a
  standalone CLI policy file. A first-use draft retains its existing empty
  `expectedSubjects` and is not a standalone CLI policy. The retained schema
  marker remains `registry.evidence-client.retained-verification/v1`; contexts
  with an unenveloped policy are refused. Rust struct literals for
  `EvidenceVerificationPolicyDocument` and `HolderBoundPresentationPolicyDocument`
  must supply typed `api_version` and `kind` fields; `Default::default()`
  selects each field's only supported value. Prepare options and verification
  decisions are unchanged.
- BREAKING: in the bundle, a request's `timeoutMilliseconds` is
  `attemptTimeoutMilliseconds`, and `concurrencyLimit` on a request and on a
  source connection is `maximumConcurrency`. The old keys are refused as
  `config.removed-key` with the replacement named. Migration: rename the keys
  in `evidence.yaml`, in authored `sources/*.yaml`, and under
  `sourceConnections` in target settings; keep the values, regenerate
  `SHA256SUMS`, and re-pin `configurationRevision`.
- BREAKING: in the runtime file, `audit.retainDays` is `audit.retentionDays`
  and the Transit signer's `timeoutMilliseconds` is
  `attemptTimeoutMilliseconds`. The old keys are refused as
  `config.removed-key` with the replacement named. Migration: rename the two
  keys in `runtime.yaml` and under the `runtime` member of each target
  settings file; keep the values.
- The bundle and runtime schemas type every `...Ref` secret member as
  `$defs/SecretReference`, the shared definition name, in place of
  `$defs/secret-ref`. The grammar and every file are unchanged.
- BREAKING: the bundle union tags are spelled `type`: a source's `transport`,
  an authentication's `kind`, a path binding's `from`, a statement parameter
  binding's `kind`, and an acquisition's `kind` are refused as
  `config.removed-key` with `type` named. Migration: rename the five tags and
  keep the values, in `evidence.yaml`, in every authored `sources/*.yaml`, and
  under `sourceConnections` in every target `settings.yaml`; regenerate
  `SHA256SUMS` and re-pin `configurationRevision`.
- BREAKING: the access-token key source is tagged by `type`:
  `authentication.oidc.jwksSource.kind` is refused as `config.removed-key`
  with `type` named. Evidence still reads keys from `type: uri` only.
  Migration: rename the key and keep the value, in `evidence.yaml`, in every
  target `governance.yaml`, and in the governance part of every authored
  target `settings.yaml`; regenerate `SHA256SUMS` and re-pin
  `package.expectedDigest` and `configurationRevision`.
- BREAKING: every bundle states `authentication.oidc.allowedClients` and
  `authentication.oidc.requiredScopes`, each as the keyword `unrestricted` or
  a list of at least one value. An omitted member is refused as
  `config.missing-key` and an empty list as `config.invalid-value`; neither
  means "no gate" any longer. Migration: add the absent member under
  `authentication.oidc` with `unrestricted` to keep today's behavior, or list
  the admitted values, then regenerate `SHA256SUMS` and re-pin
  `package.expectedDigest` and `configurationRevision`. See "Stable move" in
  [`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md).
- BREAKING: the runtime file tags its signer with `signer.type`; `signer.kind`
  is refused as `config.removed-key` with the replacement named. Migration:
  rename the key in `runtime.yaml` and under the `runtime` member of every
  target `settings.yaml`; keep the value.
- BREAKING: a client profile opens with `apiVersion:
  id.registrystack.org/formats/evidence/client-profile/v1` and `kind:
  EvidenceClientProfile`, and a reviewed contracts file with `apiVersion:
  id.registrystack.org/formats/evidence/client-contracts/v1` and `kind:
  EvidenceClientContracts`, in place of the `schema` header, which is refused
  as `config.removed-key` with the two members named. A profile tags its
  private key reference with `privateKey.type`; `privateKey.source` is
  refused the same way. The SDK types carry `api_version` and `kind` in place
  of `schema`. Migration: replace the `schema` line of each file with the two
  members and rename `privateKey.source` to `privateKey.type`, keeping the
  value; a Base Registry Engine project does the same in
  `evidence/contracts.json` and rebuilds its package. See "Stable move" in
  [`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md).
- BREAKING: the key of every id-keyed map in `evidence.yaml` and
  `runtime.yaml` is a local identifier as every Registry Stack format writes
  one: a lowercase letter, then up to 63 lowercase letters, digits, `_`, or
  `-`. That covers `selectorProfiles`, `sourceConnections`, `sources`,
  `authorityProfiles`, a selector profile's `fields`, `pathBindings` and path
  placeholders, `valueClaims`, `derivation.parameters`, and the runtime
  `outboundTls.trustProfiles` and `sourceExtracts`. A key with a dot or over
  64 characters is refused at the key. Adapter and statement parameter names
  and `assertionIssuers` client identifiers keep their spelling. Migration:
  rename each such key and every reference to it, coordinate a renamed
  selector profile or field with the callers that send it, regenerate
  `SHA256SUMS`, and re-pin `configurationRevision`.
- BREAKING: the bundle names the issuer URI `issuer.uri` and each concept URI
  `requirements[].concepts[].uri`. The old `id` keys are refused as
  `config.removed-key` with `uri` named.
  Migration: rename the two keys and keep the values, in `evidence.yaml`, in
  each target `governance.yaml`, and in the governance part of each authored
  target `settings.yaml`; then regenerate `SHA256SUMS`, update
  `package.expectedDigest`, and re-pin `configurationRevision`.
- BREAKING: a bundle requirement names its URI `requirements[].uri`. The old
  `id` key is refused as `config.removed-key` with `uri` named. A request,
  the definitions document, and an assertion are unchanged. Migration: rename
  the key and keep the value in every requirement of `evidence.yaml`; then
  regenerate `SHA256SUMS`, update `package.expectedDigest`, and re-pin
  `configurationRevision`.
- BREAKING: the holder-bound batch ceiling is `maximumHolderBoundBatchSize`
  in every place Evidence writes or reads it: the bundle (`evidence.yaml`,
  top level and `sources.*.evidence.contract`), the
  `registry.evidence-definitions/v1` document served at
  `GET /v1/evidence/definitions`, the OpenAPI document, and the
  `maximum_holder_bound_batch_size` field of the Rust client's
  `EvidenceDefinitionsDocument`. It was `holderBoundBatchMaxSize`
  (`holder_bound_batch_max_size`). The value, its range of 1 through 16, and
  the meaning of omission in a bundle are unchanged. There is no alias: a
  bundle that writes the old key is refused as `config.removed-key` with the
  new name, and the client, `evidence-oid4vci`, and `evidencectl doctor`
  refuse a definitions document carrying the old member as they refuse any
  unknown member. Migration for an operator: rename the key in
  `evidence.yaml`, then regenerate `SHA256SUMS`, update
  `package.expectedDigest`, and re-pin `configurationRevision`. Migration
  for a relying party or an SDK caller: upgrade Evidence Gateway and every
  client, binding, and protocol adapter that reads its definitions response
  in one step, and rename the member wherever your own code reads the
  document.
- BREAKING: a bundle concept states its value form as
  `requirements[].concepts[].type`. The old `form` key is refused as
  `config.removed-key` with `type` named; the values and the constraints
  each one fixes are unchanged, and the definitions document, a verification
  policy, and a source's fact contract keep `form`. Migration: rename the
  key and keep the value in `evidence.yaml`, then regenerate `SHA256SUMS`,
  update `package.expectedDigest`, and re-pin `configurationRevision`.
- BREAKING: a concept's `form` is a mapping named by `type` in every place
  Evidence writes or reads it: the fact contract a bundle pins under
  `sources.*.evidence.contract`, a verification policy and a holder-bound
  verification policy file, a reviewed contracts file, the
  `registry.evidence-definitions/v1` document served at
  `GET /v1/evidence/definitions`, the OpenAPI document, and the policy object
  handed to a client library. `form: boolean` becomes `form: {type: boolean}`,
  the same for `integer`, `string`, `date-bucket`, `time-bucket`,
  `entity-reference`, and `structured`, and
  `form: {list: {items: string, minimumItems: 1, maximumItems: 8, unique: true}}`
  becomes
  `form: {type: list, items: string, minimumItems: 1, maximumItems: 8, unique: true}`.
  The form names, the list's members, and their bounds are unchanged, and so
  are the Rust variants `DefinitionConceptForm` and `ExpectedFormDocument`
  expose. There is no alias: a file in the old shape is refused, a bare name
  as `config.invalid-type` and a `list` member as `config.removed-key` with
  the shape to write, and a client refuses a definitions document or a policy
  object in the old shape. A signed assertion, an SD-JWT VC, and an audit
  record never carried this union and are unchanged. Migration for an
  operator: rewrite each form under `sources.*.evidence.contract` in
  `evidence.yaml`, then regenerate `SHA256SUMS`, update
  `package.expectedDigest`, and re-pin `configurationRevision`. Migration for
  a relying party or an SDK caller: upgrade Evidence Gateway and every
  client, binding, and protocol adapter that reads its definitions response
  in one step; rewrite the `form` of each `expectedOutputs` entry in every
  retained policy file and in code that builds the policy object; and fetch
  each reviewed contracts file again. See "Stable move" in
  [`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md).
- BREAKING: a source that authenticates to its token endpoint with a signed
  client assertion declares `authentication.type: oauth2-private-key-jwt`.
  `oauth2-client-credentials` is the shared-secret form alone and requires
  `clientSecretRef` and `credentialPlacement`; `clientAssertionKeyRef` or
  `clientAssertionAudience` under it is refused as `config.unknown-key` at
  the key, with the new type named. The token request is unchanged.
  Migration: change `type` to `oauth2-private-key-jwt` wherever an
  `authentication` mapping carries `clientAssertionKeyRef`, in
  `evidence.yaml`, an authored `sources/*.yaml`, and an authored target
  `settings.yaml`, then regenerate `SHA256SUMS`, update
  `package.expectedDigest`, and re-pin `configurationRevision`.
- BREAKING: a source request states one `path`, a literal or a template.
  A path that names a placeholder requires `pathBindings`, and a path
  without one takes none. `pathTemplate` is refused as `config.removed-key`
  with `path` named, and `path` is 2 to 2048 bytes in both forms. The
  request the runtime sends is unchanged. Migration: rename
  `request.pathTemplate` to `request.path` and keep the value, in
  `evidence.yaml` and in an authored `sources/*.yaml`, then regenerate
  `SHA256SUMS`, update `package.expectedDigest`, and re-pin
  `configurationRevision`.
- A bundle requirement that repeats the `uri` of an earlier requirement is
  refused as `config.duplicate-id` at the copy's `uri`, with the first
  requirement as a related position, in place of
  `evidence.bundle.invalid-requirement`. A script that matches on the code
  matches on the new one.
- `evidence check` reports a bundle, a code list, or a fixture file over the
  1 MiB document cap as `yaml.too-large` at that file, in place of
  `evidence.package.too-large` at the package directory. A package file
  that is no configuration document keeps the package code.
- `evidence check` reports a package entry that is no regular file, such as
  a symbolic link, at each bundle member that names it, with the line and
  column of the value. The code stays `evidence.package.unsafe-entry`, and
  an entry no bundle member names stays at the package directory.
- A bundle whose derivation parameter is an integer outside the safe
  integers, or whose list concept declares `minimumItems` or `maximumItems`
  outside 1 to 64, is refused as `config.out-of-range` at the value, in
  place of `evidence.bundle.invalid-requirement` at the requirement.

### Evidence clients and OID4VCI

- BREAKING: the `evidence-oid4vci` runtime file has an envelope
  (`apiVersion`, `kind`) and a published schema, binds listeners with
  `bind`, names the delivery client key as a secret reference
  (`tokenClient.privateKeyRef`) where it was a file path, and states
  `offers.authorizedClients` and `offers.requiredScopes`. `evidence-oid4vci
  check` reports positioned, coded diagnostics, supports `--format json` and
  `--deny-warnings`, and exits 0, 1, 2, or 3. Every change, its migration
  step, and the old-message-to-code table are in
  [`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md), section "Evidence clients
  and OID4VCI".
- BREAKING: `evidencectl check --file <path> --deny-warnings` is refused as
  a usage error (exit 2). A single-file check reports no warnings, so the
  flag silently did nothing. Drop `--deny-warnings` from `--file` invocations.
- BREAKING: the Evidence client reads its profile and reviewed contracts
  through the shared configuration reader. Their schemas are generated and
  published under `id.registrystack.org`, replacing the hand-written
  `client-profile.schema.yaml` and `client-contracts.schema.yaml`; `null`
  members, contracts over 1 MiB, and control characters in `clientId` are
  refused. The added `read_client_profile` and `read_reviewed_contracts`
  return positioned, coded diagnostics. Migration steps and codes are in the
  same release-note section.

### Evidence authoring tools

- BREAKING: `evidencectl source mock serve`, `generate`, and `check` no longer
  accept the retired `--project` flag (use the positional project directory),
  and `evidencectl client profile create` and `client contracts fetch` no
  longer accept `--out` (use `--output`). See "Evidence tooling files" in
  [`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md).
- BREAKING: `evidencectl` no longer accepts the second spellings of arguments
  that have a current one. `--project` is refused on `target explain`,
  `dev stop`, `dev clean`, `source add`, `source suggest`, `source detach`,
  `fixtures run`, and `tooling editor` (use the positional project directory);
  `keygen` refuses `--out-dir`, `--public-out`, and `--out` (use
  `--output-dir`, `--public-output`, and `--output`); `jwks` refuses `--out`
  (use `--output`). The seed of a mock plan is bounded by the shared reader
  and refused as `config.out-of-range`. See "Evidence tooling files" in
  [`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md).
- BREAKING: a file under `sources/` opens with `apiVersion`
  (`id.registrystack.org/formats/evidence/source/v1alpha1`) and `kind`
  (`EvidenceSource`), and a file under `selectors/` with
  `id.registrystack.org/formats/evidence/selector/v1alpha1` and
  `EvidenceSelector`. Both are read by the shared configuration reader, have a
  generated schema mapped for editors, and lose the two lines before the
  compile. A BReg export writes them. Migration: add the two lines at the top
  of every such file; see "Evidence tooling files" in
  [`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md).
- `evidencectl` writes the mock plan and the access policy and client
  documents with sequences indented beneath their keys, and reports a refused
  `source mock` argument combination (`--http-addr`, `--path-parameter`) as a
  diagnostic with an `evidence.mock.*` code and a fix sentence.
- `evidencectl check --file <file>` checks one client profile, reviewed contracts
  file, development state file, source-import baseline or journal, source
  resolution file, or source export manifest offline, with the shared
  diagnostics and exit codes 0, 1 and 3.
- BREAKING: the resolution file `evidencectl source diff` and `evidencectl
  source update` read through `--resolutions` opens with `apiVersion`
  (`id.registrystack.org/formats/evidence/source-resolution/v1alpha1`) and
  `kind` (`EvidenceSourceResolution`) in place of `formatVersion`, names each
  resolution with `type` in place of `choice`, and is read by the shared
  configuration reader. A resolution of `keep` or `adopt` takes no other
  member. A generated JSON Schema ships with it. See "Evidence
  tooling files" in [`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md).

- BREAKING: the source-import baseline (`.evidence/source-imports/state.json`)
  and transaction journal (`.evidence/source-imports/transaction.json`) open
  with `apiVersion` and `kind` in place of `formatVersion`. `evidencectl source
  import` refuses a file in the earlier shape with a message that names the
  fix. See "Evidence tooling files" in
  [`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md).

- BREAKING: the session state `evidencectl dev` retains in
  `.evidence/dev/state.json` opens with `apiVersion`
  (`id.registrystack.org/formats/evidence/dev-state/v6`) and `kind`
  (`EvidenceDevState`) in place of `schema`, and omits `caller`,
  `issuerProject`, `issuerOwner`, and `failure` when unset where it wrote
  `null`. `evidencectl` refuses state in the earlier shape with a message that
  names the fix. Migration: see "Evidence tooling files" in
  [`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md).

- BREAKING: every `evidencectl --format json` report carries `apiVersion`
  (`id.registrystack.org/formats/evidence/ctl-report/v1alpha1`) and `kind`
  (`EvidenceCtlReport`) after `ok`, `command`, and `status`. A consumer that
  compared a whole report for equality, or rejected unknown members, must
  accept the two new members. The release note "Evidence tooling files" has
  the migration step.

- BREAKING: every authored YAML document
  opens with `apiVersion` and `kind`, and is read by the shared configuration
  reader: `${...}`, anchors, aliases, tags, unknown, duplicate, and null keys
  are refused at their line and column. `evidencectl check --deny-findings`
  is now `--deny-warnings`, its report lists `diagnostics` with
  `severity: warning`, its codes follow `evidence.<area>.<condition>`, and
  `--production` requires `--target`. [`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md)
  ("Evidence authoring tools") gives each migration and the full code table.
- BREAKING: a question answer's concept URI is written `answers[].uri`, no
  longer `answers[].id`; a file that keeps `id` under an answer is refused as
  `config.removed-key`. Migration: rename the key in every
  `questions/*.yaml`.
- BREAKING: `evidencectl test` and `evidencectl fixtures run` read every
  `fixtures/*.yaml` of an editable project through the shared configuration
  reader before compiling or running anything, so a file the reader refuses
  is reported with its own code, pointer, line, and column
  (`yaml.anchor`, `config.wrong-kind`, `yaml.too-large`, and the rest) and no
  `evidence` step runs against it; the generic `evidencectl.fixtures.failed`
  stays for a run whose cases fail. A `fixtures/*.yaml` file that no question
  references and that is not an `EvidenceFixture` is now refused. Migration:
  move such a file out of `fixtures/`, or give it the fixture envelope.
  `evidencectl test --deny-warnings` and `evidencectl fixtures run
  --deny-warnings` are new and make a reader warning exit 1.

- BREAKING: a question refuses, at the member that carries it, each name its
  compiled bundle would refuse: an `id` over 47 bytes when the question reads
  an `operation` and has one subject, an `id` and a `role` over 46 bytes
  together or a `role` with a dot when it has several, and a dot in a
  `selector`, a `profile`, an entry of `profiles`, or a `source.ref`. The codes
  are `evidence.question.compiled-name-length` and
  `evidence.question.compiled-name-dot`. Such a project already failed, later,
  at the bundle check. Migration: shorten or rename the member in the
  question file.
- An access policy compiles to an authority profile named by the first 42
  characters of its requester tag, which fits the bundle's 64-character local
  identifier; the profile's `requesterTags` carries the tag whole, and callers
  are matched as before.

### Evidence runtime

- `evidence check --format json` and `evidence check-policy --format json`
  carry `apiVersion` (`id.registrystack.org/formats/evidence/ctl-report/v1alpha1`)
  and `kind` (`EvidenceCtlReport`) after `status`, as every `evidencectl`
  report does. Two members are added and none moves, so this is not breaking
  for a consumer that ignores unknown members.
- BREAKING: plain `evidence check` is offline. It reads the runtime file,
  verifies and compiles the package, reads each CA bundle, and checks the
  bindings between them, and reads no secret material, file modes, extract
  freshness, signer, audit destination, or network. Run
  `evidence check --require-runtime-dependencies` on the target host for the
  full proof. Exit codes: 0 clean, 1 refused, 2 usage, 3 an input could not
  be read.
- BREAKING: `evidence check` reports every problem in the shared diagnostic
  shape with a three-segment code and a summary line, writes one JSON
  document with `--format json`, and adds `--deny-warnings` and
  `--environment`.
- BREAKING: the bundle, the runtime file, code lists, fixtures, fact schemas,
  and both verification policies are read by the shared configuration
  reader: the shared YAML subset, unknown keys refused at their line and
  column, `${...}` refused in the bundle, code lists, and policies, and every
  bundle and runtime integer bounded.
- BREAKING: `service.publicOrigin`, `publication.endpointUrl`, and each
  `baseUrl` refuse userinfo, a scheme other than `http` or `https`, or more
  than 2048 characters.
- BREAKING: a fixture opens with
  `apiVersion: id.registrystack.org/formats/evidence/fixture/v1alpha1` and
  `kind: EvidenceFixture` in place of `fixture: <id>`.
- BREAKING: `--runtime` and `REGISTRY_EVIDENCE_RUNTIME` exit 2 (usage).
- `evidence check-policy` checks one verification or holder-bound
  verification policy offline, as `verify` and `verify-presentation` read it.
- The code list JSON Schema is generated from the reader types, and
  `editors/configure.py` maps deployment-project files to their schemas.

Migration steps and the diagnostic code table:
[`release/notes/config-conventions/evidence.md`](https://github.com/registrystack/registry-stack/blob/v0.40.0/release/notes/config-conventions/evidence.md), section "Evidence runtime".

## v0.39.0 - 2026-10-06

- BREAKING: before 1.0, a release reads only the state its immediate
  predecessor wrote. This release reads state written by v0.38.0 and nothing
  older. If you run an older release, upgrade one release at a time and finish
  each release's upgrade steps before starting the next. The entries below
  remove what served only releases before v0.38.0.
  - `release/scripts/rehearse-upgrade.py` rehearses an Evidence upgrade only
    from a deployment v0.38.0 packaged. It no longer rewrites a runtime file
    or a governance file from an earlier grammar, and it always starts
    `evidence` with `--runtime-config`.
  - `evidencectl dev --mint-port` and `--mint-bin` are unknown arguments
    (exit status 2), where they were refused as `evidence.dev.mint-retired`.
    Retained dev state under any schema but
    `registry.evidencectl.dev-state/v6` is refused as an unsupported local
    state schema, without the Mint guidance, and left untouched. Stop it with
    the release that wrote it, or move `.evidence/dev` aside, then start a
    fresh session.
  - Dev state that lacks `namePrefix`, or that names a subject's selector with
    `selectorProfile` and `selectorField` instead of `selectors`, is refused
    as invalid. Start a fresh session.

## v0.38.0 - 2026-10-01

- `evidence-oid4vci` omits `response_types_supported` from its OAuth
  authorization-server metadata. OpenID4VCI 1.0 Final permits the omission
  for a server that supports only the Pre-Authorized Code Grant, and the
  service no longer publishes an empty array for this multi-valued member.
  The metadata still does not advertise an authorization endpoint or an
  unsupported authorization response (#1785).

- An `http-json` source may declare `evidence` to read one predefined
  assertion from another Evidence deployment. The block pins one reviewed
  audience-scoped definition that supports `signed-jws`, its independently
  accepted public keys in `trustedJwks`, optional `revokedKeyIds`,
  `maximumAssertionLifetimeSeconds`, and `clockSkewSeconds`. Rust draws a
  fresh request nonce for every acquisition, sends the request with the
  ordinary source credential, and verifies the signed answer before
  projection; the preparation script supplies only the subjects, and
  extraction sees only `{"values": {...}}` keyed by concept handle. The
  source needs a fixed `POST` path ending in `/v1/evidence`, `query:
  forbidden`, `jsonBody: required`, and no `Accept` override, and it cannot
  declare `batch`, `unresolvedProblem`, or `forwardAccessAttribution: true`.
  Every selector in the pinned definition must use `valueOrigin: request`:
  the upstream authenticates this service's own source credential, so an
  `authenticated-context` or `authenticated-grant` selector is refused at
  configuration validation (#1774).

- `evidence-oid4vci` validates the complete discovered Evidence catalog
  against the Evidence request contract, and refuses the whole catalog when
  any one definition fails, instead of advertising the valid remainder.
  `CredentialCatalog::derive` now returns a `Result`. Each offered selector
  must carry exactly the published field set with values of the published
  type and bounds, checked before an offer secret or exchange state exists,
  so an unusable request is refused before a wallet spends its single-use
  code (#1773).

- `registry-evidence-client` publishes its offline request contract for an
  integrator that owns its HTTP transport:
  `EvidenceDefinitionsDocument::validate_for_request`,
  `DefinitionSelector::accepts_request_values`,
  `PreparedEvidenceRequest::prepare`,
  `PreparedEvidenceRequest::claim_request_json`, which claims the single
  send, and `RetainedEvidenceVerification::from_prepared`. None of them
  performs I/O.

- An `http-json` source may set `forwardAccessAttribution: true` to send the
  verified requester and authorized purpose, base64url encoded, in the
  reserved `Registry-Access-Requester` and `Registry-Access-Purpose` headers.
  The headers grant no source authority; the source must trust this service
  as an intermediary on its own terms.

- An inline proof `jwk` in `evidence-oid4vci` accepts only the `kty`, `crv`,
  `x`, `y`, `alg`, `kid`, and `use` members, with `use` only as `sig`, the
  same closed set a `did:jwk` proof already had. A key carrying any other
  member is refused instead of having the member dropped.
  `registry-evidence-client` refuses a holder-bound batch answer whose
  credential count differs from the number of presented holder keys.

- BREAKING: a requirement's `subjectRoles[].role` is limited to 64 bytes
  instead of 128, in the bundle schema and at startup, to match the Evidence
  request contract. A bundle with a longer role now fails startup; shorten
  the role and every grant, request, and derivation input that names it.

- Publish an `evidence-oid4vci` Docker image from v0.38.0 alongside the
  existing release binary (#1760).

## v0.36.0 - 2026-09-29

- `evidencectl audit show --last-operation` reads a retained history that
  holds request-batch entries instead of refusing it, and refuses with
  `evidence.audit.request-batch` when the last operation is a batch. An
  operation that ended in a denial or a transient failure after its access
  prints `DISCLOSURE DENIED` or `TRANSIENT FAILURE` with its reason instead of
  failing, and earlier operations left without an outcome are counted on an
  `EARLIER OPERATIONS WITHOUT AN OUTCOME` line. Refusals name a running writer,
  a malformed entry, or an unrecognized outcome with their own codes. The
  internal core view moves to `registry.evidence.local-audit-operation/v2`,
  which adds `unmatchedEarlierOperations`, so `evidence` and `evidencectl` must
  be the same version.

- `evidence serve` writes its operational records to standard error instead of
  standard output, so a `stdout` audit destination carries audit entries alone.
  A collector that read Evidence logs from standard output reads standard error
  instead.

- BREAKING: `evidencectl` follows the shared ctl report and exit contract.
  - Under `--format json` every command writes one object on standard output
    and nothing on standard error. It opens with `ok`, `command`, and
    `status`, then the command's own members, and every member name is
    camelCase; a map keyed by authored identifiers, such as
    `selectorProfiles`, keeps those identifiers as its keys.
    The former `operation` member is replaced by `command`. Refusals use the
    same object with `ok: false` and diagnostics that name the next command.
    A command-line error reports `command: "usage"` and `status:
    "usage-error"`.
  - `fixtures run` and `test` reports rename `evaluated_cases`,
    `failing_case`, `expected_class`, and `observed_class` to
    `evaluatedCases`, `failingCase`, `expectedClass`, and `observedClass`.
    A run that evaluated no case carries the diagnostic
    `evidencectl.fixtures.no-case`.
  - `source suggest` notes move from standard error into the report's
    `notes` member, and its equivalent command names the project
    positionally.
  - Exit classes are `0` success, `1` domain refusal or failing fixture, `2`
    usage, and `3` operational failure. A file that cannot be read or a
    missing local dev session now exits `3` instead of `1`.
  - Every command that reads one project takes it as a positional
    `<project>`. The former `--project` flag stays accepted but hidden on
    those commands; `source import`, `source diff`, `source update`, and
    `target new` still document it. `doctor` keeps its visible `--project`,
    and `access` and `audit show` still act on the current directory; none
    of these takes a positional project.
  - `test` and `fixtures run` accept `--format junit`: one JUnit XML document
    on standard output, one test case per traced case, and the human summary
    on standard error. Other commands refuse it as a usage error.
  - `dev start --name-prefix <prefix>` sets the local issuer container name
    prefix, `evidence-dev` by default, so parallel jobs on one host keep
    their containers apart. A restart without the flag reuses the session's
    prefix, and a different prefix is refused until `dev clean`.
  - To migrate, read `command` instead of `operation`, read the camelCase
    fixture keys, parse JSON reports from standard output alone, treat exit
    `3` as an unavailable dependency, and replace `--project <dir>` with
    `<dir>` in scripts for the commands that now take a positional project.

- Fix: `evidencectl access policy add` and `access client add` set their
  directories to the intended modes after creating them, so they no longer
  refuse the directory they just created when the operator's shell runs under
  a strict umask such as `077`.
- Fix: a request batch with more items than `burstPerPrincipal`, or a
  holder-bound release presenting more holder keys than the burst, is refused
  as `evidence.invalid_request` (400) without `Retry-After` and charges
  nothing. It previously returned `evidence.rate_limited` with a retry hint,
  although the bucket never refills past the burst and the retry could never
  be admitted. `evidence check` and `evidencectl doctor` now warn when
  `rateLimits.burstPerPrincipal` is below the largest request cost the bundle
  admits (sixteen items for a request batch against any audience-scoped
  requirement, or `holderBoundBatchMaxSize` for a holder-bound release with
  `sd-jwt-vc-batch`), naming both numbers and the key. The shipped reference
  deployment targets, reference deployment projects, BReg Evidence starters,
  and the `evidencectl` local bundle now set `burstPerPrincipal: 16`.
- Add: an HTTP source response whose shape drifted from the declared
  projection (a selected container missing or of another JSON type, or a
  selected leaf missing beside a member the projection does not select, which
  is what a rename leaves) increments the new
  `evidence_source_shape_drift_total{source}` counter and writes a
  rate-limited `WARN` naming the source and the declared JSON pointers. A 404
  that is not the source's declared `unresolvedProblem` still answers
  `source.unavailable`, and now writes a rate-limited `WARN` saying the source
  answered 404 with an undeclared shape. Neither record carries a response
  value, an undeclared member name, a selector, or a subject.

## v0.35.0 - 2026-09-28

- BREAKING: write audit through the shared platform audit writer instead of
  the keyed hash chain. Every entry is one JSON line with the members
  `schema`, `eventId`, `time`, `phase`, `correlation`, and `record`: an access
  attempt is a `request` entry, every terminal record a `response` entry, and
  `correlation` is the record's `operation`. Entries are not chained; ship
  them to append-only storage for tamper evidence.
  - The entry schemas are `registry.evidence.audit/v2`,
    `registry.evidence.audit.request-batch/v2`, and
    `registry.evidence.audit.authorization-refusal/v2`. The record no longer
    carries a `schema` member, and readers written for the chained `/v1`
    records do not read `/v2` entries.
  - The bundle `audit` section is now `hashKeyRef` and `hashKeyVersion`, both
    required. `format`, `hashSecretRef`, and `failClosed` are refused; every
    audit gate stays fail closed. Pseudonyms keep their
    `hmac-sha256:v<hashKeyVersion>:` prefix and are byte-identical for the same
    master and version.
  - The runtime `auditStorage` block is replaced by `audit`: `destination`
    (`file` by default, or `stdout`), `path` (required for `file`),
    `rotateBytes` (at least 1 MiB, 100 MiB by default), and `retainDays` (1 to
    36,500, 90 by default). Sealed files older than `retainDays` are deleted
    when the writer opens or rotates. `maximumFileBytes` is refused.
    `evidence check --require-audit-under` refuses a `stdout` destination.
  - `evidence verify-audit` is removed, and startup no longer verifies a chain.
    The runtime can no longer detect an audit master replaced without a
    `hashKeyVersion` change; the documented key rotation procedure owns that.
  - The `evidence_audit_segments` and `evidence_audit_bytes` metrics are
    removed.
  - `evidencectl doctor` checks a file audit destination with the audit
    writer's own rule and skips a `stdout` destination. `evidencectl target
    new` and the local bundles and runtime files `evidencectl` renders write
    the new `audit` blocks.
  - To migrate, rewrite the bundle `audit` section to `hashKeyRef` and
    `hashKeyVersion` and the runtime `auditStorage` block to `audit`, archive
    the old chained audit files to append-only storage, and point
    `audit.path` at a fresh file in a directory that holds no old sealed
    segments: retention deletes sealed files under the same name older than
    `retainDays`. Update audit readers to the `/v2` envelope
    before routing traffic to the new runtime.

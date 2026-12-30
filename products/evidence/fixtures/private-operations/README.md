# Private Evidence operations

This fixture exercises an opt-in Rust composition of the existing delivery
service. The shipped deployment files and binaries leave both private routes
absent. Reuse the delivery listener's request limits, transport, posture,
OIDC verification and audit. Use the existing Evidence client and verifier.
The fixture has no deployable accounts, credentials or signing keys.

## Installation boundary

* Start with `DeliveryService::load` for the public delivery profile. Its
  `/offers` resource audience, required scopes and outbound private-key-JWT
  Evidence identity remain independent. Authorize the latter only for the
  configured holder-bound requirement, purpose, selector and output.
* Migrate one private `PostgresStore` schema with its existing migrator.
  Migration 0002 adds `operation_namespace` and `operations` after 0001.
  Use independently protected store tagging, sealing, nonce and audit keys.
  Retain the namespace key across restarts. A different namespace key blocks
  by-key requests. Keep earlier sealing keys while instructions are live.
  The configured offer limit also bounds live presentation challenges in
  their own pool. Preserve receipts and prevention records through recovery. Never truncate
  them, rebind a reference or reuse an operation key.
* Call `DeliveryService::with_operations(store, generation, authorizer, grants)`
  before `build_app`. Pin a non-default `CatalogGeneration` for the complete
  installation. Change it when a selector, catalog, grant, participant,
  private credential, question, trust policy or storage binding changes.
  The approved fingerprint is `sha256:` followed by the lowercase SHA-256
  digest of the canonical JSON string for that label. For example, hash the
  nine bytes of `"test-v1"`, including both quotes and no newline.
* Give this resource its own `MintResourceServer` with a pinned issuer, JWKS,
  exact audience, allowed clients, token type, algorithms, lifetime and a
  required operation scope. Both callers need verified client and subject.
  The tests use separate synthetic `operator` and `portal` clients with
  `evidence:operate` and fresh signed access tokens. Missing identities,
  other principals and task grants do not authorize a deferred exchange.
* Post one expiring `Grant::new` per exact owner mapping. Bind a verified
  caller and, only for the two wallet exchanges, a separate verified portal
  client and subject. The owner resolves the opaque subject and filing
  references to its own pinned selector, subject binding, authorized
  credential or disclosure policy. A portal replacement must authenticate
  as that same participant. A reference, a key and a handle grant no access.
  Never derive the mapping, keys or question from a project or a wallet.

Leave installation disabled where this private profile, migration, retained
receipts, key lifecycle, authenticated participant, per-filing grants, issuer
trust or live status source cannot be provided. No public configuration
selects the database. Enabling one requires review of the OID4VCI profile,
security model, generated API and configuration contracts, retention,
operator recovery and the deployment's grant and key provisioning. There
is no production status feed or portal session provisioner in this fixture.

## Private wire

The requester uses `registry_evidence_client::EvidenceClient::operation`.
The base URL is the private delivery origin. It sends one authenticated JSON
POST to `/v1/evidence-operations` with `mode`, `request`, a fresh correlation
`nonce` and the original installation fingerprint in `expectedGeneration`.
After authentication the owner checks the fingerprint before selecting a
live grant or looking up the key, even for an access check. See
[presentation.json](presentation.json) for the request members. Supply the
same opaque original operation key on every attempt. The only other request
member is `credentialRef`, required solely for `status`. Use the exact
`providedBy` for `issuer` and the installed SHA-256 configuration revision.
The operator independently pins the issuing authority and its trusted keys.

* `create` returns the durable receipt or the existing decision.
* `observe` returns the original receipt or explicit null for confirmed
  absence. Errors, timeouts and malformed responses give no decision.
* `prevent` serializes against creation, including absence. It records
  `prevented` before any acceptance or returns an existing receipt unchanged.
  It never cancels an accepted request. The caller owns retry and recovery.

The owner returns the nonce and its own `generation` even when `receipt` is
null. Each receipt contains that same `generation`, an opaque handle, a typed
outcome and an optional verification interval. The client checks both
fingerprints against its original approval and verifies the nonce, handle
format, outcome and interval. A missing or different fingerprint leaves the
operation unresolved. Times are UTC
epoch seconds with an exclusive `usableUntil`. The client accepts a
`verifiedAt` up to 60 seconds ahead of its own clock. A later one is an error
of time that decides nothing, so ask again. Check the expected outcome
and `Receipt::usable_at(now)` before relying on a finding. Re-reading a key
never extends its deadline. A new status decision after a wait needs its
own authorized observation key. Keep the prior receipt as history.

Upgrade the private client and owner together before use. An older peer can
reject the command or omit the generation. Hold the affected operation and
confirm both versions with the owner. Keep its original key, request, grant
scope and approved fingerprint. The existing stored scope already covers
the catalog label, so no migration or rewriting of receipts is needed.
Before retiring a generation, settle outstanding requests with the original
owner while authorized. If authorization ends, request a verified disposition
from that owner. Never restore revoked access or retry against the replacement.

| Operation | Owner input and checked result |
| --- | --- |
| `check` | A reviewed `EvidenceRequestSpec` and independently authorized Evidence client. One pinned subject and one required signed Boolean. `verified-true` and `verified-false` are findings. Missing or ambiguous evidence yields `not-established`. Service failure yields `unavailable`. Invalid verification does not produce a finding. |
| `presentation` | The holder-bound Evidence SD-JWT VC policy pins source channel, subject, issuance purpose, output, issuer, keys and relying audience. A fresh owner challenge and valid key-binding proof are necessary. A bare credential or mismatched proof cannot establish a finding. The owner commits consumption and the result together. |
| `offer` | The pinned holder-bound catalog entry and one owner-selected subject produce `offered`. The bearer exchange is single-use. The committed token claim is `received`. Only a successful issuer response recorded before release becomes `issued`. This does not establish wallet receipt or the holder's identity. |
| `status` | Resolve only the permitted private reference to an audience-scoped Evidence SD-JWT VC, pre-response policy and keys. Supply issuer-signed Token Status Lists with their original fetch time through `StatusLists::Require`. The verifier checks the signed credential's reference. The two-bit values 0, 2, 1 and 3 mean `current`, `suspended`, `revoked` and `revoked`. Missing, stale or invalid lists yield `unavailable`. Only explicit `StatusLists::NotChecked` gives `not-checked`. Neither is current. No status is inferred for an original wallet credential. |

A check or presentation expires at the earliest of assertion validity,
observation plus freshness, issuance plus maximum age and grant expiry.
Status is further limited by the signed list horizon and its cache deadline.
The synthetic residence test stages the existing source pack with
[one Boolean derivation](residence.rhai). Unknown codes produce no finding.
The production client contains no application-specific rule.

Only the authenticated participant posts `handle` and a tagged `action`
to `/v1/evidence-interactions`. Action `type` is `resume`, `present`,
`decline` or `abandon`. Only `present` carries a `presentation` string.
Resume returns the same still-live instruction until consumption. A redeemed
code cannot be resumed. The owner records `declined`, `abandoned`, `expired`
or `failed` separately. Neither `pending` nor `received` is a finding.
Owner time decides expiry. Flow time cannot withdraw or revoke an exchange.

If the issuer may have signed but confirmation cannot be persisted,
the token stays spent and the durable state remains `received`. No new
issuance is authorized. The existing remote issuer has no operation-key
confirmation lookup for that window. Reconcile at the owner before relying
on an issuance. A confirmed issuance can be recovered by key, never by
returning the credential or a replacement one-time code.

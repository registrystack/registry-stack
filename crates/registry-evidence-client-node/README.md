# registry-evidence-client-node

Node.js binding for `registry-evidence-client`, the Evidence relying-party
client, via [napi-rs](https://napi.rs). Every Evidence semantic decision
(request preparation, sending, and verification) is the wrapped Rust crate's
own; this crate is a thin `#[napi]` surface plus a JSON conversion layer, and
re-implements none of it.

This crate publishes through the unified `@registrystack/client-node` package.
Install the exact client version that matches the Evidence deployment, and use
its `evidence` namespace:

```sh
npm install "@registrystack/client-node@<version>"
```

```js
const { evidence: { EvidenceClient } } = require('@registrystack/client-node');
```

The root package selects one exact native package for Linux amd64 with glibc,
Linux arm64 with glibc, or macOS arm64. Linux addons target glibc 2.17; the
installed Node.js runtime may impose a newer system requirement. The Linux
packages do not support musl-based distributions such as Alpine.

Registry Stack v0.22.0 through v0.26.0 published this binding on its own, as
`@registrystack/evidence-client`. The unified Node client first shipped in
v0.26.1. Install `@registrystack/client-node` for v0.49.0 and later.

## JS surface

```js
const client = new EvidenceClient({ baseUrl, trustedJwks, revokedKeyIds, token });

const spec = {
  responseFormat: 'signed-jws',
  // requirement, subjects, and the remaining trusted procedure inputs
};
const prepared = client.prepare(spec);       // synchronous, no I/O
const definitions = await client.discover();
const jwks = await client.fetchJwks();
const response = await client.send(prepared);
const verified = client.verify(prepared, response); // synchronous
const verifiedInOneStep = await client.requestAndVerify(prepared);
const verifiedAt = client.verifyAsOf(prepared, response, asOfMillis);

// A profile-driven result also carries exact assertion or credential bytes
// and its pre-response verification context for application-owned retention.
const { verifyRetained, verifyRetainedAsOf } = require('@registrystack/client-node').evidence;
const profileClient = EvidenceClient.fromProfile('client.json');
const result = await profileClient.request({ handle: 'status-check', selectors: {} });
const replayed = verifyRetainedAsOf(result.retainedVerification, result.assertion, decisionMillis);
const current = verifyRetained(result.retainedVerification, result.assertion);

// A staff procedure can use the same pinned profile with a context-bound
// exchange. The profile must state oauth.resource and oauth.scopes; its
// clientId, oauth.clientAssertionAudience and the discovered issuer/token
// endpoint must match this provider.
const staffClient = EvidenceClient.fromProfileWithAuthorization('client.json', {
  exchange: { client: exchangeClient, context: verifiedStaffContext,
    firstParty: { key: assertionKey, attributes: { registry_actor_kind: 'human' } } },
});

const batchSpec = {
  requirement,
  purpose,
  audience,
  evidenceType,
  issuedBy,
  providedBy,
  configurationRevision,
  expectedAssuranceProfile,
  expectedOutputs,
  maximumAssertionLifetimeSeconds,
  clockSkewSeconds,
  items: [
    { subjects: firstSubjects, subjectExpectations: 'acceptFirstUse' },
    { subjects: secondSubjects, subjectExpectations: 'acceptFirstUse' },
  ],
};
const preparedBatch = client.prepareBatch(batchSpec); // synchronous, no I/O
const rawBatch = await client.sendBatch(preparedBatch);
const verifiedBatch = client.verifyBatch(preparedBatch, rawBatch);
const verifiedBatchAt = client.verifyBatchAsOf(preparedBatch, rawBatch, asOfMillis);
const verifiedBatchInOneStep = await client.requestAndVerifyBatch(preparedBatch);
```

The profile may pin a selected definition under `expected.definitions` by its
public handle. Each entry fixes `configurationRevision`, `evidenceType`,
`purpose`, `assuranceProfile`, and `responseFormat`. The client refuses drift
before the Evidence POST while unrelated definitions may change. Once any
definition is pinned, a request for an unpinned handle is refused.

Retain `result.retainedVerification` with the exact `assertion` Buffer or
`credential` UTF-8 bytes. `verifyRetained` makes a current offline decision;
`verifyRetainedAsOf` replays the recorded instant in Unix milliseconds. A past
instant does not establish current validity. The retained context contains
the original key and revocation snapshot, so applications must also account
for independently governed current revocations before a current decision.

`responseFormat` is required on every request specification. Use
`"signed-jws"` for a flattened JWS JSON response or `"sd-jwt-vc"` for the
keyless SD-JWT VC response. `prepare()` closes that choice before any I/O,
`send()` uses its corresponding HTTP `Accept` value, and verification never
guesses a format from the returned bytes. The exported
`EvidenceResponseFormat` and `EvidenceRequestSpec` TypeScript types describe
these inputs.

`prepareBatch()` closes one independently nonce-bound verification policy for
each positional item. The requirement, purpose, audience, assertion
expectations, and timing bounds are common to the whole request; an item adds
only its subjects and subject-verification stance. `sendBatch()` posts the
common `requirement` and `purpose` plus the ordered nonce-bearing items to
`/v1/evidence/batch`. A verified batch preserves that order as
`{ status: "available", verified }` or `{ status: "notAvailable" }` items.
Any malformed envelope or invalid available member refuses the whole batch,
never a partial result. The exported `EvidenceRequestBatchSpec` and
`EvidenceRequestBatchItemSpec` TypeScript types describe the input.

Every assertion states a signed `channel`: `source` when Evidence acquired
the facts itself, `holder-presented` when a holder presented another issuer's
credential, in which case `evidence.presentedCredential` (`trustEntry`,
`issuer`, `type`, `issuedAt`, `subjectLink`) states what was presented. A
request accepts `source` only by default, so a `holder-presented` assertion
fails verification with `kind: "verification"`. Name more channels with
`acceptedChannels` (for example `['source', 'holder-presented']`) on a request
specification, a batch specification, or a progressive `request()`, and bound
a presented credential's age at the assertion's observation time with
`maximumCredentialAgeSeconds`. The bound applies to `holder-presented`
assertions only; a credential issued after the observation is always refused.

A serialized verification policy is a complete document with `apiVersion`
and `kind` first. Prepared requests, prepared batch policies, and retained
verification contexts carry this same shape. Write a retained context's
`verificationPolicy` directly to a policy file; no envelope needs to be
added. Standalone CLI verification still requires independently pinned
expected subject bindings. Reading a policy without its envelope or with
the other verification mode's kind is refused.

## Design notes

### Error mapping

A mapped failure surfaces to a caller as an `EvidenceClientError`, exported
from the package root. Its `kind` is always present. `status`, `code`,
`problemType`, `traceId`, `retryAfterSeconds`, `transportKind`, and
`tokenKind` appear when supplied by the underlying failure. A structurally
valid future Problem keeps its identifiers as structured properties and
uses the existing HTTP status category. Read the non-enumerable Problem
`code` and `problemType` properties directly on the error.
Read `message` as human prose and branch on `kind`. The kinds are
`configuration`, `nonce`, `token`,
`transport`, `denied`, `not-available`, `invalid-request`, `unavailable`,
`protocol`, `development-peer`, `verification`.

Underneath, the native layer throws every mapped failure as a plain
`napi::Error` whose `message` is a JSON-stringified envelope; `client.js`
parses that envelope and reconstructs it as an `EvidenceClientError`. That JSON
form is how the native layer hands a failure to `client.js`, not a
caller-facing contract: do not `JSON.parse(error.message)`.

A failure that is not a recognized envelope (a serialization defect, a caught
panic, napi's own argument-type checking) is left exactly as thrown, so it
cannot be mistaken for one of the kinds above.

HTTP 401, 403, and 429 map to `denied`; 422 maps to `not-available`; other
contract-valid 4xx responses map to `invalid-request`; and contract-valid 5xx
responses map to `unavailable`. A response that breaks the wire contract maps
to `protocol`. A caller branches on `kind`, not only `status`. See
`registry-evidence-client`'s `problem.rs` for the authoritative mapping table.

A response that exceeds its size bound maps to `kind: "transport"` with
`transportKind: "response-too-large"`, not `kind: "protocol"`, even when the
response status itself was a plain 200: the size limit is enforced against the
transport, before any attempt to interpret the body as a problem response.

Which bound applies depends on the call. `maximumResponseBytes` bounds the
signed response body that `send()` and `requestAndVerify()` read, and its
default follows what the verifier will accept as a signed response.
Request-batch responses use the smaller of `maximumResponseBytes` and the
protocol's independent 1 MiB envelope ceiling. `maxMetadataBytes` bounds the
documents `discover()` and `fetchJwks()` read, neither of which is signed or
verified, and the credential status operator answers
(`pendingReinstatements()`, `suspendStatusEntry()`, `revokeStatusEntry()`,
`reinstateStatusEntry()`), which send once under the caller's idempotency key. Tightening one does not tighten the other. The retired
`maxResponseBytes` spelling is refused, and optional configuration values are
omitted rather than set to `null`.
`attemptTimeoutMilliseconds` bounds one outbound attempt, including its body,
and `connectTimeoutMilliseconds` bounds connection setup. Direct private-key
JWT and exchange providers use the same timeout names for their own requests.

### Credential status

An SD-JWT VC may name a status list. `requestAndVerify()` and `request()`
fetch that list once, after every other check passed, and only from an HTTPS
URL on the origin of the credential's `iss`; `verify()` and `verifyAsOf()`
stay offline and judge the status unavailable. A suspended or revoked
credential is refused with `kind: "verification"` and `code: "status"`. A list
that could not be obtained is unavailable, which refuses the credential unless
the client is built with `statusWhenUnavailable: "accept"` (the default is
`"refuse"`). `maximumStatusListBytes` bounds the list read, 1 through 4194304
bytes, 1048576 by default.

A verified result's `credentialStatus` is `"valid"` or, under `"accept"`,
`"unavailable"`; it is absent for a credential that carries no status
reference. Request batch members are signed JWS assertions, which carry no
status, so a batch never fetches a list.

A progressive `request()` result reports the same word through its
`credentialStatus` getter, which is `null` for a credential without a status
reference, every signed JWS assertion included. A client built with
`fromProfile()` or `fromProfileWithAuthorization()` takes no status settings,
so its `request()` refuses an unavailable status and reads at most 1048576
bytes of list.

### Nonce and the golden fixture

`prepare()` generates a fresh request nonce on every call; there is no seam
to inject a fixed nonce from outside. `tests/golden_fixture.rs` and its
committed fixtures under `tests/fixtures/` exist because of this: they pin one
specific, already-issued signed response (with its own fixed nonce baked in)
so the conversion layer's verification path can be exercised deterministically
without needing a live signer. Regenerate the fixture only with:

```bash
cargo test -p registry-evidence-client-node --test golden_fixture -- --ignored regenerate_golden_fixture
```

never by hand-editing the fixture files. The JS tests under `__test__/` take
the opposite approach for their own live round trip: `helpers/live-signing.js`
signs a fresh Evidence payload with Node's built-in `crypto` (P-256/ES256) for
whatever nonce the prepared request actually generated, because neither
`registry-evidence-verifier` nor `registry-evidence-client` exposes its test
signer outside `cfg(test)`.

### Async bridging

`send`, `sendBatch`, `requestAndVerify`, and `requestAndVerifyBatch` cannot be
plain `async fn` methods taking a class reference as a parameter: napi-rs's
tokio bridge requires the generated future to be `Send + 'static`, and a
`Reference<T>` into a JS object is not `Send`. These methods are ordinary
(non-async) `#[napi]` functions that clone the `Arc`s they need synchronously,
then hand an `async move` block built only from those owned clones to
`napi::Env::spawn_future`. Prepared and raw singular and request-batch values
cross as opaque classes wrapping an `Arc` around the real Rust value for the
same reason: cloning the `Arc` is cheap and, for a prepared value, preserves
the identity of the interior single-send guard rather than resetting it.

### `unsafe_code` deviation

This crate opts out of the workspace's `[lints] workspace = true` (which sets
`unsafe_code = "forbid"`) and instead denies unsafe code in its own source
from `src/lib.rs` (`#![deny(unsafe_code)]`). napi-rs's generated FFI glue
(through the `napi`/`napi-derive` dependency, not this crate's own source)
registers entry points with unsafe code unconditionally, which the
workspace-wide forbid would reject outright.

### Configuration surface

- `trustedRootCertificates` accepts a PEM-encoded string only, not a Buffer or
  DER bytes.
- `trustedJwks` and `revokedKeyIds` are both required trust inputs.
  `revokedKeyIds` contains current service-key RFC 7638 thumbprints and
  overrides a matching key even when it remains in `trustedJwks` or in an
  older prepared request's policy.
- Configure one credential path: `token: { static: "..." }`,
  `token: { privateKeyJwt: { tokenEndpoint, clientId, clientKey, audience, ... } }`, or
  `authorization: { exchange: { client, context, firstParty } }` (with `remote`
  instead of `firstParty` for a grant authority). The shared exchange parser
  validates the bounded context and credential binding before a token request.
- `audience`, in `privateKeyJwt` and in an exchange `client`, is required: the
  authorization server's issuer identifier, exactly as its metadata publishes
  it. It is the client assertion's sole audience (RFC 10070 section 4), and
  the assertion carries `typ: client-authentication+jwt`. A client profile
  states the same value as `oauth.clientAssertionAudience`.
- Holder-bound issuance is supported: `prepare` accepts public `holderKeys`,
  and `SdJwtVcBatchResponse` parses the ordered credential envelope returned
  for them. The binding stops at issuance. It exposes no traceId for a
  holder to create a selective-disclosure presentation or key-binding proof,
  and no relying-party traceId to verify that presentation. Use the
  `registry-evidence-verifier` Rust crate or `evidence verify-presentation` for
  the verification half of that workflow.
- `verifyAsOf(prepared, response, asOfMillis)` judges a response as of an
  explicit instant rather than the live clock. A past instant is the direction
  that costs something: naming a stale instant accepts an assertion whose
  validity interval has since elapsed, because the question asked is whether
  it was acceptable *then*, and the answer stays yes forever. A live trust
  decision should call `verify`, not this.

## Testing

Rust unit tests (`cargo test -p registry-evidence-client-node`) cover the
conversion layer directly. JS tests (`npm test`, `node --test __test__/*.test.js`)
cover construction refusals, live singular and two-item request-batch round
trips against a local stub server, both one-send guards, mixed batch outcomes,
atomic refusal of an invalid member, `discover`/`fetchJwks` against a stub, and
error mapping for denied/not-available/protocol/transport failures. Building
the native addon first (`npm run build:debug`) is required before running the
JS tests.

`npm run check:types` rebuilds the addon, generates the loader and
declarations into the ignored `index.js.check` and `index.d.ts.check`, and
compares them byte for byte against the committed `index.js` and `index.d.ts`,
so a change to the `#[napi]` surface that is not reflected in the committed
declaration file, or a napi-rs CLI change to the loader, fails this check
rather than silently drifting.

The client accepts development-marked responses by default. Set `refuseDevelopmentPeer: true` when constructing the client to reject them.

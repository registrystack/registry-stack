# registry-evidence-client

Relying-party client for requesting and verifying signed Evidence Version 1
responses. It also carries the operator calls for the credential status
routes.

This is adopter tooling beside the Evidence runtime. It sits outside the frozen Version 1 runtime contract and
it re-implements no part of evaluation, signing, or verification: every
judgement about a response is made by `registry-evidence-verifier`.

## What It Provides

- `EvidenceClient::prepare`: generates the request nonce and closes the
  verification policy before any byte leaves the process.
- `PreparedEvidenceRequest::prepare` and
  `RetainedEvidenceVerification::from_prepared`: the same offline preparation
  and verification policy for an integrator that owns its HTTP transport and
  independently accepted public keys. `claim_request_json` claims the single
  send and returns its body; prepare a fresh request for another attempt.
  `request_json` only inspects the body. These helpers perform no networking.
- `EvidenceClient::send` and `EvidenceClient::verify`, or
  `EvidenceClient::request_and_verify` for both at once. `send` returns the exact
  response bytes so a relying party can retain what it verified.
- `EvidenceClient::discover`: the requester-scoped definitions document, for
  authoring a relying procedure against the shapes a deployment will accept.
- `EvidenceClient::fetch_jwks`: the deployment's published key set, for an
  out-of-band pinning workflow only.
- `EvidenceClient::pending_reinstatements`, `suspend_status_entry`,
  `revoke_status_entry` and `reinstate_status_entry`: operator tooling for the
  credential status operator routes. A change names one entry as
  `<list-id>/<index>`, never a selector value, and sends once under the
  caller's idempotency key; the client generates no key and never resends. A
  refusal reads as an invalid request with its code, such as
  `credential-status.transition-refused` or `idempotency.key-reused`.
- `TokenProvider` and `StaticToken` for the bearer credential the deployment's
  resource-server authentication expects.
- `PrivateKeyJwt`: a `TokenProvider` that acquires that credential itself, with
  the OAuth 2.0 `client_credentials` grant and the `private_key_jwt` client
  authentication method of RFC 7523. It is plain OAuth against any authorization
  server offering that grant, it caches what it is issued, and it replaces a
  credential once the credential enters the refresh margin, before it actually
  expires.
- `EvidenceClient::verify_as_of`: the same verification at an instant the caller
  names, for re-verifying a response it retained.
- Profile-driven `request`: selects a complete requester-scoped definition and
  can pin its revision, Evidence Type, purpose, assurance profile, and response
  format under `expected.definitions[handle]` before the Evidence POST. Other
  definitions published by the same service may change independently.
- `RetainedEvidenceVerification`: the pre-response trust and policy snapshot.
  A progressive result retains it beside exact assertion or credential bytes;
  `from_slice` and `verify`/`verify_as_of` support bounded offline decisions.

Preparing and verifying are synchronous. The HTTP methods are `reqwest` calls, so
awaiting them requires a tokio-compatible reactor even though nothing in this
crate names a runtime.

## Typical Use

```rust,no_run
use std::sync::Arc;

use registry_evidence_client::{
    EvidenceClient, EvidenceClientConfig, EvidenceClientError, PeerPolicy, PreparedEvidenceRequest,
    StaticToken, VerifiedEvidence,
};

/// `trusted_jwks` is the key set the integrator reviewed and pinned out of band.
/// `revoked_key_ids` is the current emergency denylist of service-key RFC 7638
/// thumbprints. The prepared request carries the nonce and the closed policy
/// that will judge the answer.
async fn accept(
    base_url: url::Url,
    access_token: &str,
    trusted_jwks: registry_evidence_client::JwksDocument,
    revoked_key_ids: Vec<String>,
    prepared: &PreparedEvidenceRequest,
) -> Result<VerifiedEvidence, EvidenceClientError> {
    let client = EvidenceClient::new(EvidenceClientConfig::new(
        base_url,
        Arc::new(StaticToken::new(access_token)?),
        trusted_jwks,
        revoked_key_ids,
        PeerPolicy::AcceptDevelopmentPeer,
    ))?;
    client.request_and_verify(prepared).await
}
```

A serialized verification policy is a complete document with `apiVersion`
and `kind` first. Prepared requests, prepared batch policies, and retained
verification contexts carry this same shape. Write a retained context's
`verificationPolicy` directly to a policy file; no envelope needs to be
added. Standalone CLI verification still requires independently pinned
expected subject bindings. Reading a policy without its envelope or with
the other verification mode's kind is refused.

## Security Notes

Profile-driven procedures can use `EvidenceClient::from_profile_with_authorization`
with a context-bound `ExchangeAuthorization`. The profile must pin `oauth.resource`
and `oauth.scopes`; its `clientId` and assertion audience, plus the
discovered issuer and token endpoint, must match the exchange provider before
any credential is acquired. The profile still governs service trust, selected
definition expectations, and the retained verification context. Its
`privateKey` reference is not loaded on this exchange path; the provider owns
its client and assertion keys.

- The published key set is discovery, not a trust anchor. Verification always
  uses the key set pinned at construction. Nothing here fetches keys at
  verification time, because a key set taken from the same origin as the
  response it would verify establishes nothing about that response.
- The current revoked-key list is a separate required trust input. It overrides
  both a key retained in the pinned set and the revocation list captured in an
  older prepared request, so an emergency revocation takes effect without
  preparing a replacement request.
- A retained context holds the keys and revocation input captured before the
  response. A current decision must account for independently governed current
  revocations; `verify_as_of` replays a past decision and does not establish
  present validity.
- One prepared request is one exchange, enforced rather than advised. Neither this
  crate nor its HTTP client retries anything, and a second `send` with the same
  prepared request fails locally before any I/O: a second attempt is a second
  `prepare` with a fresh nonce, because a policy accepts exactly the answer to the
  request it was closed for, and a deployment never uniqueness-checks a nonce, so
  a resend would earn a second source access and a second audit entry there.
  Verifying is exempt: it is offline and idempotent, so a retained response may be
  re-verified as often as the relying party likes.
- Subject bindings are keyed values the deployment computes with a secret only it
  holds, so a relying party cannot derive the binding for a subject it has never
  seen. `SubjectExpectations::Pinned` is the only setting under which a verified
  response proves the assertion is about the subject the relying party meant.
  `SubjectExpectations::AcceptFirstUse` accepts the deployment's own answer to
  the identity question once, enforces every other expectation, and exposes the
  accepted bindings so the caller persists them and pins them from then on. It
  adopts bindings only for exactly the roles the request asked about, once each,
  so a response that renames, adds, or drops a role is refused.
- Credentials are held in a buffer that is wiped on drop, marked sensitive on the
  outbound header, and never placed in an error, a `Debug` rendering, or a log
  line. Response bytes and header values are withheld from diagnostics too; a
  failure carries the deployment's trace_id identifier for support correlation.
- A client signing key given to `PrivateKeyJwt` is held for the life of the
  provider and never rendered, logged, or serialized. Each token request signs its
  own single-use assertion with a fresh identifier, so a captured assertion is
  worth one attempt within its short lifetime. A refused token request reports the
  registered OAuth error code and nothing else: the server's `error_description`
  is server-authored text about a failed authentication attempt, so it is dropped
  where the response is parsed.
- Every response is read under a caller-configured byte bound before it is
  parsed.
- Redirects are not followed, and the proxy environment variables are ignored. A
  redirect or an ambient proxy variable would otherwise present the credential to
  a host the integrator never configured, and a proxy would terminate the TLS
  session the pinned certificate authorities were meant to authenticate.

## Testing

```sh
cargo test -p registry-evidence-client
```

The integration suite starts a real Evidence deployment over loopback HTTP and
drives the whole exchange through it, so discovery, the request contract, the
problem contract, and verification are proven against the runtime rather than
against a stub. The credential-acquisition cases add a real authorization server
on its own loopback origin, so token acquisition, caching, and refusal are proven
against a server that enforces the grant.

## License

Apache-2.0.

Requests select the public Requirement URI. The local discovery handle is for
application code and cannot replace that URI on the wire. The client sends its
independent `configuration_revision` expectation as `expectedConfigurationRevision`
for early stale-contract refusal and retains the same expectation for signature
verification. Raw URI-only requests may omit that wire pin; the runtime returns
the active per-definition revision in the assertion.

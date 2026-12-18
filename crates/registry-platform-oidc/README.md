# registry-platform-oidc

OIDC discovery, JWKS caching, and JWT verification for registry services.

## What It Provides

- Discovery document fetch and validation.
- JWKS fetching with positive cache, bounded negative `kid` cache,
  singleflight refreshes, and forced refresh cooldowns.
- A fetched key set is parsed key by key. A key whose type, curve or members
  the JWK parser does not accept, such as an `AKP` ML-DSA key or an `OKP`
  X25519 key, is left out and counted by `JwksFetcher::skipped_key_count`. It
  never replaces a usable key with the same `kid`, and a token naming it fails
  as `OidcError::UnknownKid`. A set with no usable key is a failed refresh
  (`OidcError::EmptyKeySet`), so outage tolerance applies. An operator-authored
  static key set (`parse_static_jwks`) stays strict and names the key it refuses.
- Fetch URL policy integration through `registry-platform-httputil`.
- JWT verification with issuer, audience, algorithm, `typ`, `kid`, time, client,
  and scope handling.
- Scope mapping for translating provider scopes into platform permissions.
- Strict extraction and client/resource binding for the shared contextual
  authorization claims.
- `IssuerSet`, a set of issuers. A token is matched to one `IssuerEntry` by its
  exact `iss` and verified only with that entry's verifier. `caller_kind`
  settles the kind of caller from the kind the operator declared for the client
  or issuer, else the kind claim, else `Unspecified`, and refuses a claim that
  contradicts the declaration. `refuse_identity_only` refuses a scopeless token
  unless the operator declared its kind (a kind the token claims itself does not
  lift that rule). `TokenVerifier::verify`, `TokenVerifier::verify_with_peer_policy`,
  and `IssuerSet::verify` all refuse any access token carrying `cnf` with
  `OidcError::SenderConstrained` (through `refuse_sender_constrained`, since no
  product checks a proof of possession) and any access token carrying `act` or
  `may_act` by default with `OidcError::DelegationNotAccepted` (through
  `refuse_delegated_token`). `IssuerSet::verify_with_delegation`
  is the only entry point for a product that declares delegation: it refuses
  `cnf` first, then evaluates
  its predicate only after the matching entry verifies a token carrying a
  single non-empty, non-nested `act` object (and no `may_act`), settling
  matching delegated tokens as a declared `Agent` regardless of copied or
  declared kind and exempting them from `refuse_identity_only`, while refusing
  every other `act` or `may_act` token with `OidcError::DelegationNotAccepted`.
  A verifier whose access-token type set
  holds `JWT` refuses a token that carries an ID-token marker.
- Typed exact task-grant status bindings and operator-pinned status clients
  for any task authority; the consuming product supplies each authority's
  status route, scope, and resource. `TaskGrantStatusRegistry::validate_configuration`
  checks the same nonsecret structure before activation without resolving
  credentials or contacting status/token endpoints.
- `call_context`: the typed `Txn-Token` call-context signer and verifier.
  ES256 is the default. ML-DSA-65 (RFC 9964 `AKP` keys) is an opt-in: the
  signer signs with its key's own algorithm, and `CallContextKeySet` holds
  ES256 and ML-DSA-65 public keys. A token verifies only when its header `alg`
  is the algorithm of the key its `kid` names, with no fallback to another key
  or algorithm. ML-DSA-44 and ML-DSA-87 keys are refused. The size limits fit
  an ML-DSA-87 signature, so a later move to that set needs no new
  limit. `public_jwks_document` accepts `AKP` public keys for this set. The
  access-token verifier does not accept them.

## Typical Use

```rust
use std::{sync::Arc, time::Duration};

use jsonwebtoken::Algorithm;
use registry_platform_oidc::{
    fetch_discovery_for_issuer, JwksFetcher, JwksFetcherConfig, OidcDiscoveryConfig,
    TokenVerifier, TokenVerifierConfig,
};

async fn build_verifier() -> Result<TokenVerifier, Box<dyn std::error::Error>> {
    let (discovery, jwks_policy) = fetch_discovery_for_issuer(
        &OidcDiscoveryConfig {
            issuer: "https://issuer.example".to_string(),
            jwks_uri_override: None,
            discovery_timeout: Duration::from_secs(5),
            max_doc_bytes: 1024 * 1024,
        },
        false,
    )
    .await?;

    let fetcher = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        discovery.jwks_uri,
        JwksFetcherConfig::defaults(),
        jwks_policy,
    ));

    let config = TokenVerifierConfig::access_token_profile(
        "https://issuer.example",
        vec!["registry-api".to_string()],
        vec![Algorithm::EdDSA],
        vec!["at+jwt".to_string()],
    )
    .with_allowed_clients(vec!["registry-client".to_string()])
    .with_leeway(Duration::from_secs(60));

    Ok(TokenVerifier::new(config, fetcher))
}
```

## Security Notes

- Endpoints the operator declares inherit the declared-issuer allowance: the configured issuer
  and a configured JWKS URI (`IssuerNetworkPolicy::declared_jwks_fetch_policy`) may resolve to
  private or loopback addresses on any origin. Endpoints returned by discovery
  (`IssuerNetworkPolicy::discovered_endpoint_fetch_policy`) inherit it only on the issuer's own
  origin; a discovered cross-origin endpoint stays strict and may not resolve to a private or
  loopback address. Cloud metadata and link-local addresses are denied in every case.
- `fetch_discovery_for_issuer` applies those rules to the issuer, a configured JWKS URI, and a
  discovered `jwks_uri`, and names the remedy when a policy refuses one, without repeating the
  address.
- Plain HTTP is accepted on IPv4 and IPv6 loopback. Elsewhere it requires the product's explicit
  `allowInsecureHttp: true` operator setting, which covers the issuer's origin and a configured
  JWKS URI. A discovered cross-origin endpoint must use HTTPS whatever that setting says.
- `fetch_discovery` and `JwksFetcher::new` retain their strict defaults for callers that do not
  have an operator-declared issuer policy.
- Discovery, returned JWKS URI validation, and JWKS refreshes are bound by the
  configured timeout, including DNS validation.
- Use the named profiles for access-token flows so related ID token and
  UserInfo JWT `typ` checks stay aligned. Allowed access-token algorithms and
  token types remain explicit inputs; keep `allowed_algorithms` as narrow as the
  provider allows.
- `kid` values are capped generously and unknown `kid` entries are evicted from
  the negative cache to keep issuer compatibility without unbounded memory use.
  Negative `kid` entries are retried after the forced-refresh cooldown so real
  provider key rotations are not blocked for the full negative-cache TTL.
- If `allowed_clients` is set, `azp` takes precedence over `client_id`; `sub` is
  never used as a client identity.
- Task-grant parsing is optional until any configured core grant claim is
  present. Once present, every core member, the configured approver claim, and
  both token and grant deadlines are required. Product runtimes still own
  trusted source-issuer mappings and the supported operation vocabulary.
- Grant bounds are a closed tagged union: `evidence`, `breg`, or `scheduling`.
  A verifier built before a variant existed rejects the unknown tag as a
  malformed claim, so a grant minted for one product can never be interpreted
  by another product's runtime. `SchedulingPermission` values are scoped to
  one service and location pair, carry at most 64 permissions of 32 actions,
  and never admit wildcards; their `Debug` output redacts every claim value.
- Store replay state, authorization decisions, and tenant boundaries in the
  consuming service.

### Task-grant `scheduling` bounds

The `scheduling` variant of the closed `GrantBounds` union carries the
permissions a registry booking surface needs. Its bounds mirror the BReg
bounds:

- At most 64 permissions, each with at most 32 actions.
- Service and location values of at most 512 bytes, with no wildcards or
  whitespace; action names of at most 128 bytes, starting with a lowercase
  letter and otherwise limited to lowercase letters, digits, and `.`, `_`,
  `:`, `-`.
- Unique `(service, location)` pairs, and no duplicate actions within a
  permission.
- Empty permission or action lists are refused.

Wire format: the claim serializes as `"scheduling": {"permissions":
[{"service": ..., "location": ..., "actions": [...]}]}` with
`deny_unknown_fields` at every level; unknown members are refused, not
ignored. `SchedulingPermission` is exported from the crate root beside
`BregPermission`.

Compatibility: a verifier built before this variant rejects the whole grant
as malformed (fail-closed). Issuers mint the `scheduling` tag only once every
verifier they target understands it, and rolling a verifier back to a build
without the variant hard-fails scheduling grants.

## Fresh task authorization status

`task_grant::TaskGrantStatusBinding::from_verified` captures the original
verified grant principal, client, resource, purpose, bounds, disclosed identity
subjects, and deadline. Products first enforce their own supported bounds and
claim profile. A product may retain its own persisted binding and refuse bounds
it does not support before delegating to the shared transport.

An explicit empty subjects map is valid when the governed grant needs no
source-derived claims. Missing signed identity data remains invalid. The fresh
status response must still match the complete authorization, including the
exact empty map.

`TaskGrantStatusEndpoint` names one authority: its issuer, the base URL and the
status path appended to it, which holds exactly one whole `{grantId}` segment,
the token endpoint and client credentials, and the one resource and one scope
the service credential is requested for. A runtime's `taskGrantStatus` entries
carry these values in the shared `TaskGrantStatusConfig` block of
`registry-platform-config`, which owns their grammar and defaults (Casework's
status route and scope) and maps onto `TaskGrantStatusEndpoint` with `From`.

`TaskGrantStatusRegistry` pins each authority to its endpoint and the resource
server's own private-key-JWT service credential. Each `check` obtains a fresh
strict status document and compares every immutable member. Only the service
credential is cached; a positive authorization observation never is. Unknown
sources, inactive/mismatched contexts, and expired grants are refused. Outages
are unavailable. A status endpoint rejecting the resource server's service
credential with HTTP 401 or 403 also makes the observation unavailable; it does
not establish that the task grant is inactive. Concealed or missing grants
(HTTP 404) remain refused. The complete observation, including service token
acquisition, is bounded to ten seconds, with a five-second status HTTP timeout and a 64 KiB
response ceiling. Products decide when the check precedes their effects and
how failures map to their own API; the primitive owns no mutation or durable
lifecycle state.

A runtime passes a `PeerPolicy` to the status client and to `GrantClaims::verify_context`.
Under `RefuseDevelopmentPeer`, a status answer whose `Registry-Posture` field is `development`
is refused as `TaskGrantError::DevelopmentPeer` (`platform.task-grant.development-peer`), and a
task assertion carrying the claim `registry_posture: development` is refused as
`GrantContextError::DevelopmentAssertion` (`platform.task-grant.development-assertion`).
Under `AcceptDevelopmentPeer` both are accepted. On task grants, any other value of
`registry_posture` is rejected as a malformed claim (`ClaimError::Malformed(ClaimMember::Posture)`).
On bearer tokens, `refuses_development_assertion` acts only on `"development"` and ignores other
values. `refuses_development_claim` applies the same policy when a caller reads a claim only
to refuse a token response. The `*_without_peer_policy` forms behave as `RefuseDevelopmentPeer`.

## Testing

```sh
cargo test -p registry-platform-oidc
```

## License

Apache-2.0.

# registry-platform-testing

Shared fixtures and assertions for registry-platform consumers.

This crate is test-only. It fails to compile unless callers enable the
`test-utils` feature, and it should appear only in `[dev-dependencies]`.

## What It Provides

- `MockIdp`, an in-process OIDC issuer with discovery, JWKS, token minting, and
  key rotation.
- `TestAuthorizationServer` (feature `test-authorization-server`), an
  in-process authorization server with the authorization-code, client
  credentials, and token-exchange grants.
- `MockHttpUpstream` (feature `mock-http-upstream`), a WireMock-backed upstream.
- `CommitProxy`, a loopback PostgreSQL proxy that withholds a COMMIT reply
  while a test observes or changes the committed state, then drops the connection.
- `ReservedPort`, a loopback port kept for a process the test starts, and
  `RefusingPort`, a loopback port nothing answers on. Never bind port 0, read
  the number and close the listener: another test can take the port first.
- Ed25519 JWK fixtures for signing and verification tests.
- `assert_json_absent_strings` for focused audit non-leak checks over JSON
  records.
- `oidc_verifier_config` for a standard EdDSA test verifier configuration.
- `assert_migration_pins` (feature `migration-pins`), which holds every file in
  a product's migration directory to its pinned sha256 and fails on an edited,
  unpinned, or missing file. Migration ledgers record versions only, so a
  released file is never edited: a schema change is the next version.
  `MIGRATION_PIN_RULE` is that rule as text, for a product whose schema is not
  a migration directory to state when it pins its DDL another way.
- `assert_routes_match_openapi`, which reads every path and method from the
  router a product serves and requires its OpenAPI document to publish the same
  operations, and `assert_problems_match_openapi`, which does the same for the
  product's problem codes and their statuses.
- `assert_client_decodes_openapi` (feature `openapi-examples`), which builds
  example answers from the response schemas of a product's OpenAPI document and
  requires its client to read each one, to keep every member, and to accept a
  member it does not know.
- `assert_check_matches_startup` (feature `refusal-parity`), which changes a
  valid runtime document member by member, from the document and its published
  schema, and requires the product's offline check and its startup to refuse the
  same changes with the same codes. It also adds each optional member the
  document lacks, and tries every value as an expression the check does not
  fill, alone and beside an added member. It asks on every core, so both sides
  read the file that `write_document` writes for each thread. `example_document`
  and `refusals` read the document and the codes. `assert_plan_names_refusal`,
  which requires a plan to name what apply refuses. A product calls the second
  from an exhaustive `match` over its refusal codes, so a new code does not
  compile until it is tried.
- `SplitLogins` (feature `postgres-logins`), which gives a product's database
  fixture an isolated schema with a separate migration and runtime login,
  neither a superuser. The fixture applies as the migration login and serves as
  the runtime login, so a grant the apply forgets fails the test that needs it.
- `verify_postgres_schema_equivalence` (feature `postgres-catalog`), which
  compares the schema-owned relations, columns, constraints, indexes, triggers,
  functions, views, sequences, row-security policies, privileges, and other
  security-relevant catalog attributes left by two migration paths. It
  normalizes only the fixture schema identity. Product tests still compare
  meaningful retained rows and decide which migration-ledger values are mere
  replay bookkeeping.

## Typical Use

```rust
use registry_platform_testing::{oidc_verifier_config, MockIdp};
use serde_json::json;

async fn configure_test_idp() -> Result<(), Box<dyn std::error::Error>> {
let idp = MockIdp::start().await;
let token = idp.mint_token(json!({
    "aud": "registry-api",
    "sub": "subject-1",
    "client_id": "client-a",
    "scope": "claims:read",
}));

let mut config = oidc_verifier_config(idp.issuer(), vec!["registry-api".to_string()]);
config.allowed_clients = vec!["client-a".to_string()];

let _ = (token, config);
idp.stop().await;
Ok(())
}
```

## Public Items

### `MockIdp`

In-process OIDC issuer. Key methods:
- `start()`: bind a random port, spawn the server.
- `issuer()`: base URL string.
- `discovery_url()`: `{issuer}/.well-known/openid-configuration` URL string;
  useful when wiring test OIDC config that reads discovery from a URL.
- `jwks_uri()`: `{issuer}/jwks.json` URL string.
- `mint_token(claims)`: sign a JWT with the current key and default claim
  normalization (`iss`, `iat`, `nbf`, `exp`).
- `rotate_key()`: switch to the second fixture key, simulating a key rollover.
- `stop()`: graceful shutdown.

### `TestAuthorizationServer`

In-process OAuth 2.0 authorization server, behind the
`test-authorization-server` feature. It serves OIDC discovery, RFC 8414
metadata, a JWKS, `/authorize`, and `/token` over loopback HTTP, and issues RFC
9068 `at+jwt` access tokens signed with the Ed25519 fixture key by default.
The builder's `with_signing_key(PrivateJwk)` accepts a supplied key with a
registered `kid`, for example one generated with shared crypto's
`generate_private_jwk(GeneratedKeyAlgorithm::Es256)`. Issuance, public JWKS,
metadata and `verifier_config` follow that key's algorithm. This lets tests
exercise a product's normal RS256/ES256 verifier configuration without an
algorithm override. It remains an in-memory test issuer, not an operator issuer.

- `/authorize` runs the authorization-code grant with PKCE S256 only. Redirect
  URIs match exactly. It is test-only: nobody signs in, and the code is issued
  for the `login_hint` subject, else for the builder's `logged_in_subject`,
  else the flow ends with `login_required`.
- `/token` accepts `authorization_code` (one-time codes, PKCE verified),
  `client_credentials`, and RFC 8693 token exchange. Confidential clients
  authenticate with `private_key_jwt` (EdDSA, ES256, ES384, RS256, or RS384,
  selected by `kid`, each assertion `jti` accepted once). RFC 10070 section 4
  requires an assertion to name the server's issuer identifier as its only
  `aud`, and the server to refuse the token endpoint as audience. This server
  also applies a stricter local profile that is not an RFC requirement: `aud`
  must be one string (an audience array is refused, even one holding only the
  issuer) and the header must carry `typ: client-authentication+jwt` (an
  untyped assertion is refused), so a passing test proves what the client
  sends. Public
  clients send only `client_id` and may use only the authorization-code grant.
- A token exchange takes an access-token subject this server issued and has
  not expired, an optional actor token that must be the exchanging client's
  own `client_credentials` token, and exactly one `resource` the client is
  allowed. Requested scopes must be a subset of the subject token's. The issued
  token names the subject's `sub`, the client in `azp` and `client_id`, the
  resource as a single-string `aud`, and expires no later than the subject
  token.
- `ExchangeProfile::Conformant` (the default) issues `act = {"sub": ...}` and
  the exchanging client's `registry_actor_kind`.
  `ExchangeProfile::IssuerQualifiedActor` issues `act = {"sub": ..., "iss":
  ...}` and copies `registry_actor_kind` from the subject token, a shape some
  deployed servers emit.

Register clients with `TestClient::new(id)` plus `with_public_jwk`,
`with_redirect_uri`, `with_resource`, `with_actor_kind`, `with_token_lifetime`,
and `with_service_subject`. `verifier_config(audiences)` returns a
`registry-platform-oidc` verifier configuration that accepts the server's
access tokens, and `issue_access_token` signs one directly, with a
caller-chosen expiry, for refusal tests.

### `MockHttpUpstream` and `MockExpectation<'a>`

Enable `mock-http-upstream` on the `registry-platform-testing` dev-dependency
to use these fixtures. `MockHttpUpstream::expect(method, path)` returns a
`MockExpectation` builder with three response methods.

- `respond(ResponseTemplate)`: arbitrary WireMock response.
- `respond_status(u16)`: status only.
- `respond_json(u16, Value)`: JSON body.

### JWT signing helpers

- `sign_compact_jwt_with_key(private, typ, kid, claims)`: sign with the
  supplied key's algorithm through shared crypto.
- `sign_ed25519_compact_jwt(private_jwk, typ, kid, claims)`: parse a JWK
  string then sign a compact JWT with the given `typ` and `kid`.
- `sign_ed25519_compact_jwt_with_key(private, typ, kid, claims)`: sign with
  an already-parsed `PrivateJwk`.
- `jwks_from_private_jwk(private)`: return `{"keys": [public]}` as a
  `serde_json::Value`; useful for mocking a JWKS endpoint.

## Token Fixtures

The `token-fixtures` feature (off by default) loads the corpus in
`products/platform/conformance/tokens` and drives a product's authentication
with it. The path comes from this crate's manifest directory.

- `TokenCorpus::load()` reads and validates every fixture and `expected.yaml`.
- `TokenSigner::new()` makes a fresh key per algorithm (RS256, ES256, EdDSA, HS256,
  HS512) in memory only. `sign` signs a fixture's header and claims with its
  declared algorithm, times as offsets from now. `public_key_set()` holds the
  asymmetric public keys. `SignedToken` never prints its text in `Debug`.
- `TokenCorpus::run_product` (and `run_product_async`) takes the product's
  authenticator as a closure from `&FixtureCase` to `Outcome`, runs every
  applicable row, and returns a `ProductReport` compared with the product's
  column of `expected.yaml`. A row asserts `target` where `landed` is true and
  `main` otherwise.
- `TokenCorpus::run_product_in_posture` also checks an explicit
  `developmentTarget` in development. A pair of reports can compare the
  admitted profile and actor kind through `assert_same_admissions`. The
  counts distinguish a pinned startup refusal from a token refusal or an
  inapplicable recipe.

```bash
cargo test -p registry-platform-testing --features token-fixtures
```

## Fixture Notes

- Fixtures are deterministic and intended for tests only.
- `MockIdp::rotate_key` switches JWKS output to a second Ed25519 key.
- `wiremock_server` exposes the underlying server when tests need custom
  matchers beyond the convenience API.

## Testing

```sh
cargo test -p registry-platform-testing --features test-utils
cargo test -p registry-platform-testing --all-features
cargo test -p registry-platform-testing --features migration-pins --lib migration_pins
cargo test -p registry-platform-testing --features postgres-catalog --lib postgres_catalog
```

The crate also owns a cross-crate integration test that exercises middleware,
OIDC, and the audit writer together.

## License

Apache-2.0.

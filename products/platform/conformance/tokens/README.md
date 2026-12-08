# Token fixtures

This folder holds the tokens that real identity providers issue, reduced to their shape. Every product that verifies a caller's token is tested against them. The aim is to know, for each product and each kind of token, whether the token is admitted or refused, and at which check.

A fixture is data. The test loader signs it in memory when a test runs. Each consumer loads the runtime configuration under explicit production and development postures, and sends authentication refusals through an in-process HTTP router. The suite compares the bodies with the consumer's maintained goldens and checks the development `failedCheck` value.

## What is here

| Path | Content |
| --- | --- |
| `fixtures/<id>.json` | One decoded token shape per file. |
| `captures/thunderid-1-0-3-token-shapes.json` | Header member names, algorithms, token types, claim types and lifetimes observed on the pinned ThunderID 1.0.3 image. |
| `expected.yaml` | The expected bearer result for each fixture, product and configuration. |
| `browser-callback-expected.json` | The BReg Review callback column, using the same token shapes in the authorization-code response. |
| `token-fixture.schema.json` | The JSON Schema every fixture must satisfy. |

The loader, the signer and the test driver live in `crates/registry-platform-testing`, behind the `token-fixtures` feature. Each product's test passes its own authenticator to that driver.

## Two kinds of fixture

A **positive** fixture is a token that a correctly configured product can admit for a plain read. It is here to show what a product must accept from a provider's stock output, or what it refuses today and why.

A **negative** bearer fixture is a token that every resource server must refuse in every corpus configuration. Examples include an ID token, a refresh token, an API key and a token from an issuer that no product trusts. Bearer admission of any negative fixture is a security defect. Report it through `SECURITY.md`. Do not open a public issue or pull request.

## Providers covered

Keycloak, ThunderID, Microsoft Entra ID, Supabase Auth and eSignet. The
`rstack-dev-run-user` fixture holds the shape the development runner signs.
The `identity-only` fixture carries identity alone.

The `thunderid-esignet-substitute-id-token` and
`thunderid-esignet-substitute-access-token` fixtures come from a second
ThunderID instance used in place of eSignet. The `esignet-id-token` and
`esignet-access-token` fixtures follow the shapes documented by eSignet.
The local eSignet stand-in in `rstack dev` follows the documented eSignet
ID token shape.

## What a fixture file holds

```json
{
  "schema": "registry.token-fixture/v1",
  "id": "keycloak-client-credentials",
  "class": "positive",
  "provider": "keycloak",
  "kind": "client-access",
  "tokenUse": "access",
  "subjectKind": "service",
  "source": { "basis": "observed", "...": "..." },
  "header": { "alg": "RS256", "typ": "JWT", "kid": { "generated": true } },
  "claims": {
    "iss": { "bind": "issuer" },
    "aud": { "bind": "audience" },
    "azp": "journey-service",
    "iat": { "offsetSeconds": 0 },
    "exp": { "offsetSeconds": 300 }
  },
  "omits": ["registry_actor_kind"]
}
```

- `class` is `positive` or `negative`.
- `kind` and `tokenUse` say what the token is: an access token, an ID token, a refresh token or an API key.
- `subjectKind` says who the token stands for: a `user`, a `service` or `unspecified`.
- `header` and `claims` keep the header members and claim names that the provider issues. Values keep their JSON type.
- `omits` lists claims whose absence is the point. The loader checks they are absent.
- `opaque` replaces `header` and `claims` for a credential that is not a JWT. Its value is a synthetic string.
- `notes` explains a choice a reader would otherwise have to guess.

### Values

A claim value is plain JSON, or one of three directives.

| Directive | Meaning |
| --- | --- |
| `{ "bind": "issuer" }` or `{ "bind": "audience" }` | Take the issuer or the audience of the product under test. The fixture then tests the token's shape, and not a mismatch the test set up. |
| `{ "offsetSeconds": 300 }` | Seconds after the moment of signing. A lifetime is part of the shape. |
| `{ "generated": true }` | A value the loader makes at signing time, such as a key identifier. |

A literal `iss` or `aud` models a value the provider fixes. Keycloak's stock audience `account`, Supabase's `authenticated`, the client identifier in an ID token and the eSignet issuer are literals.

All identifiers, addresses and names in a fixture are synthetic. Hosts use `example.test` or the documentation address block.

## How a fixture is signed

The loader makes one key for each algorithm once per test process. It serves the public half as a static key set and signs each fixture with the private half. The private half is never written to disk. This folder holds no private key and no live token.

A corpus test fails on any string shaped like a compact JWT, and on any private JWK member name (`d`, `p`, `q`, `dp`, `dq`, `qi`, `k`).

## Where a fixture comes from

Every fixture states its source in `source.basis`.

- `observed` with `observedFrom: capture`. The token was issued by a running provider. The fixture names the provider version, the container image digest, and the capture file. Only claim names, header members and value types were kept.
- `observed` with `observedFrom: issuer`. The token was issued by a running provider, and no image digest or capture file was kept. The fixture names the provider version, the date and a note on what was kept. Header members, claim names and value types are the observed ones. Claim values are synthetic.
- `observed` with `observedFrom: code`. The shape was read from the code that signs it.
- `documentation`. The shape comes from the provider's public documentation. The fixture names the page. Replace a documentation fixture with an observed one as soon as you can capture a token.
- `constructed`. The token was built on purpose and the fixture says why.

## expected.yaml

`expected.yaml` has one row for each fixture, `against` value and configuration. Each row has one cell for every product that verifies a token.

A cell holds:

- `main`: the result today.
- `target`: the result the caller contract work aims for.
- `developmentTarget`: an optional development result. It defaults to the same landed result production uses.
- `productionStartupRefusal`: the exact diagnostic required when a production loader refuses the recipe before token execution. Development still asserts its token result.
- `changedBy`: the change that alters the result, a name such as `caller-contract`, or `none`.
- `landed`: present when `changedBy` is a change name. It is `false` until that change makes `target` true.
- `basis`: `inferred` for a reading of the code, `observed` once a test has run the fixture and compared it with the effective expectation for that posture.
- `reason` and `targetReason`: why a `main` or a `target` is `unknown`, `n-a` or `none`, or why a product cannot follow one of the driver's choices listed at the head of `expected.yaml`.

A result is `admitted`, `admitted/<actor kind>`, `admitted/unspecified`, `refused/<stage>`, `none`, `n-a` or `unknown`. A stage is one of the verifier's labels (`header`, `algorithm`, `token-type`, `key`, `signature`, `issuer`, `audience`, `time`, `client`, `scope`, `profile`, `unavailable`), `claims`, which a product uses for its own claim checks, or `actor-kind`. A token is refused at `actor-kind` when its kind claim cannot be read, when the claim contradicts the kind the operator declares, or when it grants no scope and no kind is declared for it.

Production asserts `target` where `landed` is `true` and `main` everywhere else. Development uses that result where `developmentTarget` is absent. A `none`, `n-a` or `unknown` outcome requires a non-empty `reason` or `targetReason`, including historical values superseded by a landed target. The loader refuses any admission expectation for a negative fixture, including a development override.

The head of `expected.yaml` lists the choices the driver makes for every row, such as which client list and which read scope a product is given.

## Add a fixture

1. Capture the token from a running provider. Decode it. Keep claim names, header members and value types. Never save the token itself.
2. Write `fixtures/<id>.json`. The file name equals `id`. Replace every value that identifies a person, tenant, host or client with a synthetic one. Use `bind` for the issuer and the audience unless the provider fixes them.
3. Fill in `source`. Add `omits` for any claim whose absence matters.
4. Check the file against `token-fixture.schema.json`.
5. Add a row to `expected.yaml` for each configuration you want to cover, with a cell for every product. If you could not read a product's code to the end, write `unknown` and give the reason. Do not guess.
6. Run the corpus test. It checks that every fixture has a row and every row has every product, and that negative fixtures have no admission expectations.

## BReg Review sign-in callback

The browser callback table gives BReg Review its own column in production and development.
An authorization-code response carries an ID token for the Review client. The callback verifies the token and creates a browser session.
The bearer table continues to refuse those same ID token shapes at resource servers.

The callback test reuses the loaded corpus fixtures and binds the test issuer, the Review client audience and the pending browser nonce.
A foreign-issuer row retains the fixture's literal issuer. The fixture records use synthetic values.
The test crosses the actual callback and code redemption over loopback.
It asserts the HTML result, session cookie and terminal sign-in audit, including no cookie after a refusal.

## Surfaces with dedicated credential tests

| Surface | Credential and test that verifies it |
| --- | --- |
| Adapter Job hook ingress | HTTP Basic with the configured hook credential. [Hook ingress refusals](../../../../crates/registry-adapter-job/src/hook_ingress.rs). |
| Evidence OID4VCI wallet `/token` | Pre-authorized code and optional transaction code. [State machine recovery](../../../../crates/registry-evidence-oid4vci/tests/state_machine_recovery.rs). |
| Evidence OID4VCI wallet `/credential` | Wallet access token issued by the delivery service and holder proof. [State machine recovery](../../../../crates/registry-evidence-oid4vci/tests/state_machine_recovery.rs). |
| Evidence OID4VCI wallet `/deferred_credential` | Wallet access token and transaction identifier. [State machine recovery](../../../../crates/registry-evidence-oid4vci/tests/state_machine_recovery.rs). |
| Evidence OID4VCI wallet `/nonce` | Public proof-nonce minting with a rate limit. [State machine recovery](../../../../crates/registry-evidence-oid4vci/tests/state_machine_recovery.rs). |
| Evidence OID4VP wallet `request.jwt` | Request identifier and verifier-signed request object. [Wallet endpoint tests](../../../../crates/registry-evidence-oid4vp/tests/endpoints.rs). |
| Evidence OID4VP wallet `response` | Encrypted response bound to the request and state. [Wallet response tests](../../../../crates/registry-evidence-oid4vp/tests/responses.rs). |
| Render static API-key mode | Operator-configured shared key. [Render serving tests](../../../../crates/registry-render/tests/serve.rs). |
| Coordinator signed webhook ingress | Signed event and correlated delivery envelope. [Event trigger tests](../../../../crates/registry-coordinator/src/event_trigger_tests.rs). |
| BReg signed webhook ingress | Signed review completion bound to its recipient. [Authentication refusal goldens](../../../../crates/registry-breg/tests/authentication_refusals.rs). |
| Messaging provider callbacks | Provider-configured HMAC or path token. [PostgreSQL callback tests](../../../../crates/registry-messaging/tests/postgres_callbacks.rs). |
| BReg Review browser routes | Authorization-code sign-in, callback state and browser session cookies. [Callback corpus](../../../../crates/registry-breg-review/tests/review_pages/token_characterisation.rs) and [review page tests](../../../../crates/registry-breg-review/tests/review_pages.rs). |
| Registry Session browser routes | Authorization-code sign-in and host-only session cookies. [Public session tests](../../../../crates/registry-session/tests/public.rs). |
| Discovery public routes | Public unauthenticated search and resolution. [HTTP journey](../../../../crates/registry-discovery/tests/http_journey.rs). |

## Run the corpus

Each product prints the executed, admitted, refused and nonapplicable row counts for each posture with `--nocapture`. The seven suites previously invoked with `--test token_characterisation` now use `--lib token_characterisation` in the packages named below. Their tests call the owning refusal mappers directly inside the crate.

Production Casework and OID4VCI refuse recipes that require an unrestricted client list during startup. The reports count those refusals separately and development exercises the same recipes through token authentication.

The OID4VCI corpus uses listed required scopes for the default rows and listed clients on JWT-accepted rows that lack a client claim. These are supported production offer settings. The [owning configuration tests](../../../../crates/registry-evidence-oid4vci/src/config.rs) cover the unrestricted scope and client settings separately.

```sh
cargo test --locked -p registry-platform-testing --features token-fixtures --lib --test token_fixtures
cargo test --locked -p registry-breg --features runtime --lib token_characterisation -- --nocapture
cargo test --locked -p registry-casework -p registry-documents -p registry-evidence -p registry-evidence-oid4vci -p registry-messaging -p registry-scheduling --lib token_characterisation -- --nocapture
cargo test --locked -p registry-adapter -p registry-coordinator -p registry-mcp-edge -p registry-render --lib token_characterisation -- --nocapture
cargo test --locked -p registry-evidence-oid4vp --lib token_characterisation -- --nocapture
cargo test --locked -p registry-breg-review --test review_pages token_characterisation -- --nocapture
cargo test --locked -p registry-mcp --test serve production_and_development_refusals_preserve_status_and_posture_detail
cargo test --locked -p registry-breg-mcp --test mcp_gateway production_and_development_refusals_preserve_status_and_posture_detail
```

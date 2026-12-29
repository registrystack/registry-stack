# registry-thunderid-tooling

Private, non-published tooling support for adopter CLIs and integration tests
that need a pinned, unmodified upstream ThunderID issuer. It is not a runtime
product: it opens no listener, ships no binary, and no BReg, Evidence,
or OID4VCI runtime crate may depend on it.

## What it does

1. Loads the single upstream pin from `thunderid-version.json`.
2. Validates a product-neutral internal description
   (`description::IssuerDescription`) supplied by the owning CLI, which keeps
   every authority decision on its side.
3. Renders the pinned release's native declarative resources (`render`),
   including the `default` agent-schema update derived additively from the
   pinned bundle, preserving every upstream field. Sessions with an explicit
   synthetic browser application also receive the shared Registry Stack theme,
   layout, application presentation fields, and public Gate assets.
4. Performs the explicit upstream bootstrap one-shot
   (`bootstrap::Bootstrap::apply_agent_schema`) with `--defaults` and a
   file-injected throwaway `ADMIN_PASSWORD`.
5. Owns one development session's container lifecycle
   (`container::Session`): one-time setup, start/stop with retained state,
   ownership labels, and an explicitly requested destructive reset.
6. Reads back the public endpoints and registration information
   (`issuer::IssuerEndpoints`). No secret, key, or token is ever returned,
   logged, or placed in an argv element.

## Rendering the synthetic session fixture

```bash
cargo run -p registry-thunderid-tooling --example render-fixture -- OUTPUT_DIR
```

The command writes the synthetic session resources, registry schema and a
placeholder client secret under `OUTPUT_DIR`. Output is deterministic for a
pinned release and a fixed description. It replaces any existing `resources/`
and `registry-schema/` under `OUTPUT_DIR`, so point it at an empty or scratch
directory.

## Institutional token exchange

`IssuerDescription.exchange_issuers` registers external assertion authorities
as native `connection` resources. `InstitutionalGrant` fixes user-type
resolution to an internal mapping label and copies the verified subject-token
`iss` into `registry_grant_source_issuer`. Incoming claims cannot select a
different mapping or replace that derived value. `FirstParty` names its exact
exchange clients and a bounded map of signed `string` or `string-array`
attributes to project into access tokens. Each such client belongs to one
declared signer. First-party mapping cannot project grant-provenance fields.
Both mappings also copy that verified `iss` into
`registry_assertion_issuer`, so a resource server reading an exchanged token
can tell which assertion authority signed the subject token it came from, when
the exchanging client's attribute list includes it. Session exchange clients
have an empty list. The
issuer verified that `iss` when it selected the connection, so no exchanging
client and no signer can choose the value.
`IdentityToken`, the connection for an external sign-in provider, maps no
attributes. Its product tokens carry no `registry_assertion_issuer`, so a
product's `assertionIssuers` does not restrict that path. ThunderID refuses an
ID token whose issuer no connection names, whose signature does not verify with
the connection's keys, or whose audience is neither the connection's
`trustedTokenAudience` nor ThunderID itself.
The development container loads identity providers only from declarative
resources.

A machine client's `token_exchange: Some(TokenExchangeClient { ... })` enables
`client_credentials` and RFC 8693 token exchange on the same registered key.
By default, every role assigned to an institutional exchange client must contain
only its configured authority assertion lookup permission. A tooling owner may
explicitly set `ordinary_resource_permissions` to grant exact registered scopes
on up to seven other resources, with at most 32 distinct scopes per resource.
Every assigned permission must match the bootstrap permission or that explicit
allowlist. Unknown resources/scopes, wildcards, missing bootstrap permissions
and bootstrap-resource expansion are refused. The empty allowlist preserves
bootstrap-only validation. BReg dev derives this opt-in only from authored
machine-client `grants`; it changes no default token request or exported scope.
Ordinary tokens carry no task grant and cannot authorize a guarded mutation.
Client credentials uses `clientConfig`; exchange
uses `userConfig`, whose closed allowlist carries the signed task fields,
including JSON identity selectors, product-specific bounds, numeric expiry, and
the signed `registry_posture` claim when present.
Static schemas and client attributes cannot contain `registry_grant_*`,
`registry_assertion_issuer`, `registry_posture`, `identity`, or `registry_approver`. Ordinary
actor-kind and purpose attributes remain available for non-grant service
profiles.

These declarations transport authority; each resource server still compares
its authenticated client and configured resource against the immutable grant
client and destination, binds the source issuer to its permitted authority,
checks its native permissions and selectors, and refuses the earlier of token
expiry and grant deadline. Re-exchange preserves the original deadline. A
bootstrap access token contains no task grant and cannot acquire one by
exchanging itself.

The reproducible real-container proof is:

```bash
products/identity/scripts/test-contextual-exchange.py
```

It builds the `contextual-exchange` example with locked dependencies, selects the
immutable upstream image pin, allocates a fresh owner-only state directory and
uniquely labelled container, and serves generated public authority JWKS from the
host. It retains its state and stops only its own container. A prebuilt driver
can be supplied with `--driver`; `--state` must name an absent absolute path.
The current host-network proof uses Docker Desktop/OrbStack's
`host.docker.internal` resolution.

The cases verify the shared private-key-JWT provider, nested Evidence and BREG
bounds, an unregistered assertion subject, signed issuer provenance, unavailable
or unknown issuers, missing grant fields, scope narrowing, token type and
assertion audience, immutable client/resource bounds, original deadline through
re-exchange, and bootstrap isolation. Cross-client and cross-resource exchanges
can issue tokens carrying the original bounds; the driver explicitly distinguishes
that transport proof from resource-server enforcement. Resource-server tests
remain owned by their products. No key, assertion, bearer token or protected
response body is printed or passed in process arguments.

## Shared local-session construction

`local::local_description` constructs one resource audience, exact colon-delimited
scope trees, per-client roles and public-key registrations for adopter CLI dev
sessions. `local::agent_id` returns the stable native principal used to seed a
local directory and identify the resulting token's subject. The helper refuses
unrepresentable or ambiguous scope trees rather than rewriting permissions.
`local::declare_resource` adds another exact audience and scope tree but never
assigns a role. The owning CLI binds each client to its audience. The same
description can declare browser applications and synthetic users with owner-only
secret files, exact local redirect URIs, authorization code with PKCE, and
short-lived access tokens. Those local identities are explicit fixtures; the
tooling crate does not infer staff from machine clients.

An interactive render writes the public font, licence, and wordmark under
`branding-assets/` in the session state. The serving container mounts only
that directory read-only at `/opt/thunderid/apps/gate/assets/registry-stack`;
machine-only and older retained session states have no such mount.

`LocalClient.allow_human_fixture` must be explicit when teaching fixtures need a
human marker on a local machine token. This option neither creates production
human sessions nor relaxes a consuming runtime's human-session checks. Task
attributes remain forbidden even for these fixtures.

`local::start(&Session, docker_path, cancellation_callback)` bootstraps already
rendered state, waits for the exact loopback issuer, and returns a bounded public
RS256 JWKS snapshot. `local::stop` selects only the exact session-owned container.
`local::snapshot(port).await` reads the same bounded public snapshot from an
already-running issuer at the exact numeric loopback origin. It uses no proxy,
follows no redirects, bounds each response at 256 KiB, accepts only discovery
bound to that origin and its `/oauth2/jwks` endpoint, and performs no start,
stop, reset, or other lifecycle operation.
The shared runner bounds commands and HTTP responses, reads owner-only secret
files into the child environment, and discards command output other than owned
container IDs and completed one-shots' output (the database seed copy,
`./setup.sh`, and agent-schema bootstrap). That output is kept for diagnosis in
a new owner-only file under the session state's `logs` directory
(`local::start_with_logs` takes another private directory), with every injected
secret value and every line naming a credential the release generated replaced
by `[redacted]`. A one-shot that exits unsuccessfully names its exit status and
that file. Seed, setup, and the stateful agent-schema bootstrap are each
attempted once. Product CLIs retain their
own policy, status UI, and cancellation flag. Neither operation removes
retained files.

## Acquire an approved task

Shipped tools do not acquire task grants. The `journey-issuer` example acquires them for tests and journeys only:

```sh
journey-issuer grant FIXTURE_DIRECTORY CONNECTION_FILE task-agent APPROVED-GRANT-UUID
```

The grant must already have been approved through the configured Casework API
or UI from a governed task template and current source-backed work item. This
command neither approves a task nor accepts purpose, selectors, operations or
other grant bounds. It does not start services or change runtime trust. Configure
Casework and the consuming resource with the intended shared issuer first;
independent default local-development issuer sessions do not automatically share
trust.

The connection file (`PlatformTaskConnection`) names no secret, so others may
read it, but only its owner may write it: it must be a regular, single-link file
owned by the current user and not group- or other-writable (for example 0644 or
0600), because a redirected token endpoint would receive the client's signed
assertion. Each client's private assertion key, one JWK, is a secret reference
resolved through the file's `secretProviders` only when a grant is acquired; a
file provider reads `<root>/<name>`, which must be owner-only (0600 or 0400).
The format is:

```yaml
# yaml-language-server: $schema=https://id.registrystack.org/schemas/platform/task-connection/task-connection.v1alpha1.schema.json
apiVersion: id.registrystack.org/formats/platform/task-connection/v1alpha1
kind: PlatformTaskConnection
caseworkUrl: https://casework.example
# Stock ThunderID 1.0.1 expects its issuer URL as the client assertion audience.
tokenEndpoint: https://issuer.example/oauth2/token
clientAssertionAudience: https://issuer.example
bootstrapResource: urn:casework:example
secretProviders:
  file:
    root: /absolute/private
clients:
  task-agent:
    assertionKeyRef: secret:file/task-agent.jwk
    resource: urn:breg:example
    scopes: [records:get]
```

`secret:env/NAME` reads the key from an environment variable instead, when
`secretProviders` declares `environment: {}`. Check a connection file
offline, without resolving its key, with `evidencectl check --file FILE`. The
schema is `products/platform/schemas/task-connection.schema.json`, and
`products/platform/examples/task-connection.yaml` is a complete example.

The OAuth client must already be registered with that key and permitted to
exchange assertions from the configured Casework authority. Before approval,
its client-credentials permission is only `casework:grants:assert` at the
bootstrap resource. The resource and scopes above are the exact request sent on
each exchange. The Casework assertion supplies immutable authority, subjects and
task bounds, and the issuer limits the scopes it grants. The client also requires
every requested scope in a stated response scope: a narrower response is refused
with `ScopeNarrowed`. Configure only the scopes this task actually needs; the
client does not silently retry with fewer permissions.

Each invocation acquires a fresh bootstrap token, requests a short-lived signed
Casework assertion, and performs uncached RFC 8693 exchange. Only the final bearer
is written to `.breg/grants/<client>-<grant>.header` (or `.casework/grants/` or
`.evidence/grants/`). The response reports that path and the original grant
expiry, never a token. A refusal leaves an existing header unchanged; the
resource's current authority checks still govern any attempted use. Run the
command again using the same connection after restarting configured services.

## Identity generator (deployment mode)

`identity_generate::generate_to_directory(deployment, facts, output)` derives
hosted ThunderID configuration from the products' identity facts
(`PlatformIdentityFacts`, one per product instance, written by each product's
`generate identity-facts` command), `PlatformIdentityDeployment`, and the
sibling `service.yaml` that defines the assigned roles. `identity_generate::generate` is the same
function over bytes: it opens no file, reads no environment variable and
resolves no secret.

- The generator requires one HTTPS issuer. `identity_facts::merge_with_audiences`
  checks that all instances trust the same issuer, declare each claim with one
  type, and state a shared assertion issuer identically.
  Two facts files with the same product and audience
  trigger `identity.facts.duplicate-product`, even if other fields differ.
  Different products may share only the declared `personAudience` (see below).
  Any other shared audience triggers `identity.facts.duplicate-audience`.
- Use the product name for a single instance. For several instances of one
  product, map a local name to each audience URI under `audiences` in the
  deployment file. Use those names in roles, applications and exchange clients.
  A missing name triggers `identity.facts.instance-unnamed`. If another product
  uses the same reference, the merge reports `identity.deployment.audience-name-taken`.
- The deployment reader reports `identity.deployment.invalid-audiences` for
  an invalid local name, a URI that is not absolute or two names for one URI.
  The merge reports `identity.deployment.unknown-audience` if no facts file
  states a listed audience, even for a product with one instance.
- The deployment file states the organization unit, each client's public JWKS
  file, browser applications, session applications, users with holder claims,
  extension user types, and a `secret:env/NAME` reference for every secret.
  Every principal lists role IDs. Define each role’s actor kind, holder claim
  names, and product access profiles in `service.yaml`. The product facts
  determine admitted clients, scopes and purposes. The generator refuses a
  profile with missing facts, an unknown claim, and a JWK with private members.
- A public function's generated client receives only checked BReg Record
  list, get and lookup permissions or the product's dedicated Booking
  availability scope. Hosted BReg generation requires the owning access
  explanation for the project and revision that produced its identity facts.
- `personAudience` (an absolute URI) names the one audience that the products
  a person calls from a page may share. Only `breg` and `documents` may join
  (`identity.person-audience.not-a-member-product`). They become one resource
  server, and a grant still resolves to its own product's access profiles.
  Every member must pass these checks, each its own refusal: it is not
  `casework` (`identity.person-audience.casework-member`); unless it is
  `breg`, it states no exchange profile and no `institutional-grant` assertion
  issuer, so only the register checks task grants here
  (`...task-grant-member`); it lists its clients rather than `unrestricted`
  (`...unrestricted-member`); and it states no scope name another member
  states (`...shared-scope`). No exchange may name the person audience as its
  bootstrap resource (`...bootstrap-audience`), a declared `personAudience`
  that no product uses is refused (`...unused`), and one that is not an
  absolute URI is `identity.person-audience.invalid`.
- On every audience, an access profile that a browser or session application
  can reach must state a scope that no other profile of the product states
  (`identity.deployment.profile-without-own-scope`). A person can sign in
  through any interactive application, and the application decides which
  profile a token is presented for: the Document Store and Notifications select
  the profile by client id, and BReg lets the caller pick it and gates it by
  the clients the profile names. A profile is reachable when its
  `requesterClients` name the application, or name none and the product
  admits the application. The rule needs no user model, so it holds for every
  user and user type. ThunderID 1.1.0 uses an application's user types for
  registration only, not to limit who signs in, so `userTypes` is never a
  control for reach and does not narrow which applications reach a product.
  Machine clients keep client binding: their subject is the client itself.
  The membership rule for the person audience covers products that bring
  identity facts only.
- No product scope may be spelled like a standard scope name (`openid`,
  `profile`, `email`, `phone`, `address`, `roles`), on any audience: ThunderID
  puts those into a token with no role check
  (`identity.facts.standard-scope-name`). The generator emits no application
  `scopeClaims`.
- A session application (`sessionApps`) is the confidential client a session
  service uses for one kind of sign-in. Beside a browser application's members
  it states `postLogoutRedirectUris` and `products` (1 to 8 distinct product
  names). Each listed product must admit its client id and state at least one
  access profile, and a grant must name a listed product. It renders with the
  authorization-code and refresh-token grants, PKCE, the client secret in the
  token request body, and its own sign-out return addresses. Its access
  token's default audience is the first listed product's audience, and
  products that share an audience count once. The default audience only labels
  a token requested with no `resource`: a session service must send `resource`
  on every authorization and refresh, because ThunderID binds permission
  tokens through it. A client id is unique across clients, browser
  applications and session applications. The summary counts session
  applications apart from browser applications.
- Add `--session-runtime-config FILE` to `rstack identity generate thunderid`
  to register Session's external identity providers and product-token exchange
  clients. Declare one `sessionExchangeClients` entry (`id`, `identityProvider`,
  `products`, `roles`) in `PlatformIdentityDeployment` for every external
  sign-in kind (`roles: []` for scope-free use). The generator checks pairing,
  provider identity, audience equality (including Casework source audiences and
  `personAudience`), human claim-free roles without exchange profiles, exact
  per-audience scope equality against Session's `productTokens.scopes`,
  product/profile client admission, and profile scope isolation in one run
  (`CFG-DIAG-5`). Provide literal values for the issuer, provider, client and
  audience fields used for generation. Each provider connection trusts the exact
  sign-in client ID at that provider. ThunderID also accepts its own issuer
  identifier as an external token's audience, so reserve that identifier across
  every client at each external provider. Session's exchange clients use only
  the token exchange grant with `private_key_jwt`. The generator registers the
  audiences reached by each kind as resource servers, including Casework source
  audiences. On the pinned ThunderID 1.0.3 issuer, any grant resolving to
  non-empty scopes is refused with `identity.session.exchange-grant-unenforced`
  (set `roles: []` and keep every `productTokens.scopes` list empty until a
  proven ThunderID release enforces exchange grants). Token lifetimes use the
  configured Session absolute lifetime, capped at 3600 seconds. The receipt
  records each exchange client's `roles`, `products`, `audiences` and
  per-audience `scopes` under `sessionExchangeClients`, and the generator
  summary includes one plain-language grant line per entry.
- Point Session's file secret provider to the hosted bundle's
  `secrets/session` directory or mount that directory at the configured root.
  The host generates each exchange signing key at its configured
  `productTokens.signingKeyRef` and registers its public JWKS. Give each
  exchange client a distinct file reference. Use `--reuse-keys-from` with
  the previous complete bundle to preserve generated keys. The receipt
  records the exact Session runtime file digest in `inputs.sessionRuntime`.
- The role rendered for an application, browser or session, is inert for its
  sign-in tokens: ThunderID gives an authorization-code token the permissions
  of the signed-in user, so the user's grants decide. A role holds at most 32
  permissions per resource server, which a shared server pools across its
  members (`identity.deployment.too-many-permissions`), checked for machine clients, browser and session applications and users.
- `side` on a client (`registry` or `host`) says which side of the trust line
  it sits on. Only a client that declares `side: registry` may be granted an
  exchange profile (`identity.deployment.exchange-on-host-client`): a client
  holding the token-exchange grant can re-audience any live person token, so
  an omitted `side` counts as `host`. A browser or session application is
  never granted an exchange profile
  (`identity.deployment.exchange-not-interactive`). Any machine client holding
  a token-exchange grant (including a `sessionExchangeClients` entry for any
  product outside its `products` list) is refused when admitted by
  `allowedClients` (including `allowedClients: unrestricted`) of any product
  whose `delegatingClients` list omits that client,
  except where the product itself declares that it accepts exchanged
  assertions from that client (its listed `sessionExchangeClients`, an
  `institutional-grant` or `first-party` exchange profile declared on that
  product, or the product being that exchange's bootstrap audience)
  (`identity.deployment.delegating-client-not-allowed`). The generated mapping
  for such an exchange adds no delegation claim. At runtime the product
  refuses any token carrying `may_act` or `cnf`. It refuses `act` unless
  its own delegation policy admits the actor for that client.
  `bregctl` derives `delegatingClients` from admitted `trustedActors` clients.
  `caseworkctl` derives it from admitted `delegatedStaffReaders` clients.
  Do not write the list by hand. An empty or absent list exempts no client.
  A non-empty list on any other product fails with
  `identity.facts.delegation-unsupported`. A client outside `allowedClients`
  fails with `identity.facts.client-not-admitted`.
- The receipt gains two members when the deployment declares a person
  audience or session applications: `personAudience` is
  `{"audience": "...", "products": [...]}` (the member products, sorted), and
  `sessionApps` maps each session application's client id to
  `{"products": [...], "audiences": [...]}`, where `audiences` are the distinct
  audiences of its products with the person audience first and the others
  sorted. A machine client holding an exchange grant carries `"exchange": true`
  and `"side": "registry"` in `clients`, so a reviewer can see that no host
  client holds it. A session service cross-checks its runtime file against
  them.

- The output directory must not exist. It holds `deployment.yaml` (server
  members to merge into the environment's own file), `resources/resources.yaml`
  (one multi-document file), `registry-schema/agent-type.yaml` and
  `registry-schema/agents/`, and `identity-receipt.json` (input digests, client
  id to `sub`, user id to `sub`, the ThunderID pin, required environment variable names).
  Secrets render as `{{.NAME}}` placeholders; nothing secret is written.
- The output also holds `front-gateway/envoy.yaml`, the front gateway configuration.
- Identifiers use the crate's `local::agent_id` and scope-tree formulas seeded
  by the issuer, so output is byte-identical across runs.

Regenerate the golden tree under `fixtures/identity/expected` with
`REGISTRY_UPDATE_GOLDEN=1 cargo test -p registry-thunderid-tooling` and review
the diff. Development mode (`render::render`) is unchanged and guarded by a
byte-level digest test.

The facts and deployment formats have generated JSON Schemas in
`products/platform/schemas` (`identity-facts.schema.json`,
`identity-deployment.schema.json`), written by the same
`tooling-schemas` example with `--features schema`. Their examples are
in `products/platform/examples/identity`.

## Front gateway

`front_gateway::render` writes the static Envoy configuration in
`front-gateway/envoy.yaml`. The identity generator adds it to every output.
Place the front gateway in front of the identity provider. Route nothing to
the provider directly. Keep the provider's port private and put any TLS
terminator or shared address in front of the gateway.

The gateway listens on port 8080 and forwards to `thunderid:8090` over plain
HTTP on their private network (`http_only: true`).

- A request that carries `x-http-method-override`, `x-method-override` or
  `x-http-method` answers `403` of type
  `https://id.registrystack.org/problems/registry-platform/identity/method-override-refused`,
  on every path.
- Paths are normalised (`normalize_path`, `merge_slashes`), and a path with an
  escaped slash is refused (`path_with_escaped_slashes_action: REJECT_REQUEST`).
- The gateway forwards requests under `/oauth2/` (except dynamic client registration under
  `/oauth2/dcr`), `/.well-known/`, `/flow/`, the sign-in page under `/gate/`,
  `/design/resolve`, and the `/i18n/languages` list and its `resolve` paths.
  People cannot change their own user record through the identity provider self-service API. Administrators manage it.
  The gateway answers `404` for requests outside its allow-list.

`examples/problem-catalog.rs` exports the problem type for `products/identifiers`.

### Where token attributes come from

A token attribute that decides access comes from a source the deployment
controls: users and their claims stated in the deployment file by
administrators, a declared federated issuer, or the generator itself (the
actor kind from the assigned roles and the purpose from the products’ facts). Every generated user type carries
`allowSelfRegistration: false` and every browser and session application
`isRegistrationFlowEnabled: false`, and the deployment file has no member that
turns either on. Adding self-registration later needs a per-attribute
source in the deployment file, and a refusal to list a person-set attribute
among `tokenAttributes`.

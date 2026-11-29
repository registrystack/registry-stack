# registry-session

A small session service beside a gateway. A person signs in once through the
service. It keeps their tokens on the server and gives the browser one opaque
cookie. The gateway asks the service, on every call to a signed-in route, which
bearer token to attach. The service checks. It never proxies.

This is not an identity provider or a token issuer. It uses the configured
identity provider's authorization-code and refresh-token flows. Sessions and
pending sign-ins live only in memory, in one replica. A restart loses them.
The binary is source-build only while `SESSION_FIRST_RELEASE` in
`release/scripts/release_roster.py` is unset.

## Configuration and commands

`registry-session --runtime-config /absolute/path/session-runtime.yaml`
starts two listeners. `listener.bind` serves the browser-facing
`/session/sign-in`, `/session/callback`, `/session/sign-out`,
`/session/signed-out` and `/session/me` routes behind the gateway.
`checkListener` serves the gateway's per-call check under `/check/`, plus
`/healthz` and `/readyz`. Keep that second listener private to the gateway.
The process stops both listeners on SIGINT or SIGTERM and lets requests in
flight finish.

The process defaults to production. Declare development with
`--posture development` or `REGISTRY_STACK_POSTURE=development`. If both are
set, they must agree. Production refuses development-only runtime settings.
Development logs them at startup and warns during offline checks and gateway generation.
Both listeners mark development responses with `Registry-Posture: development`.
Audit records carry the process posture.

The runtime file is a closed YAML document with
`apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1`
and `kind: PlatformSessionRuntimeConfig`. Its JSON Schema is
[`session-runtime.schema.json`](../../products/platform/generated/session-runtime/session-runtime.schema.json).
[Configure the session service](../../docs/site/src/content/docs/configure/session.mdx)
walks through a synthetic deployment, its identity applications and gateway.
Secrets are `secret:file/...` or `secret:env/...` references under declared
`secretProviders`, never inline values. Startup resolves them and opens the
audit destination before listening.

`registry-session --runtime-config /absolute/path/session-runtime.yaml check`
checks the same runtime model offline. It reads no secret, calls no provider,
opens no socket and writes no audit file. `--format json` writes a
`PlatformSessionCtlReport`. It exits 0 when accepted, 1 when refused (or on
a warning with `--deny-warnings`), 2 for usage errors and 3 for unreadable
input. Without `--environment`, environment expressions are checked only
for syntax and position. `--identity-receipt /absolute/path/identity-receipt.json`
also checks the person audience, member product ids and each sign-in's
derived audience set against the identity generator's receipt.

`registry-session --runtime-config /absolute/path/session-runtime.yaml gateway envoy --out /absolute/path/fragments`
writes the four Envoy fragments. `--check /absolute/path/fragments` compares
them byte for byte. `--verify-assembled /absolute/path/envoy.yaml` checks the
assembled static gateway configuration against the runtime file.
Regenerate, splice and verify after every runtime change.

The session cookie is `__Host-registry-session` and holds an opaque 256-bit
identifier. The temporary sign-in cookie is `__Host-registry-signin`.
Both cookies carry `Secure`, `HttpOnly`, `SameSite=Lax` and `Path=/` in both
postures. They are host-only because the service omits `Domain`.
For local HTTP development, open the application's `http://127.0.0.1:<port>`
URL in Chrome with `listener.tlsTermination` set to `development-loopback`
and a process that declares development. A production process refuses ID and
access tokens marked `registry_posture: development` on sign-in and renewal.

## Answers a page can recognise

A module call without a live session gets 401 `session.expired`.
A refused route or origin gets 403 `session.refused`.
An unavailable check gets 503 `session.unavailable`, and so does a call to one
of the service's own `/session/` routes when the gateway cannot reach the
service.
A page request without the required kind of session redirects to sign-in.

Problem `type` URIs start with
`https://id.registrystack.org/problems/registry-platform/session/`.
The remaining problem suffixes are `return-refused` (400),
`rate-limited` (429), `busy` (503), `not-found` (404),
`method-not-allowed` (405) and `internal` (500).
Each problem carries its matching `session.*` code.
A page recognises a session problem by both its type URI and
`registry-session-answer: 1`. The gateway removes that marker from product
responses. The gateway's reserved `/session/` catch-all answers an unmarked
404.

The generated `registry-session.csrf` filter answers Envoy's plain 403, with no
marker and no problem body, to a write whose `Origin` is another site, the
issuer, or missing. A page in normal use never sends such a request: the
browser sends the page's own `Origin` on every write. So that refusal means a
forged or misrouted request, not a session a page should restore, and it stays
unmarked.

A module or page `prefix` that ends with `/` holds the paths below it. One
without a closing `/` holds its own path and the paths below it at a segment
boundary: `/functions/v1/renew` holds `/functions/v1/renew` and
`/functions/v1/renew/x`, not `/functions/v1/renewal`. The generated route
matches it with `path_separated_prefix`. `/a/b` and `/a/b/` count as the same
prefix, so one file may not hold both. A prefix and its `upstream.prefixRewrite`
both end with `/` or neither does, so `/` rewrites only a prefix that ends with
`/` (`platform.session-runtime.prefix-rewrite-slash-mismatch`).

Page route names replace each inner slash with a hyphen. The runtime check
refuses prefixes such as `/a/b/` and `/a-b/`, which both become `page-a-b`.

| Finding | Meaning and recovery |
| --- | --- |
| `platform.session-runtime.route-name-collision` | Two prefixes derive the same gateway route name. The finding points at the second prefix and names both. Change one prefix so the names differ. |

## Build and test

Run from the workspace root:

```sh
cargo build --locked -p registry-session
cargo test --locked -p registry-session --all-features
cargo clippy --locked -p registry-session --all-targets --all-features -- -D warnings
```

The tests exercise the public and check listeners over loopback HTTP with a
test issuer, token renewal and revocation, offline checks and deterministic
gateway generation and verification.

## Operator obligations and trade-offs

### The check listener must be reachable only by the gateway

The check listener hands out bearer tokens to any caller that holds a session
cookie, and it trusts the `Origin`, `Sec-Fetch-Site` and `Registry-Client`
headers the caller sends. It has no authentication of its own. Keep it on a
loopback or private address that only the gateway reaches.

With `networkExposure: container-private`, the runtime file may bind the check
listener to the unspecified address. `registry-session check` reports that as the
warning `platform.session-runtime.check-listener-unspecified`. Restrict the check
port to the gateway with a network policy or an equivalent control.

### The session store is bounded

The store holds at most `session.maximumSessions` sessions. A session ends in any
of these ways:

- the person signs out,
- it passes `session.absoluteLifetimeSeconds`,
- no request presents it for `session.idleLifetimeSeconds` (default 1800, between
  300 and the absolute lifetime),
- a sign-in by the same person pushes out their oldest session (three at once),
- the issuer refuses its renewal.

When the store is full, a sign-in first drops every session that is past its
absolute or idle lifetime. If the store is still full, the sign-in is refused with
503 `session.busy`. New sign-ins are refused rather than live sessions evicted.
The trade-off is that a flood of sign-ins can keep new people out until sessions
go idle, while nobody already signed in is signed out by the flood. Size
`maximumSessions` for your population and watch for `session.busy`. Rate-limit
sign-ins per client address in a proxy in front of this gateway.

### Renewal and an unreachable issuer

A call to a module is renewed when the access token has less than the smaller of
`session.renewBeforeSeconds` and half its issued lifetime left. The check
that starts a renewal waits for that attempt. Other checks keep serving with
an unexpired token:

- if another check is already renewing the session, the call is allowed with the
  unexpired token at once,
- after the issuer cannot be reached, renewal for that session backs off (5
  seconds, doubling to at most 60), and calls use the unexpired token meanwhile.
  An expired token during the backoff answers 503 `session.unavailable` without a
  call to the issuer,
- at most 32 renewals are in flight at the issuer across the whole service, and a
  call that finds none free uses its unexpired token.

`issuer.attemptTimeoutMilliseconds` (default 2000) must be below
`gateway.checkTimeoutMilliseconds` (default 3000), so the gateway does not give up
on a check that is still waiting for the issuer. A timeout after the issuer has
rotated a refresh token behaves like a lost response: the next renewal presents a
spent token, the issuer may revoke the token family, and the session ends. Do not
set the timeout below the issuer's real latency.

### Revocation happens off the request path

No request waits on the issuer to end a session or a sign-in. Whatever drops a
refresh token hands it to a bounded background queue (1024 entries) that revokes it
at the issuer:

- a sign-out removes the session and queues its revocations, writes the audit
  record, clears the cookie and redirects to the issuer's end-session endpoint.
  It never waits for a renewal in flight. A renewal that finishes
  after the session is gone revokes the token it rotated,
- absolute expiry, idle expiry, eviction and a refused renewal,
- a session a new sign-in pushes out (three at once per person), and the session a
  browser already holds when someone signs in through it,
- a sign-in that fails, expires, or is abandoned, including the refresh tokens of
  the hops it had finished. A sign-in the person never returns to is reaped every 15
  seconds, as are sessions nobody presents again,
- a callback the gateway or the browser gives up on. The callback's work runs in its
  own task, so tokens the issuer issued are not dropped half way. A session that task
  opens with nobody left to receive it is ended at once.

A full queue or a revocation the issuer does not confirm is logged in fixed text and
counted, never hidden. Keep the issuer's refresh token lifetime no longer than
`session.absoluteLifetimeSeconds` as well.

The service keeps no state on disk. A restart or a shutdown drops every session and
every sign-in in progress without revoking their refresh tokens: they stay live at the
issuer until their own expiry. Set the issuer's refresh token lifetime with that in
mind.

### Rate limits

`rateLimits.globalSignIn` is one bucket for everyone starting a sign-in. A start is
charged only once its return path is accepted. A callback is never charged, because it
needs the pending sign-in a charged start created, so a person already at the issuer
always comes back. The default (900 a minute, burst 300) is generous so a burst of real
sign-ins is not refused. The service reads no peer address and no forwarded header.
Limit `/session/sign-in` requests per client address in a proxy in front of this gateway.

`rateLimits.perPerson` is one bucket per signed-in person, shared by their sessions. It
covers the sign-in that names the person (once, when the first hop returns) and
`GET /session/me`. It does not cover sign-out, which always ends the session, or the
gateway check, which leaves limits on module calls to the modules and the gateway.

### Access token audience

After each hop and each renewal the service reads the `aud` of the access token the
issuer returned, from the token's payload, and refuses the sign-in (or ends the
session) when it does not contain the resource the request asked for, revoking what the
issuer issued. The payload comes from the issuer's own token endpoint, so its signature
is not checked here: this guards against an issuer that ignores the requested resource.
A token that is not a JWT with a readable `aud` is refused the same way, with a fixed-text
log line, so an issuer that returns opaque access tokens cannot be used with this service.

### Sign-out is a top-level form post

The issuer's session ends only when the browser visits its end-session endpoint as a
top-level navigation. A sign-out sent by `fetch` follows the 303 as a cross-origin
request, so it cannot end the issuer's session: the next sign-in in that browser may
be silent as the same person. Pages sign out with a form `POST` to `/session/sign-out`.

### A module's `signIns` list is routing, not access control

`signIns` on a module names the kinds of sign-in the gateway routes to it. It does not
decide who may act: a person can sign in through either kind of application, and every
refusal of a staff action must come from the product itself.

### Pages do not consult the issuer

A page route needs a session of its kind and nothing more. A session revoked at
the issuer keeps passing page checks until a module renewal fails or the session
reaches its absolute or idle lifetime.

### Health routes

`/healthz` and `/readyz` share the check router. The gateway sends every check
under the `/check` prefix, so no original path can reach them. The generated
gateway configuration asserts that prefix. Do not drop it from a hand-written one.

### Modules on the person audience

Declare `product: breg` or `product: documents` on a module routed on
`audience: person`. Add that declaration when migrating an existing module.
The module `id` identifies the route. Give a host-specific module its own
absolute audience URI and omit `product` and `sourceModule`.
A dedicated audience can be shared by routes for the same declared product
or by routes with no product declaration.
`registry-session check --identity-receipt` checks each declared product's
person-audience membership and the products and resolved audiences available
to each sign-in application.

### A Casework route with a BReg source

Set `product: casework` and give the module its own audience. Set
`sourceModule` to the `id` of a module declaring `product: breg` with a
distinct audience. List at least one `signIns` kind. Each listed kind must
also reach the source module. Write `product` and `sourceModule` literally.
Use an upstream cluster exclusive to that paired route.

A single, bounded `Registry-Source-Profile` selects the paired check on that
route. Casework reads its own profile from `?accessProfile=` and authorizes
source use. An ordinary call carries the Casework bearer alone. A paired
call carries both bearers from the same live session. For those audiences
the issuer must supply a single exact `aud` string at sign-in and renewal.

The check gives expired credentials priority. It starts early renewal only
while an issuer attempt fits in the check's remaining time. A check can
return while a detached renewal settles a rotated grant. It releases the
pair only after reading session liveness and both current expiries together.
An expired grant without a refresh token ends the session and queues
revocation of the other grant. A temporary renewal failure keeps the session
and returns 503 if the check cannot obtain a valid pair.

### Checked browser route declarations

Use `gateway envoy --verify-assembled FILE --emit-checked-routes` with a
`--checked-route ID` for every selected module. The checker reads the runtime
once with substitution disabled, verifies the full static Envoy assembly
against it, and emits one `PlatformSessionCheckedRoutes` JSON document. Each
row carries the module ID, declared product, public prefix and effective
sign-in kinds. The selected trees must be disjoint from every other Session
module and page. The selected upstream must explicitly rewrite to `/`.
A Casework selection requires exactly one selected BReg module, its paired
source.

Checked export requires one static HTTPS listener on a numeric IPv4 loopback
`publicOrigin`, literal HTTPS issuer endpoints, and exact literal loopback
Session binds matching `gateway.service`. Keep host and kept filters empty.
Use the complete generated routes, HTTP filters, local replies and both Session
clusters. Give every module and page, including unselected entries, its own
single-endpoint `STATIC` cluster with `connect_timeout: 2s` and a distinct
IPv4 loopback socket. The optional route tail holds up to 64 uniquely named
static 404s for disjoint retired prefixes. Use ordinary `--verify-assembled`
for a DNS origin, extra listener, host forwarding, host filters or access logs.

Capture standard output in a staging file and use it only after exit 0.
Usage errors exit 2, refused input exits 1, and operational failures exit 3.
A sink may partially accept a write. Discard the staged file on any failure.
The build artifact describes the verified inputs. Session, Envoy and the
products still decide what each request can do. Before credentialed use,
verify effective configuration, certificate trust and peer identities,
the pinned Envoy's numeric dial behaviour, listener ownership, check isolation,
and all onward hops on the actual deployment.

The maintained consumer is `clients/typescript/checked-session-routes.ts`.
Its conformance tests are in `clients/typescript/tests/checked-session-routes.test.ts`.
The native exporter is exercised by
`checked_routes_publish_only_selected_public_fields_after_verification`.
Generate the schema with the `session-runtime-schema` example and regenerate
the example by setting `REGISTRY_SESSION_UPDATE_CHECKED_ROUTES_EXAMPLE=1` for
`checked_route_example_matches_emission`. Run it without that setting to check
drift.

### The public origin

`publicOrigin` is written as a browser sends it in the `Origin` header: lower-case
scheme and host, no default port, no path, no trailing slash. Under
`development-loopback` it must be `http://127.0.0.1`, `http://[::1]` or
`http://localhost`, with any port.

### The generated gateway fragments and the host's chain

`registry-session gateway envoy` writes four fragments from the runtime file.
Splice them in as their header comments say, and check the result with
`registry-session --runtime-config <file> gateway envoy --verify-assembled <envoy.yaml>`.

`--verify-assembled` is an allow-list. It passes only a file it reads exactly as
Envoy reads it and whose every path to a request for the public authority it can
see. Anything else is refused with a finding that names the member and says why;
it does not try to model the rest of Envoy.

- **Reading.** Anchors, aliases, merge keys and tags are refused (Envoy accepts
  them, so a shared connection manager written once with an anchor must be written
  out in full). Every field is written in snake_case: Envoy also reads a field by
  its lowerCamelCase name, and the check refuses any key with an upper-case letter
  outside metadata, a JSON body format, runtime values and the names under
  `typed_per_filter_config`. Booleans are `true` or `false`: a plain `y`, `n`,
  `yes`, `no`, `on` or `off` is a boolean to Envoy and is refused. Enum values are
  read in any case, as Envoy reads them.
- **Static only.** Listeners, routes, virtual hosts and filters are written inline.
  `dynamic_resources` with `lds_config` or `ads_config`, RDS, scoped routes, VHDS,
  `config_discovery`, the legacy `per_filter_config` and a `TypedStruct` are
  refused. Every listener's network filters are HTTP connection managers; any other
  network filter (a `tcp_proxy`, for one) is refused. A runtime layer that sets a key
  under `registry-session.`, or a disk or RTDS layer, is refused.
- **Every connection manager.** A connection manager is public when one of its
  virtual hosts has a wildcard domain or names the authority's host (in any case,
  with any port or a trailing dot). Every public manager gets the full check, HTTP/3
  listeners included. An internal manager must name exact internal domains, none of
  them the authority's host; it is not checked further.
- **Filter order.** The four filters (`registry-session.strip-source-authorization`,
  `registry-session.csrf`, `registry-session.check`,
  `registry-session.strip-cookies`) go at the head of the
  host's HTTP filter chain, ahead of the host's own filters, in that order, and
  appear once. The router ends the chain. An upgrade (`upgrade_configs`) may not
  bring its own filter list: upgrades use the main chain.
- **Local reply.** The two generated mappers must be the first mappers of the
  connection manager's `local_reply_config`, as generated and in order: a 503 from
  a failed check (`UAEX`), then a 503 with an upstream failure flag on a request
  path under `/session/`. Envoy uses the first mapper that matches. A host route's
  503 matches neither. A paired public connection manager keeps only those two
  mappers and omits `body_format` to preserve marked Session problem answers.
  On an unpaired connection manager, a later mapper may not answer with a 3xx
  status or add the answer marker.
- **Routes.** The generated routes go first, as generated and in order, in a
  virtual host of their own whose only domain is the public authority. Envoy picks
  that virtual host for the authority in any case, so the routes do not match on
  `:authority` themselves. Host routes may follow them there, matched by `prefix`,
  `path` or `path_separated_prefix` only, and not under `/session/` or under a
  generated prefix (compared in any case, and at a segment boundary for a prefix
  without a closing `/`). No route outside the generated ones
  reaches a module or page cluster or the service's own clusters, picks its cluster
  from a header or plugin, mirrors requests, matches `:authority` with
  `invert_match`, or switches one of the service's filters, at the route, weighted
  cluster, virtual host or route configuration level. Every other route removes the
  answer marker and nothing adds it. Neither the generated virtual host nor the
  route configuration adds an `authorization` or `cookie` request header.
- **Source credential.** The source-authorization filter removes the incoming
  `registry-source-authorization` before the check. The paired route preserves
  the check's injected value after authorization. A paired route switches every
  host HTTP filter off and uses one exclusive static cluster with no upstream
  HTTP filters. Omit `upstream_http_filters` from its public connection manager's
  router. Keep outer header additions literal and leave `registry-source-profile`
  untouched at the route configuration and virtual host scopes.
- **Paired access logs.** At the public listener, public connection manager,
  and router upstream scopes, either omit logging or use unfiltered
  `envoy.access_loggers.file` entries with explicit inline `log_format`.
  Use `json_format` or `text_format_source.inline_string` with literal text
  and argument-free `START_TIME`, `PROTOCOL`, `RESPONSE_CODE`,
  `RESPONSE_FLAGS`, `BYTES_RECEIVED`, `BYTES_SENT`, and `DURATION`
  substitutions. These formats keep request paths, queries, and headers out of
  access logs.
- **Authority and ports.** `gateway.authority` is lower case, as a browser sends it.
  When it carries a port, the connection manager must not strip ports before routing
  (`strip_any_host_port`, `strip_matching_host_port` and
  `ignore_port_in_host_matching` are refused), or the generated virtual host would
  not match. Set `strip_trailing_host_dot: true`, and `strip_matching_host_port: true`
  when the authority has no port, so the browser's forms of the authority all reach
  the generated virtual host.
- **Host filters (deny by default).** `gateway.hostFilters` lists every one of the
  host's own filters in the chain except the router; a filter in the chain it does
  not list is refused. It may not name the service's filters or the router. Every
  generated route switches every listed filter off, except a module or page route
  that keeps one with `keepHostFilters`. A kept filter runs after the check and sees
  the person's bearer token in `Authorization`, so keep only filters that neither
  rewrite the path nor clear the route cache, and never one that reads or changes
  `authorization` (the check refuses a kept filter that names it). No host filter
  may name the answer marker. A kept filter cannot answer a CORS preflight on a
  signed-in route: the check meets it first.
- **Redirects.** No route in the file redirects, and `require_tls` is `NONE`. A
  plain-HTTP listener that only redirects to https is refused too: serve that
  redirect outside this Envoy, or not at all.
- **No environment.** The generator reads no environment variable: a `${NAME}`
  expression in the gateway members, a module id or prefix, or `publicOrigin` is
  refused, so `--check` gives the same answer everywhere.
- **Writes need an `Origin`.** A write to a module is refused (403 `session.refused`)
  unless it carries the page header, an `Origin` equal to the public origin, and, when
  sent, `Sec-Fetch-Site: same-origin`. A browser sends `Origin` on every write, so its
  absence means the gateway dropped it.

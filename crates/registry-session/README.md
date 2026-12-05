# registry-session

A small session service beside a gateway. A person signs in once through the
service. It keeps their tokens on the server and gives the browser one opaque
cookie. The gateway asks the service, on every call to a signed-in route, which
bearer token to attach. The service checks every such call. For one closed
set of Casework staff calls, the ones that carry a second token for the
source a review reads, it also sends the call to Casework itself (see
[Sending Casework staff calls](#sending-casework-staff-calls)). It forwards
nothing else. A page's call to a service function gets a call pass instead
of a token, which the function's host swaps back at the service for the
person's token to one declared product at a time (see
[Service functions](#service-functions)).

This is not an identity provider or a token issuer. It uses the configured
identity provider's authorization-code and refresh-token flows. Sessions and
pending sign-ins live only in memory, in one replica. A restart loses them.
Numbered releases ship the binary for Linux amd64, Linux arm64 and macOS arm64
from v0.51.0, as `SESSION_FIRST_RELEASE` in
`release/scripts/release_roster.py` sets. It is a standalone release asset:
`rstack` does not install it.
The numbered image roster includes `ghcr.io/registrystack/registry-session`
from v0.52.0. Use the digest from the verified release manifest.

## Configuration and commands

`registry-session --runtime-config /absolute/path/session-runtime.yaml`
starts two listeners. `listener.bind` serves the browser-facing
`/session/sign-in`, `/session/callback`, `/session/sign-out`,
`/session/signed-out` and `/session/me` routes behind the gateway.
`checkListener` serves the gateway's per-call check under `/check/`, plus
`/healthz` and `/readyz`. Keep that second listener private to the gateway.
A file whose Casework module has a `sourcePair` also names `senderListener`,
a third listener that serves only the sender's calls. Keep it private to the
gateway too. A file that declares `functions` names `passCheckListener`, a
loopback listener that serves only the pass door under `/pass/`, in the
network namespace the service shares with the gateway. The process stops every listener on SIGINT or SIGTERM and lets
requests in flight finish.

The process defaults to production. Declare development with
`--posture development` or `REGISTRY_STACK_POSTURE=development`. If both are
set, they must agree. Production refuses development-only runtime settings.
Development logs them at startup and warns during offline checks and gateway generation.
Every listener marks development responses with `Registry-Posture: development`.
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
`PlatformSessionCtlReport`, which lists each explicit production setting the
file states under `explicitProductionSettings`. The human output prints each
as a notice on stderr. It exits 0 when accepted, 1 when refused (or on
a warning with `--deny-warnings`), 2 for usage errors and 3 for unreadable
input. Without `--environment`, environment expressions are checked only
for syntax and position. `--identity-receipt /absolute/path/identity-receipt.json`
also checks the person audience, member product ids and each sign-in's
derived audience set against the identity generator's receipt.

Place `check-acceptances.yaml` next to the runtime file to accept an advisory
warning by code, file and pointer. The check reports the accepted warning
and its reason. Other warnings still fail under `--deny-warnings`.

`registry-session --runtime-config /absolute/path/session-runtime.yaml gateway envoy --out /absolute/path/fragments`
writes the four Envoy fragments, `runtime-layer.yaml` when a module has a
`sourcePair`, and `internal-listener.yaml` and `access-log.yaml` when the
file declares `functions`. A Casework module with `sourceReads` adds
`review-listener.yaml`. `--check /absolute/path/fragments` compares
them byte for byte. `--verify-assembled /absolute/path/envoy.yaml` checks the
assembled static gateway configuration against the runtime file.
Regenerate, splice and verify after every runtime change.

For a gateway and upstreams on one host, use `gateway envoy --standalone-out
/absolute/path/envoy.json --listen 127.0.0.1:8080 --upstream
registry=127.0.0.1:8100`. Set `gateway.service.host` to a numeric loopback
address. Supply one `--upstream` for every cluster named by a module or page,
then run `envoy --mode validate --config-path /absolute/path/envoy.json`.
Place an HTTPS-terminating reverse proxy on the same host for a public origin.

The session cookie is `__Host-registry-session` and holds an opaque 256-bit
identifier. The temporary sign-in cookie is `__Host-registry-signin`.
Both cookies carry `Secure`, `HttpOnly`, `SameSite=Lax` and `Path=/` in both
postures. They are host-only because the service omits `Domain`.
For local HTTP development, open the application's `http://127.0.0.1:<port>`
URL in Chrome with `listener.tlsTermination` set to `development-loopback`
and a process that declares development. A production process refuses ID and
access tokens marked `registry_posture: development` on sign-in and renewal.

## Answers a page can recognise

A page request without the required kind of session redirects to sign-in.
Every other answer of the service's own is a problem. Problem `type` URIs
start with `https://id.registrystack.org/problems/registry-platform/session/`
and end with the suffix below. Each problem carries the matching `session.*`
code.

| Code | Status | When |
| --- | --- | --- |
| `session.expired` | 401 | A module, sender or function call without a live session, or a pass-door call with a pass whose session ended. |
| `session.refused` | 403 | A refused route, origin, kind or browser header. The sender also answers 400 for a malformed request (a repeated header, a query name the call does not define, a body on a call that takes none), 413 for a body over `maximumRequestBytes` and 415 for a body not declared `application/json`. |
| `session.unavailable` | 503 | The check cannot complete, a token cannot be renewed in time, a function call or a pass swap cannot be audited, or the gateway cannot reach the service on a `/session/` route or a sender route. |
| `session.busy` | 503 | The store is full at sign-in, the sender has no free slot, or a function call finds its session, its function or the pass table at the `functions.passes` bounds. Carries `Retry-After: 1`. |
| `session.request-timeout` | 408 | The browser's body did not reach the sender within `deadlineSeconds`, or the deadline passed before the sender could dispatch the call. Nothing is sent to Casework. |
| `session.upstream-unavailable` | 502 | The sender could not reach Casework, or Casework answered something the sender does not pass on (see below). |
| `session.upstream-timeout` | 504 | Casework did not answer within `deadlineSeconds`. |
| `session.call-ended` | 403 | A pass-door call with a pass of this start that is unknown, given back or past its deadline. |
| `session.declaration-mismatch` | 409 | A swap on a live pass whose `registry-declaration-digest` is not the hex of `functions.declarationDigest`, or is missing or repeated: the function's bundle was built from another declaration of the service. |
| `session.coordinator-run-headers` | 400 | A verified Coordinator caller supplied missing or malformed run headers. |
| `session.coordinator-timeout` | 504 | A verified Coordinator caller had no time left to start. |
| `session.restarted` | 503 | A pass-door call with a pass from before the service restarted. Carries `Retry-After: 1`. |
| `session.return-refused` | 400 | The sign-in return path is not an allowed local page. |
| `session.rate-limited` | 429 | A sign-in or `/session/me` rate limit. |
| `session.not-found` | 404 | No such public session route, or, with a function declared, a path under `/api/functions/` that no function holds. That answer is no function call: it carries no `Registry-Call-Id` and writes no audit record. |
| `session.method-not-allowed` | 405 | The public session route does not take that method. |
| `session.internal` | 500 | The service cannot complete the request. |

The check and pass listeners answer Envoy's HTTP check client, which takes
any 5xx from them as a failed check and drops the answer, headers and body
included. So each of their own 5xx answers (`session.busy`,
`session.unavailable` and `session.restarted`, all 503) leaves them as 424,
with its real status in `Registry-Session-Status` and its body and other
headers unchanged. Neither listener answers 424 for any other reason. The
generated gateway lets `Registry-Session-Status` and `Retry-After` through
from both, and its first local reply mapper on each listener matches a 424
the check refused (`UAEX`) with `Registry-Session-Status: 503` and answers it
as 503, writing no body, so the problem, `Retry-After`, the call id and the
marker pass as the service gave them. That mapper matches the answer's
header with a CEL filter, since a mapper's `header_filter` reads the
request's headers. Envoy's mappers cannot remove a header, so the gateway's
head filter takes `Registry-Session-Status` off every answer instead: no
browser or function host sees it. The mapper that answers a failed check as
`session.unavailable` matches only an answer without the marker, so it never
rewrites one the service marked.

A page recognises a session problem by both its type URI and
`registry-session-answer: 1`. The gateway removes that marker from product
responses, and the sender drops it from every Casework answer, so a Casework
problem with the same status is still Casework's. The gateway's reserved
`/session/` catch-all answers an unmarked 404.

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

## Sending Casework staff calls

A Casework project whose review policy reads its source live needs, on a
reviewer's call, a second bearer for the source (`Registry-Source-Authorization`)
and the source access profile (`Registry-Source-Profile`) beside the Casework
bearer. The check never attaches those. Instead, for the 25 Casework calls
that take them, the service sends the call itself. Casework owns that list in
`products/casework/contracts/source-pair-routes.json`, generated from its
OpenAPI document. The service keeps its own copy in code, tested equal to the
file, so an operator cannot widen it. The members, in an excerpt of a runtime
file:

```yaml
senderListener: 127.0.0.1:8122
gateway:
  service:
    host: 127.0.0.1
    publicPort: 8120
    checkPort: 8121
    senderPort: 8122
modules:
  - id: casework
    product: casework
    prefix: /casework/
    audience: https://casework.example.org/api
    signIns: [reviewer]
    upstream:
      cluster: casework
      prefixRewrite: /
    sourcePair:
      sourceAudience: person
      sourceProfiles:
        reviewer: proposal-reviewer
      peer: https://casework-edge.example.org:8543/
      caBundleRef: secret:file/casework-edge-ca.pem
```

| Member | Meaning |
| --- | --- |
| `sourcePair` | Only on a module with `product: casework`, and on at most one module. The module must name `signIns` explicitly, and each kind it names needs its own entry under the top-level `signIns` (`clientId`, `clientSecretRef`, `scopes`). |
| `sourceAudience` | The audience of the second bearer: `person` for `personAudience`, or an absolute URI. It must differ from the Casework audience and from any module's audience other than a BReg module's. Every kind the Casework module admits fetches it at sign-in, even with no BReg route of its own. |
| `sourceProfiles` | The source profile sent for each sign-in kind, keyed by kind. Exactly the kinds in the module's `signIns`. A page never chooses it. |
| `peer` | Casework's origin as the service reaches it, with an optional base path ending in `/`. No user, query or fragment. |
| `caBundleRef` | Secret reference to the PEM roots that verify an `https` peer. Required for `https`, refused otherwise. The system roots are never used. |
| `peerTransport` | `verified-tls` (default) or `controlled-loopback`: plain `http` to a numeric loopback address such as `127.0.0.1` or `[::1]`, never a name. |
| `deadlineSeconds` | One deadline over each send, from the request's arrival to the end of Casework's answer. 1 to 60, default 9. The generated route waits one second more. |
| `maximumRequestBytes` | The largest request body the sender reads. Up to 1048576, default 262144. |
| `maximumConcurrentSends` | Sends in flight across every session. Up to 64, default 32. Over it, `session.busy` at once. |
| `maximumConcurrentSendsPerSession` | Sends in flight for one session, at most the global cap. Up to 32, default 8. Over it, `session.busy` with `Retry-After: 1` at once, before any body byte is read. |
| `senderListener` (top level) | Required with a `sourcePair`, refused without one. Follows the check listener's exposure rules and differs from both other listeners. |
| `gateway.service.senderPort` | The port the gateway reaches `senderListener` on. Required with a `sourcePair`, refused without one, and distinct from `publicPort` and `checkPort`. |

`peerTransport: controlled-loopback` is an explicit production setting. Its
meaning: every process that can bind or read that loopback hop is trusted
with reviewers' tokens. Production accepts a plain HTTP peer only when the
file states it. The process prints the setting at startup, and `check` lists
it under `explicitProductionSettings` as
`platform.posture.session-sender-controlled-loopback`. It raises no warning,
so `check --deny-warnings` still passes. A module or page prefix under the
Casework prefix that would take one of the 25 calls away from the sender is
refused (`platform.session-runtime.source-pair-shape-shadowed`).

For each request the sender:

1. matches the method and path to one of the 25 calls under the module's
   prefix. Task and request identifiers are lower-case hyphenated UUIDs only,
   the form the generated clients send. Anything else is 403
   `session.refused`. The check refuses these 25 calls too, as described
   under [Ordinary Casework routes](#ordinary-casework-routes).
2. refuses a browser `Authorization`, `Registry-Source-Authorization` or
   `Registry-Source-Profile`, a repeated header it reads, and a
   `Content-Encoding`. Behind a generated gateway a browser
   `Registry-Source-Authorization` never reaches the sender: the gateway
   removes it on every route, and the call goes on with the session's own
   pair. The sender refuses one only when it is reached without that gateway,
   and the preview gateway refuses one too.
3. requires `Registry-Client: page` and `Sec-Fetch-Site` absent or
   `same-origin` on reads as well as writes, and on a write an `Origin`
   equal to `publicOrigin`.
4. passes only the query names Casework defines for that call, each once,
   each value at most 512 bytes and the whole query at most 2 KiB.
   Otherwise 400 `session.refused` from the sender: the gateway routes by
   method and path, so a call with an unknown query name stays on the sender
   route and never falls back to the ordinary Casework route.
5. reads the session (no live session: 401 before any body byte), then
   takes a slot of that session and a global slot, each at once or 503
   `session.busy` with `Retry-After: 1`, before any renewal wait or body
   byte. One session's waits below therefore hold no more of the shared
   capacity than its own cap.
6. requires both tokens, and renews either through the check's own renewal
   when due. A send counts as use of the session, as a check does.
7. reads a JSON body whole within `maximumRequestBytes`, on the calls that
   take one, without parsing it. If a renewal in step 6 used up the deadline,
   it reads no body byte and starts no second session read: 408
   `session.request-timeout`, and nothing is sent. The other calls take no body. Then, under
   the same deadline, it reads the session again, renewing a token that has
   fallen due, and uses the pair the session holds at that moment. A session
   that ended while the body arrived answers 401 `session.expired`, and
   nothing is sent.
8. builds the request from scratch: the call's method and path under the
   peer's base path, the checked query, the Casework bearer, the source
   bearer, the kind's source profile, `Accept-Encoding: identity`, and only
   `Accept`, `Accept-Language` and `traceparent`, `Content-Type` on a call
   with a body, and `Idempotency-Key` and `If-Match` where the call defines
   them, each after a syntax check. No cookie, forwarded header or `Host`
   from the browser. No redirect, proxy or retry. The connection must open
   within 2 seconds.
9. passes Casework's status and body on only when the answer is not a
   redirect, has no `Content-Encoding`, is at most 4 MiB, is empty or
   `application/json` or `application/problem+json`, contains neither token
   (in a header as written, in the body as written or spelled with JSON
   string escapes),
   and in production is not marked `Registry-Posture: development`.
   Otherwise the browser gets 502 `session.upstream-unavailable`. The
   sender does not parse JSON: it checks the declared content type and the
   size, not that the body decodes. A Casework answer declared JSON that does
   not decode reaches the page as sent, with Casework's status. These are
   rules on the answer: the call has already reached Casework, so a write
   refused here for its answer may have taken effect. Only
   `Content-Type`, `ETag`, `Retry-After`, `Content-Language` and
   `Registry-Posture` are passed on, plus Casework's `traceparent` when it
   sent exactly one well-formed value (W3C version `00`, lower-case hex,
   trace and parent ids not all zero). A malformed or repeated one is
   dropped.

Every sender answer, Casework's and its own, carries `Cache-Control: no-store`,
`X-Content-Type-Options: nosniff` and
`Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, and
no `Set-Cookie`.

Each send writes one `session sender` log line with the outcome, module id,
Casework operation id, status class and duration. It names no path, query,
header value, body or token. An answer refused because it contained a token,
as written or spelled with JSON string escapes in the body, also logs the
warning `sender.token-echo`, with no value. The service counts
sends, refusals, busy answers, request timeouts, peer failures, peer timeouts
and token echoes in process only. It has no metrics endpoint. Casework
audits the action with the reviewer as actor. The service writes no audit
record per send.

## Casework source reads

Choose `sourceReads` on the Casework module for a private BReg read route.
The module lists its `signIns` and configures one source profile per kind.
Use a BReg module's cluster as `upstream` and its audience as
`sourceAudience`. A Casework module chooses one of `sourcePair` and
`sourceReads`.
Run Casework in a network namespace separate from the gateway's.

```yaml
sourceReads:
  sourceAudience: person
  sourceProfiles:
    staff: reviewer
  upstream: registry
```

Bind `reviewCheckListener` on loopback in the shared Session and gateway
network namespace. Set `gateway.service.reviewCheckPort` to that port, and
give `gateway.internalDoors.review` a private socket address or Unix socket
reachable only by Casework. The generated review listener checks
`/source/` reads and strips the prefix using the BReg module's rewrite.

Casework sends its verified Casework bearer. Session uses the digest to find
the person's live session and checks the exact `accessProfile` against the
sign-in kind. It allows GET and HEAD on `/v1/registry`, one proposal's
`/v1/proposals/{id}/review-context`, and the batch
`/v1/proposals/review-context`. The individual context accepts
`include=answers` and `include=messages`. The batch accepts up to 100 IDs.
Indexed bearers expire with their own tokens or when their session ends.
Session audits the allow or refusal on an index hit before it answers.

## Service functions

Declared machine and Coordinator callers enter at `/api/machine/functions/`.
The gateway checks their bearer on the separate loopback
`machineCheckListener`, reached at `gateway.service.machineCheckPort`.
The bearer needs the dedicated `functions.machineAudience` and the scope
`function:<id>`. Session selects the caller from the addressed function's
client list and records the admission before forwarding the call.
The service caller header includes that client's verified `clientId`.
Machine callers must supply `idempotency-key` for methods other than GET and
HEAD. The default machine client can reach entries with no named machine role.

An entry can declare an `asService` role and the products it reaches with that
role. Each role names a `functions.serviceIdentities` entry whose
`signingKeyRef` Session resolves at startup. Session uses private-key JWT
client authentication and caches a token for each identity and module
audience. The pass door audits each service swap before releasing its token.
The separate `service-token` event records the role, audience and expiry
when Session begins using a new credential. A byte-identical reissue adds
no entry.
The `functions.serviceCallsPerPerson` limit charges a page call on its first
service swap. The default is 120 calls per minute with a burst of 30.

A service function is the host's own code behind the gateway, reached at
`/api/functions/<id>` and the paths below it. It acts for the person who
called it, at the products it declares, and never holds that person's
token. The members, in an excerpt of a runtime file:

```yaml
passCheckListener: 127.0.0.1:8124
gateway:
  service:
    host: 127.0.0.1
    publicPort: 8120
    checkPort: 8121
    passCheckPort: 8124
  internalDoors:
    # A socket file only the function host's container mounts.
    functions: unix:/run/registry/doors/functions.sock
  functionHost:
    address: unix:/run/registry/functions/host.sock
functions:
  serviceId: permits
  passes:
    perSession: 16
    perFunction: 64
    total: 1024
  declarationDigest: sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd
  entries:
    renew:
      prefix: /api/functions/renew
      asCaller: [{product: permits, module: registry}, {product: casework, module: casework}]
      callers:
        page:
          signIns: [citizen, staff]
      timeoutSeconds: 20
```

The service and the gateway share one network namespace, so the gateway
reaches `passCheckListener` on loopback. The function host runs outside
it, and reaches the gateway only at `internalDoors.functions`. The gateway
forwards every function's calls to `functionHost.address`, at the
function's public path.

`tests/gateway/runtime-functions.yaml` is a complete runtime file with this
block, and `tests/gateway/golden-functions/` holds what it generates.

| Member | Meaning |
| --- | --- |
| `functions.serviceId` | The id of the service the functions belong to. Optional. |
| `functions.declarationDigest` | The digest of the service declaration the functions were built from, `sha256:` and 64 lower-case hex. Required. A swap sends the 64 hex in `registry-declaration-digest`, and any other value is refused. |
| `functions.passes` | How many passes may be live: `perSession` (1 to 64, default 16), `perFunction` (default 64) and `total` (default 1024). A call over any of them is answered `session.busy` at once. A pass holds its slot until it is given back or its deadline passes. |
| `functions.entries` | The functions, a mapping keyed by each function's id, a local id. A repeated id is refused. No module or page prefix may sit at or under `/api/functions`, or hold `/registry-call-pass`. |
| `prefix` | The function's path, `/api/functions/<id>` with no closing `/`. |
| `asCaller` | The products the function reaches as the caller. Each is a `product`, the name the service's author gave it, and a `module`, the id of the module of this file that reaches it, which declares a `product` of its own. A product is named once per function, and with the same module in every function: the internal door has one route per product. Two projects of one product kind are two products. The module must admit one of the function's `callers.page.signIns` kinds, and a call reaches a product only when its module admits the caller's sign-in kind. May be empty. |
| `callers.page.signIns` | The sign-in kinds that may call the function from a page of the service. |
| `timeoutSeconds` | The pass's lifetime, 1 to 60. Default 10. The gateway's route waits 2 seconds more, so the host's own timeout answer reaches the page. |
| `passCheckListener` | The pass door's loopback address. Required with a function and refused without one. It differs from every other listener. |
| `gateway.service.passCheckPort` | The port the gateway reaches `passCheckListener` at. |
| `gateway.internalDoors.functions` | The address of the gateway's internal door, which the function host calls products through: `unix:<absolute path>`, or a numeric `<address>:<port>`. Required with a function and refused without one. |
| `gateway.functionHost.address` | The function host's address: `unix:<absolute path>`, or `<host>:<port>` with an address or a host name, resolved as `gateway.service.host` is. Required with a function and refused without one. |

An address is `unix:` followed by an absolute path of at most 100 visible
ASCII characters, without an empty, `.` or `..` segment, or a host and a
port: an IPv4 address, an IPv6 address in brackets, or a host name, and a
port from 1 to 65535. A bare path is refused. Every function route goes to
the generated `registry-session-functions` cluster, keeps its public path,
and switches every host filter off. After the function routes, the
generated `registry-session.unknown-function` route takes the rest of
`/api/functions/`, with the check on and the same header rules, so a page
at `/api/` or a host route never takes a call to a function that does not
exist: the check answers it 404 `session.not-found`. The route's own
direct 404 is never reached.

A page calls the function with `Registry-Client: page`, and with `Origin`
and `Sec-Fetch-Site`, when the browser sends them, equal to the public
origin and `same-origin`. That rule holds on every method, reads included.
The check needs a live session of a kind the function names. It then mints
a call pass, `rsp1_<bootId>_<secret>`: `bootId` is 8 lower-case base32
characters the service draws at start, and `secret` 43 base64url
characters, 256 random bits. The service holds the pass only as a SHA-256
digest beside the session, the sign-in
kind, the function, the products the pass may reach with their modules, the
call id and the deadline. It records the admission in the audit journal before it answers,
and a call the journal cannot record gets no pass. A call it refuses for a
signed-in caller, a sign-in kind the function does not admit
(`session.refused`) or no pass free (`session.busy`), is recorded before the
answer too, and one the journal cannot record is `session.unavailable`. The allow removes the
cookie, any `Authorization` and `Registry-Source-Authorization`, attaches
no token, and sets these request headers for the host:

| Header | Value |
| --- | --- |
| `registry-call-pass` | The pass. |
| `registry-call-id` | The call's id, 32 lower-case hex. It is also the trace id. |
| `registry-call-timeout` | The time the call has left, in milliseconds. |
| `registry-call-caller` | base64url, without padding, of the JSON `{"kind": "person", "via": "page", "person": {"subject", "issuer", "signInKind", "claims"}}`, with the person's allow-listed claims. |
| `traceparent` | `00-<call id>-<16 hex>-01`, in place of any the browser sent. |

The host calls a product through the internal door at
`/products/<product>` and the paths below it, with
`Authorization: Bearer <pass>` and `Registry-Function-Authority: caller`.
The path names the product, never a module. The internal door has one route
per product some function reaches, matched as the public route of the
product's module matches its prefix. It replaces `/products/<product>` with
the module's `upstream.prefixRewrite`, or with the module's own `prefix`
when it has none, so the product sees the path its public route gives it,
and forwards to the module's cluster with its timeout. It asks the pass
door, on `passCheckListener` under `/pass/`, before each call. The
door reads only that one bearer. It refuses with 403 `session.refused` a
request with a cookie or `Registry-Source-Profile`, a path outside
`/products/<product>`, a module's own public path included, any bearer that
is not one pass, an authority that is not exactly one `caller` (acting as
the service, `service`, is not built), a product the pass may not reach, a
product whose module does not admit the person's sign-in kind, and a sender
call reached through the product's path. A pass of this start that is
unknown, given back or past its deadline is 403 `session.call-ended`,
whatever authority the host sent, one whose session ended is 401
`session.expired`, and one from before a restart is 503
`session.restarted`. A swap whose `registry-declaration-digest` is not
the hex of `functions.declarationDigest` is 409
`session.declaration-mismatch`, and the log line names both digests.
Otherwise it reads the person's token
for the product's module, renews it when due as the check does, records the swap in
the audit journal, and answers with the token, which the gateway puts in
place of the pass, and a `traceparent` with the call id as its trace id, in
place of any the host sent. The gateway removes what the binding sent for
the door (`registry-function-authority`, `registry-declaration-digest`,
`registry-bundle-digest`) before the call goes on. Each refusal of a swap
presented with a live pass to a path under `/products/<product>` is recorded
before the door answers too. A swap the journal cannot record, allowed or
refused, is `session.unavailable`. `DELETE /registry-call-pass` with the pass
as bearer gives the pass back early, with `registry-function-status`, the
status the function answered, and `registry-bundle-digest` for the pass's
end record. It answers 204 for any bearer of the pass's
shape, live, ended or unknown, since release is best effort and the
deadline is the guarantee, and 403 `session.refused` otherwise. The internal
door answers 404 to every other path.

With a function declared, the gateway removes every `registry-call-*`
header from requests before the check and from every answer, on both
listeners. On every route but the service's own, it removes any `Set-Cookie` that names one of the service's
cookies from the upstream's answer, so neither a product nor a function's
host can set, replace or clear them. A function route adds
`X-Content-Type-Options: nosniff` to the host's answers.

Every answer to a function call carries one `Registry-Call-Id` for the
page to report: the host's answer carries the id the check gave the call,
and each refusal of the service's own (`session.expired`,
`session.refused`, `session.busy`, `session.unavailable`) carries a fresh
one. The gateway removes any call id the host or a product writes. An
answer the gateway gives before the service decides carries none: the
`registry-session.csrf` filter's plain 403, and the 503
`session.unavailable` when the service cannot be reached.

When the function's host is down, the gateway answers the call itself,
with the call id the check set, as `application/problem+json` in the shape
of the binding's own problems: `type`
`https://id.registrystack.org/problems/registry-platform/function/<suffix>`,
`title`, `status`, `code`, `detail`, `traceId` (the call id) and
`outcomeUnknown`. These answers carry `Cache-Control: private, no-store` and
`X-Content-Type-Options: nosniff`, and no answer marker: they are not the
service's own.

| Code | Status | When |
| --- | --- | --- |
| `function.not-started` | 503 | The call never reached the host: the connection failed or was refused, no host was healthy, the cluster was full, or the host's name did not resolve. `outcomeUnknown: false`. Carries `Retry-After: 1`. |
| `function.upstream-failed` | 502 | The connection was reset or ended after the call was sent, the call ran out of time, or the host answered something that is not HTTP. `outcomeUnknown: true`: the call may have acted. |

These answers match only the gateway's own flags for an unreachable or
failed upstream, never the check's, so the service's refusals keep their
status, code, `Retry-After` and call id. That holds for the check's own 503s
too (`session.busy`, `session.unavailable`): the check listener carries them
as 424 with `Registry-Session-Status: 503`, and the gateway's first mapper
gives them their 503 back with the check's body and headers. Only a check
the gateway cannot reach, or one that fails with a 5xx it did not carry,
reaches the page as the gateway's `session.unavailable`, without
`Retry-After` or a call id.

The audit journal, schema `registry-session-audit/v1`, writes a request and
a response entry with one correlation for each of these actions:

| Action | Written |
| --- | --- |
| `sign-in` | For each sign-in the service completes (`ok`) or refuses after a valid pending sign-in (`refused`). |
| `sign-out` | For each sign-out, `ok` or `revocation-failed`. |
| `session-ended` | For some ends of a session without a sign-out, such as a renewal the issuer refused. |
| `function-admit` | For a function call of a signed-in caller, admitted (`ok`) or refused (`refused`, `busy`), before the check answers. |
| `function-swap` | For each swap presented with a live pass to a product path, allowed (`ok`) or refused (`refused`, `unavailable`), before the pass door answers. |
| `function-end` | Once per pass, when the service lets the pass go: at its deadline, found by a swap or by the sweep every 15 seconds, or when the service stops. Not awaited: one the journal refuses is logged. |
| `service-token` | When Session first uses a distinct token for a service role and audience. Not awaited. The record carries `serviceRole`, `audience` and `expiresAt`, a UTC RFC 3339 timestamp like the journal's `time`. |
| `journal-resumed` | Once after a fault, the first entry the reopened journal writes, with `faultBegan`. Awaited: a reopened writer that cannot take it is not used. |

A refusal that needs no signed-in caller writes nothing: an entry-rule
failure, a missing session, a path no function holds, or a swap presented
with an unknown, given-back or expired pass, or none. So an anonymous flood
cannot fill the audit disk. Records for a signed-in person name the
`signIn`, `clientPseudonym` and `principalPseudonym` alongside
`event`, `action` and `outcome`. A function call record adds:

| Field | In | Value |
| --- | --- | --- |
| `reason` | admit, swap | When `outcome` is not `ok`: the suffix of the problem code the caller got, such as `refused` or `busy`. |
| `function`, `callId` | all three | The function's id, and the call id the page and the host were given. |
| `door` | all three | `cookie` for page admissions and ends, `machine` for machine and Coordinator admissions and ends, and `pass` for swaps. |
| `callerKind` | all three | `person` or `service`. |
| `via` | admit, machine end | `page`, `machine` or `coordinator`. |
| `callerRole` | admit | The caller's declared machine role, when present. |
| `serviceRole` | swap | The declared role used under service authority. |
| `runId`, `runStep`, `runAttempt` | Coordinator admit and end | The caller's validated run fields, when present. |
| `authority` | swap | The authority the binding named, when it named `caller` or `service`. |
| `module`, `product` | swap | The module the product is reached through, and the kind of product it declares, when the pass reaches the product. |
| `route` | swap | The route value of the path below `/products/<product>`, without the query, as the access log writes it: `/products/permits/records/bn-20261` gives `/records/{id}`. |
| `methodClass` | swap | `read` for `GET` and `HEAD`, `write` otherwise. |
| `declarationDigest` | admit | The hex digest of the service declaration, on allows and journaled refusals. |
| `bundleDigest` | swap, end | The `registry-bundle-digest` the binding sent on the swap or the release, when it is 64 lower-case hex. |
| `ended` | end | Why the pass stopped working, the first of: `released` (the host gave it back), `deadline`, `session-ended` (its session ended while it was live), `stopped` (the service stopped while it was live). |
| `swaps` | end | Each module the pass reaches, with `ok` and `refused` counts of the swaps presented to it. Swaps presented after the pass stopped working, until its deadline, count as refused. |
| `status` | end | The `registry-function-status` the release sent, when it is a three-digit HTTP status. |

A pass that stopped working stays known until its deadline, so the door can
say why and its end can count what is still presented: its end is written
then, at most the function's timeout and one sweep after it stopped. A
given-back pass holds no slot meanwhile. After a crash no end is written
for the passes the service held; their admissions remain. A record names no
raw path, query, record id, pass, token or subject. The check and the pass
door log one value-free line per call.

The gateway writes an access log line, one JSON object on its standard
output, for each request under `/api/functions/` (the `access-log.yaml`
fragment, which the host adds to the `access_log` of the connection manager
that holds the generated routes) and each request to the internal door (the
generated internal listener holds its own). The fields:

| Field | Value |
| --- | --- |
| `time` | When the request started, in UTC to the millisecond. |
| `door` | `cookie` on the function routes, `pass` on the internal door. |
| `callId` | The call id the answer carries, or on the internal door the call id of the pass door's swap. |
| `method` | The request method. |
| `route` | The path's route value: after `/api/functions` (so it keeps the function's id), or after `/products/<product>` on the internal door, without the query. Each segment that is not a route word becomes `{id}`. A route word is lower-case letters and hyphens of at most 40 bytes, or `v` and digits: `/renew/bn-20261/step` is `/renew/{id}/step`, `/v1/review-context` stays as it is. |
| `module` | On the internal door, the module the product route reaches. |
| `status` | The status the gateway answered. |
| `checkStatus` | The check's status, when the check or the pass door answered the request itself. |
| `responseFlags` | Envoy's response flags, which tell its own answer (`UF`, `UT`, `UAEX` and so on) from the upstream's. |
| `durationMs` | The whole request, in milliseconds. |
| `upstreamMs` | From the first byte sent upstream to the last received, in milliseconds. |
| `bytesIn`, `bytesOut` | The body bytes received and sent. |

No field reads a header but the method, so no line holds a cookie, bearer,
pass, path or query. Envoy writes a field it has no value for as `null`.
The route value rule is `registry_session::route_value::route_value`; the
generated Lua head filter computes the same value, and tests hold the two
equal.

When the audit destination fails, the journal's writer stops, and every
admission and swap, and every refusal of either that would be recorded, is
answered with `session.unavailable`. Module calls do not
use the journal and keep working. The next call that needs the journal opens
the configured destination again, at most once a second. For a file, the
stopped writer is dropped first, so its single-writer lock is free once the
entries begun on it settle. Once the destination takes entries again,
admissions and swaps go ahead without a restart. Each failed attempt logs one
error and each reopen one warning, and neither names the path.

The first entry a reopened journal writes, before any call's entry, records
the gap: action `journal-resumed` with `faultBegan`, the time of the first
failed write in RFC 3339 UTC. The entry's own `time` closes the gap. A
reopened writer that cannot take that entry is dropped, and calls stay
refused.

`/readyz` on the check and pass listeners stays 200 through a fault, so a
probe never takes the gateway out with the service. Its body names the
journal's state: `{"ready": true, "journal": "ready"}`, or
`"journal": "unavailable"` while a fault refuses function calls and swaps.
Alert on that field and on the failed-attempt log line. `/healthz` is
unaffected.

| Finding | Meaning and recovery |
| --- | --- |
| `platform.session-runtime.prefix-under-functions` | A module or page prefix is `/api/functions` or under it. Declare the function under `functions`, or move the prefix. |
| `platform.session-runtime.prefix-holds-functions` | With a function, a module prefix holds `/api/functions/` (`/api` or `/api/`), so a call to an undeclared function would reach the module with a product token. Choose another prefix. |
| `platform.session-runtime.prefix-holds-release-path` | A module or page prefix holds `/registry-call-pass`. Choose another prefix. |
| `platform.session-runtime.function-module-unknown` | An `asCaller` entry names a module that `modules` does not declare. |
| `platform.session-runtime.function-module-without-product` | An `asCaller` entry names a module without a `product`. |
| `platform.session-runtime.function-module-not-admitted` | An `asCaller` entry names a module that admits none of the function's `callers.page.signIns` kinds, so the function could never reach the product. Name another module, or add a caller kind to the module's `signIns`. |
| `platform.session-runtime.function-product-repeated` | A function names the same `product` twice in `asCaller`. Name it once. |
| `platform.session-runtime.function-product-two-modules` | Two functions reach one `product` through different modules, but the internal door has one route per product. Use the same module in both. |
| `platform.session-runtime.function-without-caller` | A function names no caller. Add `callers.page`. |
| `platform.session-runtime.pass-check-listener-missing` | The file declares functions but no `passCheckListener`. |
| `platform.session-runtime.pass-check-listener-without-function` | `passCheckListener` is named, but no function is declared. |
| `platform.session-runtime.pass-check-listener-not-loopback` | `passCheckListener` is not a loopback address. |
| `platform.session-runtime.pass-check-listener-not-distinct` | `passCheckListener` is the address of another listener. |
| `platform.session-runtime.function-prefix-not-its-own` | A function's `prefix` is not `/api/functions/<id>`. |
| `platform.session-runtime.gateway-pass-check-port-missing` | The file declares functions, but `gateway.service` names no `passCheckPort`. |
| `platform.session-runtime.gateway-pass-check-port-without-function` | `passCheckPort` is named, but no function is declared. |
| `platform.session-runtime.internal-door-missing` | The file declares functions, but the gateway block names no `internalDoors.functions`. |
| `platform.session-runtime.internal-door-without-function` | `internalDoors.functions` is named, but no function is declared. |
| `platform.session-runtime.internal-door-public-bind` | `internalDoors.functions` is not an address the listener's exposure allows. |
| `platform.session-runtime.internal-door-not-distinct` | `internalDoors.functions` is the address of one of the service's listeners, or of `functionHost.address`. |
| `platform.session-runtime.internal-door-host-name` | `internalDoors.functions` names a host. The gateway binds this address, so write a numeric address or a Unix socket. |
| `platform.session-runtime.internal-door-unspecified` | Warning: `internalDoors.functions` binds the unspecified address on a container network. Restrict the port to the function host. |
| `platform.session-runtime.internal-door-loopback` | `internalDoors.functions` cannot be a loopback address. Use a Unix socket or a private address the function host reaches from its own network namespace. |
| `platform.session-runtime.function-host-missing` | The file declares functions, but the gateway block names no `functionHost`. |
| `platform.session-runtime.function-host-without-function` | `functionHost` is named, but no function is declared. |

## Build and test

Run from the workspace root:

```sh
cargo build --locked -p registry-session
cargo test --locked -p registry-session --all-features
cargo clippy --locked -p registry-session --all-targets --all-features -- -D warnings
```

The tests exercise the public and check listeners over loopback HTTP with a
test issuer, the sender against a fake Casework over loopback HTTP and TLS,
token renewal and revocation, offline checks and deterministic gateway
generation and verification.

Two groups of tests are ignored by default. The ones that run the generated
Lua filters need a Lua 5.2 or later interpreter (`lua5.4`, `lua5.3`,
`lua5.2` or `lua`) on `PATH`, and fail without one. The ones that run the
generated configuration under Envoy need Docker and the pinned Envoy image.
Run both with:

```sh
cargo test --locked -p registry-session --all-features -- --include-ignored
```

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

### The sender listener must be reachable only by the gateway

The sender listener receives the browser's cookie and request body over
cleartext HTTP from the gateway, and sends Casework calls with a reviewer's
two tokens for anyone holding a session cookie. It trusts the browser
headers the gateway forwards. Keep it on a loopback or private address only
the gateway reaches. On a container network, binding it to the unspecified
address is the warning `platform.session-runtime.sender-listener-unspecified`.

The separate listener gives the gateway a separate cluster,
`registry-session-sender`, whose circuit breaker equals
`maximumConcurrentSends`, so sender load cannot queue in front of the
`/session/` routes at the gateway. Inside the process the sender shares the
session store, the renewal permits and the runtime with the check.

### The pass door must be reachable only by the gateway

The pass door answers a live call pass with a person's token for a module
the pass may reach. It has no authentication of its own beyond the pass,
and trusts the gateway's internal door to have removed every other
credential. A function host that reached it directly could swap its pass
there and keep the token it got back: that token works at the module until
the token's own expiry, which can be an hour, where a pass works for at
most 60 seconds and only through the gateway. So the runtime file refuses
a `passCheckListener` that is not loopback, and the service and the gateway
share one network namespace. The function host must run outside that
namespace: a host that shares it reaches every loopback port of the
service.
`--verify-assembled` refuses any connection manager, host filter or route
other than the generated internal listener's that names the
`registry-session-pass` cluster, and any host cluster endpoint that could
be the pass listener.

### The internal listener must be reachable only by function hosts

The internal listener, at `internalDoors.functions`, swaps a pass for the
person's token on every call that carries one. Only the function host may
reach it: a pass read by anyone else acts for the person until its
deadline. Prefer a Unix socket in a directory that only the gateway and the
function host mount. On a port, bind it on a network only the gateway and
the function host share, and restrict the port to the function host with a
network policy. The assembled file must hold `internal-listener.yaml` whole
and once, as generated, and no other listener may bind its socket file or
its address. No host cluster may point at either. The runtime file refuses
an address the listener's exposure does not allow, a host name, which the
gateway cannot bind, and an address or socket file another member of the
file uses. It rejects a loopback door, which would put the function host
beside Session's private check listener. An unspecified address requires
`container-private` exposure and a network policy that restricts the port
to the function host. Standalone generation uses the same door rules.
Its function-host upstream can use a Unix or numeric loopback socket.

The function host takes the call headers as the check set them. Only the
generated function routes may name the `registry-session-functions`
cluster: `--verify-assembled` refuses any other route, and any connection
manager that cannot serve the public authority, that names it.

### A function host acts as the person until the deadline

A host holding a pass reaches the declared modules as the person, within
what the person's session reaches, until the pass's deadline, at most 60
seconds after the call. A sign-out, a refused renewal or any other end of
the session removes its passes at once, and a swap whose renewal was under
way when the pass or session ended carries no token. A swap is the host's use
of the session, not the person's, so it does not keep the session from
going idle.
The host's own answers to the page, and what it does with what it reads,
are its own. Each product still checks the token and decides.

### The Casework peer and its roots

The service reads the PEM file `caBundleRef` names once, at start, and keeps
sessions in memory only. Replacing the CA therefore needs a restart, and a
restart signs everyone out. Give the Casework edge a long-lived CA and rotate
its leaf certificate instead.

`peer` and the gateway's `casework` cluster are two statements of where
Casework is, in two files, and nothing compares them: the sender's calls do
not go through Envoy. Keep them pointing at the same Casework.

### The sender's memory bound

Each send in flight can hold its request body and Casework's answer: at most
`maximumConcurrentSends` x (`maximumRequestBytes` + 4 MiB). That is about
136 MiB at the defaults, and about 320 MiB at the largest values the file
accepts (64 sends of 1 MiB bodies). Set the container's memory limit above
the figure for your values, with room for the session store.

### A Casework call can end the session

A sender call renews either token when due, as a check does, and reads the
session again just before it sends, renewing again if a token fell due
while the body arrived. When the issuer refuses either renewal, the whole
session ends, not only the Casework call. A session that ended before that
second read answers 401 `session.expired`, and nothing is sent.

### What the source bearer can do at Casework

The sender attaches the reviewer's source bearer to every one of the 25
calls, including inbox polls and submitted-context tasks that never read the
source. That token is the reviewer's ordinary BReg token: it can also write
the register under the reviewer's own BReg grant. Casework sends it to the
source only for a current-source read. On a submitted-context task it
neither verifies nor forwards it.

### The source audience joins sign-in

Every kind the Casework module admits gets `sourceAudience` in its audience
set, so sign-in takes one more audience hop for it. Every hop must complete
before a session opens: a staff member whom the issuer will not give a token
for that audience cannot sign in at all, administrators included.
`check --identity-receipt` compares the source audience with the receipt. It
does not require a BReg role for the kind, because BReg refuses a read
without one.

Casework requires one audience per token. The service checks only that a
token's `aud` contains the requested resource, so an issuer that returns two
audiences passes here and is refused by Casework.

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
absolute audience URI and omit `product`.
A dedicated audience can be shared by routes for the same declared product
or by routes with no product declaration.
`registry-session check --identity-receipt` checks each declared product's
person-audience membership and the products and resolved audiences available
to each sign-in application.

### Ordinary Casework routes

Declare `product: casework` with a dedicated audience and choose the sign-in
kinds allowed to call it. Session attaches only the Casework bearer. Generated gateways forward
`Registry-Source-Profile` to the check listener. Session refuses its presence,
including an empty value, with `403 session.refused` before session lookup,
renewal or upstream dispatch. The same rule applies to module routes that
omit `product`, which can front Casework. On a module with a `sourcePair`,
the check also refuses, with a marked 403 `session.refused`, every way to
one of the 25 operations other than the sender: the canonical calls
themselves, a `HEAD` on one of their `GET` paths, and every other spelling
Casework reads as one of them. Casework reads an identifier in any hex case,
as 32 hex digits, braced, after `urn:uuid:`, and in a percent-encoded
segment. A generated gateway sends only the canonical form to the sender and
never asks the check for these, so such a check means a route out of place
or a page using another spelling. A path that names no operation keeps the
ordinary checked route, and a module without a `sourcePair` is unchanged.

Configure `sourcePair` only for a Casework project with exactly one
current-source provider. Casework refuses a list call that carries the pair
when the project has no current-source provider or more than one. A project
with submitted context only keeps an ordinary module. A task or request
identifier in another spelling than lower-case hyphenated does not match a
sender route, and the check refuses it with a marked 403 `session.refused`
rather than sending it to Casework without the pair.

For a hand-written gateway, preserve the selector from the original request
and include it in the authorization request even when empty. In Envoy, add
an exact `registry-source-profile` match to the check filter's
`allowed_headers.patterns`. Run the check
before dispatch and fail closed on any refusal or check error. Regenerate or
update older configurations that omit the selector from the authorization
request, and verify the assembled configuration before serving traffic.

### The public origin

`publicOrigin` is written as a browser sends it in the `Origin` header: lower-case
scheme and host, no default port, no path, no trailing slash. Under
`development-loopback` it must be `http://127.0.0.1`, `http://[::1]` or
`http://localhost`, with any port.

### The generated gateway fragments and the host's chain

`registry-session gateway envoy` writes four fragments from the runtime file.
Splice them in as their header comments say, and check the result with
`registry-session --runtime-config <file> gateway envoy --verify-assembled <envoy.yaml>`.
With functions, `access-log.yaml` is added to the connection manager's
`access_log`. The verifier checks it as it checks any access log, for
credentials, but does not require it: a host that leaves it out has no
access log on the function routes.

With a `sourcePair`, the routes fragment starts with 25 sender routes, named
`registry-session.sender.<operationId>`, just before the Casework module's
route. Each matches one call's method and exact path pattern and goes to the
`registry-session-sender` cluster with the CSRF filter on, the check off, the
cookie kept, `Registry-Source-Authorization` removed in both directions,
`Cache-Control: no-store`, every host filter off, no retry and
a timeout and an `idle_timeout` of `deadlineSeconds` plus one second. A sender route keeps the
answer marker. Casework's answers lose theirs at the sender. The sender
cluster's circuit breaker holds `maximumConcurrentSends` calls. The local
reply fragment gains six mappers. The sender's own answers and these six
carry the sender's `nosniff` and content security policy. When that cluster is full (`UO`), the
browser gets the sender's own marked 503 `session.busy`, with `Retry-After: 1`
and the sender's `nosniff` and content security policy. When the gateway does
not reach the sender (`UF`, `UH`, `NC`, `DF`), the browser gets a marked 503
`session.unavailable`. When the call fails after the gateway sent it on (`UR`,
`UC`, `URX`, `LR`), the browser gets a marked 502
`session.upstream-unavailable`: the call may have reached Casework, so a write
may have taken effect, and the TypeScript client reports a write's outcome
as unknown. When Envoy ends a sender call for time, by the route timeout (504,
`UT`) or a stream Envoy ends for time (`SI`, `DT` or `UMSDR`, answered 408
or 504), the browser gets
a marked 504 `session.upstream-timeout`, with the same caution about writes.
A 408 from the manager's `request_timeout` carries none of those flags and
stays unmarked: nothing was sent then. An upstream protocol error (502,
`UPE`) is a marked 502 `session.upstream-unavailable`. All six match
the 25 calls by method and path, so a failure of the ordinary Casework route
keeps its own answer.

The generated routes and mappers add no marker and no sealing headers to
other answers on a sender route. A literal security header the host adds on
the route configuration or virtual host may still apply to them, once Envoy
has matched the route. They
include the cross-site defence's 403
`Invalid origin`, Envoy's 408 from `request_timeout` or
`request_headers_timeout` (both before dispatch), codec refusals such as 400
and 431, an overload manager's 503, and a 500 if the generated
source-authorization filter fails. None of them carries data from Casework.

The fifth fragment, `runtime-layer.yaml`, is a static runtime layer named
`registry-session` that sets `re2.max_program_size.error_level` to 1024. The
sender routes' exact path patterns compile larger than Envoy's default limit
on a regular expression, and without the layer Envoy refuses the whole
configuration. Add it to the bootstrap's `layered_runtime.layers`. A host
that already has a `layered_runtime` appends it after its own layers, and no
later layer may set that key lower. `--verify-assembled` refuses a paired
assembly whose last static layer setting that key sets it below 1024, or
that sets it nowhere. `--standalone-out` embeds it.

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
  them the authority's host. It may route to module and page clusters, but it may
  not name the check or sender cluster, pick its cluster at request time, or
  put a virtual host's routes in a `matcher` the check cannot read, since
  either listener answers a session cookie with credentials.
- **Private listener endpoints.** At the check or sender listener's port (as the
  gateway reaches it or as it is bound), no other cluster may have an endpoint
  that is a DNS name, a loopback or unspecified address, the listener's own
  address or `gateway.service.host`, compared in canonical form (an
  IPv4-mapped IPv6 address counts as its IPv4 address). An IPv4-mapped
  unspecified bind is bound to every address. For a listener bound to every address, no
  address at that port passes. A `named_port` endpoint is refused everywhere.
  The check reads only the gateway file. It cannot tell whether another literal
  address belongs to the Session host, and it cannot see a NAT rule, port
  mapping or proxy that forwards to the listeners, or the network itself.
  Keeping both listeners unreachable except from the gateway stays an operator
  duty.
- **Path as sent.** Every connection manager whose routes name one of the service's
  clusters sets `normalize_path: false`, `merge_slashes: false` and
  `path_with_escaped_slashes_action: KEEP_UNCHANGED` (or `REJECT_REQUEST`), written
  out rather than left to runtime keys, and no `path_normalization_options`. The
  generated routes and the sender match the path as the browser sent it, so a near
  miss (an empty or dot segment, an escaped slash) reaches the ordinary route, or
  the check's refusal when Casework would read it as one of the 25 operations. A
  manager that rewrote the path first could hand a near miss to a sender route.
  `--standalone-out` writes these values; regenerate a standalone file written by
  an earlier binary.
- **Closed around the sender routes.** With a `sourcePair`, the virtual host
  that holds the generated routes may set only its name, its single domain,
  its routes (the generated ones, then the host's own) and literal security
  response headers that leave the sender's own in place. The route
  configuration around it may set only its name, its virtual hosts and those
  headers. The connection manager and its router may set only the members the
  generator writes, plus a short list of protocol, forwarded-for, logging and
  timeout settings that cannot change the sender's paths, headers or routing
  (`SENDER_MANAGER_KEYS` and `SENDER_ROUTER_KEYS` in `gateway/verify.rs`). Any
  other member there is refused, even a harmless one. Move a refused virtual
  host member to a separate virtual host. Sibling virtual hosts share the
  route configuration, so a refused route configuration, connection manager
  or router member needs a separate connection manager on its own listener.
  Or ask for it to be added to the list. The local reply
  configuration holds only the generated mappers, with no host mapper and no
  `body_format`. Those also belong in a separate connection manager.
- **No host code.** With a `sourcePair`, no typed configuration anywhere in
  the gateway file may be a Lua, Wasm, Go or dynamic-module extension, in any
  category (HTTP, network or listener filters, access logs including
  `access_log` and `upstream_log`, bootstrap extensions, stat sinks, cluster
  specifiers), wrapped or not. Envoy shares its clusters across the file, so
  such code could call the check or sender cluster or read a credential where
  this check cannot see. The generated filters as generated are exempt, and so
  is a per-route entry that only switches its filter off (`disabled: true`).
  `ext_authz` and `ext_proc` host filters stay under the cluster checks, and a
  CEL access-log filter only decides whether a line is written. Put host code
  in a separate Envoy process. No HTTP tap filter or tap transport socket may
  appear either, wrapped or not: a tap writes whole requests and answers,
  cookies and bearers included, to a sink.
- **Formats that read unnamed headers.** A `%CEL(...)%`, `%TYPED_CEL(...)%`,
  `%COALESCE(...)%`, `%SECRET(...)%` or `%FILE_CONTENT(...)%` command (in
  any letter case) counts as copying a credential wherever the checks read a
  format: `access_log` and `upstream_log` formats (text or JSON) anywhere in
  the file and, in a manager serving the public authority, local reply
  mappers and the body format, host HTTP filter configurations, per-route
  filter configurations, and request and response headers added above the
  generated routes. No other format is checked in a listener or manager that
  does not serve the public authority. CEL and
  typed CEL read by an expression, and `COALESCE` names its headers inside
  JSON, which can escape them. `SECRET` and `FILE_CONTENT` read no header:
  they write out a secret or a file, and are refused as defence in depth. A `formatters` entry is refused there too,
  unless it is the metadata formatter
  (`envoy.extensions.formatter.metadata.v3.Metadata`) or the query-less
  request header formatter
  (`envoy.extensions.formatter.req_without_query.v3.ReqWithoutQuery`), which
  name what they read. The CEL formatter, dynamic modules, and the secret and file content
  formatters are refused. Every other built-in operator names what it reads
  and is refused when it names a credential header. In a JSON format a value
  that holds no operator, such as `cookie`, is only text and passes.
  `%ENVIRONMENT(NAME)%`
  stays allowed: it prints the named variable of the Envoy process, and
  keeping secrets out of Envoy's environment is the operator's duty. The CEL
  access-log filter
  (`ExpressionFilter`) stays allowed. `%DYNAMIC_METADATA%`, `%FILTER_STATE%`,
  `%UPSTREAM_FILTER_STATE%` and `%METADATA%` print metadata or filter state,
  which can come from static configuration (route metadata, for one) or from
  filters at runtime. The generated configuration and filters put no
  credential there.
- **Answer headers.** No response header added at the route configuration or
  virtual host level, no later local reply mapper and no local reply body format
  may copy `authorization`, `registry-source-authorization`, `cookie` or
  `set-cookie` into the answer, or hold a value the check cannot read (a
  `raw_value`, a format read from a file). With a `sourcePair`, those levels may
  add only the literal headers `strict-transport-security`,
  `x-content-type-options`, `x-frame-options`, `referrer-policy` and
  `content-security-policy` to the sender's answers, and remove none.
  `content-security-policy` and `x-content-type-options` may be appended (no action, `APPEND_IF_EXISTS_OR_ADD` or
  `append: true`) or added with `ADD_IF_ABSENT`, never with an overwrite
  action, `append: false`, or both `append` and `append_action`. An appended
  `x-content-type-options` must be `nosniff`. No request header added at those
  levels may copy a credential header or hold a `raw_value`. With a
  `sourcePair`, no request header the sender reads (its credential and page
  headers, the body's description, `Accept`, `Accept-Language`,
  `Idempotency-Key`, `If-Match`, `traceparent`) may be added or removed there.
- **Manager timeouts.** With a `sourcePair`, the public manager's
  `stream_idle_timeout`, `request_timeout` and
  `common_http_protocol_options.max_stream_duration` are each unset, zero, or
  at least the sender routes' timeout, written in a form the verifier reads.
  Otherwise Envoy could end a call the sender already sent on.
- **Host filters.** No host filter in the public manager, and no per-route
  configuration of one at any level, may name the check or sender cluster. A
  per-route configuration is held to the rules for the filter itself: it may
  not name the answer marker or `registry-source-authorization`, copy a
  credential, or name `authorization` or `registry-source-profile` above the
  generated routes or on a filter a generated route keeps. No router may set
  `upstream_http_filters`: they run on every route's upstream request, after
  the check added the bearer.
- **Filter order.** The four filters (`registry-session.strip-source-authorization`,
  `registry-session.csrf`, `registry-session.check`,
  `registry-session.strip-cookies`) go at the head of the
  host's HTTP filter chain, ahead of the host's own filters, in that order, and
  appear once. The router ends the chain. An upgrade (`upgrade_configs`) may not
  bring its own filter list: upgrades use the main chain.
- **Local reply.** The generated mappers must be the first mappers of the
  connection manager's `local_reply_config`, as generated and in order: a 424
  from the check (`UAEX`) carrying `Registry-Session-Status: 503`, given its
  503 back, then an unmarked 503 from a failed check (`UAEX`), then a 503 with an upstream failure flag on a request
  path under `/session/`, then, with a `sourcePair`, a 503 overflow (`UO`) on a
  sender call answered as `session.busy`, then a 503 with a flag for a sender
  not reached, then a 503 with a flag for a failure after dispatch, answered as
  a 502 `session.upstream-unavailable`, then a 504 with `UT`, `SI`, `DT` or
  `UMSDR` and a 408 with `SI`, `DT` or `UMSDR` on a sender call, each answered
  as a 504 `session.upstream-timeout`,
  then a 502 `UPE` on a sender call answered as a 502
  `session.upstream-unavailable`. Envoy uses the first mapper that matches. A host route's
  503 matches neither. A later mapper may not answer with a 3xx status or add
  the answer marker.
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
  `registry-source-authorization` before the check. The authorization request
  forwards `registry-source-profile` so Session can refuse source-selected
  Casework requests. Leave that header untouched at the route configuration
  and virtual host scopes.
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
  that keeps one with `keepHostFilters`. A function route keeps none. A kept filter runs after the check and sees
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
  refused, so `--check` gives the same answer everywhere. `--verify-assembled`,
  `--standalone-out` and checked route export also refuse a `${NAME}` in
  `listener.bind`, `checkListener` or `senderListener`, because they compare
  cluster endpoints with those addresses. Fragment generation accepts one.
- **Writes need an `Origin`.** A write to a module is refused (403 `session.refused`)
  unless it carries the page header, an `Origin` equal to the public origin, and, when
  sent, `Sec-Fetch-Site: same-origin`. A browser sends `Origin` on every write, so its
  absence means the gateway dropped it.

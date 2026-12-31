# registry-session

A small session service beside a gateway. A person signs in once through the
service. It keeps their tokens on the server and gives the browser one opaque
cookie. The gateway asks the service, on every call to a signed-in route, which
bearer token to attach. Casework live reads use a private review door
that swaps the person's Casework bearer for their BReg bearer.
A page's call to a service function gets a call pass instead
of a token, which the function's host swaps back at the service for the
person's token to one declared product at a time (see
[Service functions](#service-functions)).

This is not an identity provider or a token issuer. It uses the configured
configured identity services for sign-in and product credentials. Sessions and
sign-ins in progress are kept in a PostgreSQL database that Session alone uses,
each row sealed under a key from a secret file, so a restart keeps them. Call
passes and the locks that order changes to one session stay in the memory of
the one replica Session runs as.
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
`/session/signed-out`, `/session/me` and `/session/acting-for` routes behind
the gateway.
`checkListener` serves the gateway's per-call check under `/check/`, plus
`/healthz` and `/readyz`. Keep that second listener private to the gateway.
A Casework module with `sourceReads` requires the loopback
`reviewCheckListener` for the gateway's review check. A file that declares `functions` names `passCheckListener`, a
loopback listener that serves only the pass door under `/pass/`, in the
network namespace the service shares with the gateway. The process stops every listener on SIGINT or SIGTERM and lets
requests in flight finish.

`session.store` is required. `session.store.database` is the shared database
block: `runtimeUrlRef` and `migrationUrlRef` name the secrets holding the two
connection URLs, and `transport` and `caBundleRef` protect them as for every
product. `session.store.sealingKeys.current` names the version every row is
sealed under and a `secret:file/` reference to 32 random bytes. An optional
`previous` key, of another version, still opens rows sealed before a rotation.
At start Session creates its tables over the migration URL, grants the runtime
role what it needs, and refuses to start, naming the member at fault and never
a value, when a key, a connection or a grant fails. It warns once for each key
version that rows still name but the configuration does not.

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
as a notice on stderr. When people of an external identity provider reach a module
with `product: documents`, both say that the Document Store must set
`authentication.callContext` (`documentStore` in the JSON). That note is no
warning. It exits 0 when accepted, 1 when refused (or on
a warning with `--deny-warnings`), 2 for usage errors and 3 for unreadable
input. Without `--environment`, environment expressions are checked only
for syntax and position. `--identity-receipt /absolute/path/identity-receipt.json`
also checks the person audience, member product ids and each sign-in's
derived audience set against the identity generator's receipt.

Place `check-acceptances.yaml` next to the runtime file to accept an advisory
warning by code, file and pointer. The check reports the accepted warning
and its reason. Other warnings still fail under `--deny-warnings`.

`registry-session --runtime-config /absolute/path/session-runtime.yaml gateway envoy --out /absolute/path/fragments`
writes the four Envoy fragments, plus `internal-listener.yaml` and `access-log.yaml` when the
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
Both cookies are host-only and carry `HttpOnly`, `SameSite=Lax` and `Path=/`.
They carry `Secure` except for run-namespaced cookies used with loopback HTTP previews.
For local HTTP development, open the application's `http://127.0.0.1:<port>`
URL in Chrome with `listener.tlsTermination` set to `development-loopback`
and a process that declares development. A production process refuses ID and
access tokens marked `registry_posture: development` on sign-in and renewal.

## Call context signing

Every `functions` block needs `serviceId`. If any function admits a `page`,
`machine` or `webhook` caller, Session also requires the top-level
`callContext.signingKeyRef`. It also requires the key for direct calls from a
page to Flow and when people of an
[external identity provider](#external-identity-provider) reach a module with
`product: documents`. In all other cases you can omit the key unless you need
[acting for a party](#acting-for-a-party).

Use a dedicated `secret:file/` reference to an owner-only private EC P-256
JWK with explicit `alg: ES256` and a nonblank `kid` (at most 1024 bytes,
no control characters). Keep it separate from sign-in, product token
exchange, service identity and development product signing keys. The runtime
check rejects shared references. Startup also compares public key thumbprints
and refuses the same key under different references.

`registry-session call-context generate-key --output /absolute/path/call-context-key`
writes a new private key, created `0600`, and refuses an existing path. Add
`--algorithm ml-dsa-65` for the ML-DSA-65 opt-in. ES256 is the default. It
needs no runtime file and prints only the algorithm, `kid` and path.

`registry-session --runtime-config /absolute/path/session-runtime.yaml call-context public-jwks`
validates the runtime file under the declared posture and resolves only the
context key. It opens no listener or audit journal and makes no network call.
Standard output contains one JSON Web Key Set with only the public key.
Share only that output after exit 0. Posture warnings go to standard error.
An invalid runtime file, absent reference or unusable key leaves standard
output empty and exits 1. Missing `--runtime-config` or conflicting posture
declarations exit 2. Export cannot detect key reuse across different files.

## External identity provider

For a kind that signs in at an external provider, configure
`signIns.<kind>.identityProvider` with that provider's exact issuer `id`,
`authorization`, `token` and `jwks` endpoints. Configure
`signIns.<kind>.productTokens` with its dedicated exchange `clientId`,
`signingKeyRef` and `scopes` at the product token issuer. The signing key
reference must point to a dedicated private JWK file secret. Register a
separate credential for the provider's sign-in client. External sign-in
accepts either `clientSecretRef` or `clientSigningKeyRef`. The latter requires
both external sign-in blocks and a dedicated private JWK file secret.
For native sign-in at the configured issuer, use `clientSecretRef`.

Session sends the browser to the external provider once and verifies the ID
token against that provider and the sign-in nonce. It exchanges the ID token
at the product issuer for a token for each of the kind's audiences and opens
the session only after every exchange succeeds. Write `productTokens.scopes`
as a list to request those scopes for every admitted audience. To request
different scopes, write a map keyed by each exact audience URI, including a
Casework module's BReg source audience when it admits this kind. Use `[]`
for an audience whose exchange omits the scope parameter. Session check names
any missing or extra audience in the map.
The configured product issuer
is the only issuer of credentials Session attaches to product calls. At a
product, the exchange client must reach only the human access profile bound
to that external provider's subjects.

The session ends at the earliest of its idle deadline, absolute deadline
and any product token deadline. Each product token must state a lifetime
from 1 through 3600 seconds. Sign-out ends the local session. A person blocked
at the provider keeps access until the session ends, and an already issued
product token remains valid until its own expiry. The person is identified in
Session by the external issuer and subject. Confirm that a rotated provider
client registration preserves subjects before switching to it.

## Answers a page can recognise

A page request without the required kind of session redirects to sign-in.
Every other answer of the service's own is a problem carrying
`registry-session-answer: 1`. Problem `type` URIs start with
`https://id.registrystack.org/problems/registry-platform/session/` and end
with the `session.*` suffix below, except `acting-for.unsupported`, the sole
Session problem outside the `session.` prefix, whose `type` URI is
`https://id.registrystack.org/problems/registry-platform/acting-for/unsupported`.

| Code | Status | When |
| --- | --- | --- |
| `session.expired` | 401 | A module, function or `/session/acting-for` call without a live session, or a pass-door call with a pass whose session ended. |
| `session.refused` | 403 | A refused route, origin, kind or browser header (including caller-sent `Registry-Acting-For`, `Registry-Acting-For-Actor` or `Txn-Token`). |
| `session.unavailable` | 503 | The session store cannot be reached, or a change of the chosen party lost to another change of the same session. The check cannot complete, a token cannot be renewed in time, a signed function call, pass swap or `PUT /session/acting-for` choice cannot be audited, the audit journal is unavailable for a public function admission or swap, call-context signing is unavailable, or the gateway cannot reach the service on a `/session/` route. |
| `session.busy` | 503 | The store is full at sign-in or a function call finds its session, its function or the pass table at the `functions.passes` bounds. Carries `Retry-After: 1`. |
| `session.call-ended` | 403 | A pass-door call with a pass of this start that is unknown, given back or past its deadline. |
| `session.declaration-mismatch` | 409 | A swap on a live pass whose `registry-declaration-digest` is not the hex of `functions.declarationDigest`, or is missing or repeated: the function's bundle was built from another declaration of the service. |
| `session.function-timeout` | 504 | The function call had no time left to start. |
| `session.restarted` | 503 | A pass-door call with a pass from before the service restarted. Carries `Retry-After: 1`. |
| `session.return-refused` | 400 | The sign-in return path is not an allowed local page. |
| `session.acting-for-invalid` | 400 | `PUT /session/acting-for` did not supply a valid JSON object (at most 4 KiB, exact `register` and `party` keys, no unknown or duplicate keys) naming a configured `breg` module's resolved audience and a canonical lowercase party UUID. |
| `acting-for.unsupported` | 403 | `PUT /session/acting-for` on a Session without `callContext.signingKeyRef`, a direct page call or `asCaller` pass swap with a chosen party to a module whose declared `product` is neither `breg` nor `documents`, or a Casework review read while a party is chosen. |
| `session.rate-limited` | 429 | A sign-in, `/session/me`, unsigned public page or public function, machine capacity, or `functions.serviceCallsPerPerson` rate limit. |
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
responses, so the page can tell which service answered. The gateway's reserved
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

Set `prefix: /` and `match: exact` on a page to use the origin root. Session
selects the page's `signIn` kind for that path, including requests with a
query. Envoy emits a `path` match and applies the usual page credential
stripping. Other paths follow their own routes. The hosted functions check
refuses a root prefix when `match: exact` is missing. The supervised
development preview keeps its existing root prefix fallback.

Page route names replace each inner slash with a hyphen. The runtime check
refuses prefixes such as `/a/b/` and `/a-b/`, which both become `page-a-b`.

| Finding | Meaning and recovery |
| --- | --- |
| `platform.session-runtime.route-name-collision` | Two page prefixes, or two hashed asset prefixes, derive the same gateway route name. The finding points at the second prefix and names both. Change one prefix so the names differ. |

A signed-in page answers `Cache-Control: no-cache`, so the browser asks again
before it reuses any file. A page whose build names its scripts and styles
after a hash of their content can declare where they live with
`hashedAssetPrefix`, for example `/apply/assets/` on the page `/apply/`. The
gateway then sends `Cache-Control: private, max-age=31536000, immutable` under
that prefix only on a `200` answer from the page's host whose `Content-Type` is
present and is not `text/html`, so the browser keeps those files and a shared
cache never does. A `404`, a `200` HTML fallback page, a `200` answer without a
content type, a redirect, a sign-in answer and the gateway's own answers under
the prefix keep `no-cache`. A `304` carries no `Cache-Control`, so the browser
keeps the one it stored with the file: the long-lived one for an asset, and
`no-cache` for a fallback page. The host must answer a missing file under the
prefix with `404`, never with a fallback page, so a file a deploy has not
reached yet is never kept under its name. The prefix gets
its own route, named `hashed-assets-` and the prefix with each inner slash a
hyphen, with the page's cluster, sign-in check and stripped credentials.
Every other answer on the page keeps `no-cache`. Declare only files that never
change under their name and are the same bytes for every person. Public pages
answer `no-store` and take no declaration.

| Finding | Meaning and recovery |
| --- | --- |
| `platform.session-runtime.hashed-assets-outside-page` | The prefix is not a clean path strictly below the page's prefix that ends with `/`, or the page matches `exact`. Write a prefix below the page, such as `/apply/assets/`. |
| `platform.session-runtime.hashed-assets-take-another-route` | A module, another page, a function or a Session route serves the prefix, so the asset route would send its paths to this page's host. Choose a prefix only this page serves. A route below the prefix is fine: it keeps its own paths. |
| `platform.session-runtime.hashed-assets-on-public-page` | A public page declares `hashedAssetPrefix`. Remove it. |

## Acting for a party

A signed-in person can select a party on their live session when the runtime
declares `callContext.signingKeyRef` (a dedicated `secret:file/` private JWK
with a non-empty `kid`: ES256 on P-256 by default, or an RFC 9964 `AKP` key
with `alg: ML-DSA-65` to opt into ML-DSA). Send `Registry-Client: page` on every
request from the signed-in page, including `GET` and `DELETE`.

1. Before choosing a party, use `GET <breg-module-prefix>v1/acting-for/parties`
   through the configured BReg module (for example
   `GET /api/registry/v1/acting-for/parties`). On `200`, read the JSON
   response as `list`. Stop if the list is empty or its top-level `register`
   is missing or empty. Let the person pick an item (`selected`) from
   `list.parties`.
2. Send `PUT /session/acting-for` with `Content-Type: application/json` and a
   JSON object setting `register` to `list.register` and `party` to
   `selected.party`. Stop unless the response is `204`. A refusal can leave
   an earlier choice in place.
3. Immediately read `GET /session/me`. Proceed only on `200` with
   `actingFor.register` and `actingFor.party` matching the submitted pair
   exactly.

To switch, repeat steps 2 and 3 with another item from the original list.
BReg refuses the list request while a party is chosen. To act in the
person's own name again, send `DELETE /session/acting-for` and wait for
`204`. Then `GET /session/me` reports `actingFor: null` and the page can
read the list again.

`PUT /session/acting-for` evaluates these checks in order and stops at the first
failure:

1. If the same-origin entry rule fails (neither `Origin` equal to `publicOrigin`
   nor `Registry-Client: page` when `Origin` is absent, or `Sec-Fetch-Site` is
   present and not `same-origin`): `403 session.refused`.
2. If no live session cookie is present: `401 session.expired`.
3. If no `callContext.signingKeyRef` is configured: `403 acting-for.unsupported`.
4. If the body is not a JSON object of at most 4 KiB with exact `register` and
   `party` string members (no unknown or duplicate keys, not an array), or
   `party` is not a canonical lowercase hyphenated UUID:
   `400 session.acting-for-invalid`.
5. If `register` does not equal the exact resolved token audience
   (`RuntimeConfig::module_audience`, where `audience: person` resolves to
   `personAudience`) of a configured module with `product: breg` (a BReg module
   with `signIns: []` still counts, and a Session with no `breg` module refuses
   every `PUT`): `400 session.acting-for-invalid`.
6. Acquire the per-session choice lock (separate from renewal). If the session
   ended while waiting, answer `401 session.expired`. If the stored pair already
   matches, answer `204` without writing to the journal.
7. For a new choice, write both halves of `acting-for-set` before storing it.
   If either half fails, answer `503 session.unavailable`, store nothing, and
   keep any earlier choice unchanged.
8. Store the choice and answer `204`. If the session ended between writing the
   entry and storing the choice, write a best-effort compensating
   `acting-for-set` (`outcome: refused`, `reason: expired`, logged on failure)
   and answer `401 session.expired`.

`DELETE /session/acting-for` still enforces the same-origin entry rule
(`403 session.refused`) and live session (`401 session.expired`), takes the
choice lock, removes any stored pair, writes `acting-for-cleared` if one was
removed, and answers `204`. A clear is never refused for the audit journal: a
write failure is logged in fixed text and the `204` proceeds. No-ops (`PUT` of
the already-stored pair, and `DELETE` with no stored choice including on a
keyless Session) write nothing and answer `204` even during a journal outage.
Other methods on `/session/acting-for` answer `405 session.method-not-allowed`.
Any failed `PUT` leaves the earlier choice unchanged. A choice that lost to
another change of the same session answers `503 session.unavailable` and can be
sent again. A clear and a sign-out work while the store can be reached. An
`acting-for-set` entry with `outcome: ok` and no later refusal took effect, or
was followed by a store failure. Once acquired, the choice
lock completes inside a detached task so a disconnecting caller cannot leave a
journal entry without its store step, while a caller that disconnects before
acquiring the lock never queues a delayed change. `GET /session/me` and
sign-out never take the choice lock.

Session makes no mandate decision and looks nothing up at the register. Each
product decides mandate validity on every call. A session's chosen party lives
until replaced, cleared, or the session ends. A function pass snapshots the
choice at admission and keeps it until the pass ends (at most `timeoutSeconds`,
up to 60 s, or `stream.maximumSeconds`, up to 900 s, with `productCalls`, or
immediately if the session ends), independent of any later `PUT`
or `DELETE`. While a party is chosen, Session decides by the destination
module's declared `product` alone:

- Direct page calls and `asCaller` pass swaps to `breg` or `documents` sign
  `tctx.actingFor` into a per-request `Txn-Token` (60 s lifetime on direct
  calls, capped at `min(iat + 60, ceil(wall_now + remaining))` on pass swaps)
  and attach `Registry-Acting-For`.
- While no party is chosen, a direct page call to `documents` carries a
  `Txn-Token` that names the person and their sign-in issuer.
- A direct page call to Flow carries a signed proof of the person and their
  roles at that audience, even when they hold no roles.
- `asService` pass swaps to `flow` sign `tctx.actingFor` and attach no header.
  `asService` pass swaps to any other product omit the party from the signed
  context and headers.
- Direct page calls or `asCaller` swaps to any other module (including
  a module with no declared `product`) and Casework
  review-door reads refuse with `403 acting-for.unsupported` before forwarding.

Session refuses caller-supplied `Registry-Acting-For`,
`Registry-Acting-For-Actor`, or `Txn-Token` even when the value is empty.
Pages, function hosts, and Casework review requests receive
`403 session.refused`. Machine callers receive
`401 session.refused` with `WWW-Authenticate: Bearer`. Every allow answer
either sets Session's own value or removes each of the three headers
(never both, and Session never sets `Registry-Acting-For-Actor`).

## Casework source reads

Choose `sourceReads` on the Casework module for a private BReg read route.
The module lists its `signIns` and configures one source profile per kind.
Use a BReg module's cluster as `upstream` and its audience as
`sourceAudience`. When upgrading, remove `sourcePair`, `senderListener`
and `gateway.service.senderPort`. The runtime check names `sourceReads` as
the replacement.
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
`/source/` reads and rewrites `/source/` to `/`.

Casework sends its verified Casework bearer. Session uses the digest to find
the person's live session and checks the exact `accessProfile` against the
sign-in kind. It allows GET and HEAD on `/v1/registry`, one proposal's
`/v1/proposals/{id}/review-context`, and the batch
`/v1/proposals/review-context`. The individual context accepts
`include=answers` and `include=messages`. The batch accepts up to 100 IDs.
Indexed bearers expire with their own tokens or when their session ends.
Session audits the allow or refusal on an index hit before it answers.

## Service functions

Declared machine callers enter at `/api/machine/functions/`.
The gateway checks their bearer on the separate loopback
`machineCheckListener`, reached at `gateway.service.machineCheckPort`.
The bearer needs the dedicated `functions.machineAudience` and the scope
`function:<id>`. Session selects the caller from the addressed function's
client list and records the admission before forwarding the call.
The service caller header includes that client's verified `clientId`.
Machine callers must supply `idempotency-key` for methods other than GET and
HEAD. The default machine client can reach entries with no named machine role.
Requests without a valid machine bearer receive 401 `session.refused` for
any function name. After authenticating the bearer, Session returns 404
`session.not-found` for an unknown function or one without a declared machine
caller.
The 401 does not say why a bearer was refused. Session logs `request refused`
with the reason in `failed_check`, such as `token-assertion-issuer` or
`token-audience`, and a `remedy` where one exists. A verified bearer that the
addressed function does not admit logs `scope` when it lacks `function:<id>`
and `requester-client` when the function does not admit its client. Session
logs at most five lines for each reason per minute, and `suppressed` counts the
refusals left out. The line never carries the token or a claim value.
Session refuses some requests before it verifies a bearer, with the same 401
and no reason line: those without exactly one well-formed
`Authorization: Bearer` header of at most 8192 token bytes, those with a cookie
or a call context header, and those whose path is not a clean machine function
path.

### Webhook functions

A function with `callers.webhook` takes inline deliveries at
`/api/webhooks/functions/<id>` (`scheme: standard-webhooks`) or
`/api/webhooks/functions/<id>/<token>` (`scheme: path-token`). The gateway
sends each delivery, body included, to the separate loopback
`webhookCheckListener`, reached at `gateway.service.webhookCheckPort`, and
Session verifies it before it admits the call:

- `standard-webhooks`: exactly one `webhook-id`, `webhook-timestamp` and
  `webhook-signature`, an HMAC-SHA256 signature over the exact body bytes
  under the `secretRef` key (32 to 64 raw bytes), and a timestamp no more than
  300 seconds from Session's clock. The event id is the `webhook-id`.
  Each delivery has its own call id.
- `path-token` compares the last path segment with the secret file in constant
  time. Encode 32 random bytes as 43 unpadded base64url characters without a
  trailing newline. The event id is the fresh call id for this delivery.

A delivery that fails verification receives 401 `session.refused` and is
neither journaled nor forwarded. Session logs the function, the reason code
and a refusal count. A path no webhook function holds, or a path shaped for
the other scheme, receives 404 `session.not-found`. A method other than
`POST` receives 405 `session.method-not-allowed` with `Allow: POST`. A body
over 1 MiB receives 413 `function.body-too-large` before Session reads it.
When the check cannot answer, at capacity or with the journal down, the
provider receives 503 with `Retry-After: 1`. The same delivery may arrive
again: Session admits each verified copy, and the host receives
`registry-call-key: webhook:<event-id>`. Only a stable provider event id identifies repeats.

The host receives the call at the function's own prefix, never the token,
with `registry-call-webhook-event` and `registry-call-webhook-received-at`
beside the call headers. A webhook call is a service caller: its pass swaps
only under the function's `asService` role, and its call context names the
service function's subject and the delivery's event id.

An entry can declare an `asService` role and the products it reaches with that
role. Each role names a `functions.serviceIdentities` entry whose
`signingKeyRef` Session resolves at startup. Session uses private-key JWT
client authentication and caches a token for each role and authored product.
The optional `requiredScopes` map beside `clientId` and `signingKeyRef`
lists the scopes to request for each product. Use the exact product name from
`asService.products`, for example `requiredScopes: {permits: [permits:lookup]}`.
A role may list up to 64 products, with 1 to 32 distinct OAuth scope names per
product, up to 256 bytes per name and 4096 bytes joined with spaces. Omit a
product to request its audience without a `scope` parameter.

For a supervised development preview, `rstack dev` generates
`productSigningKeys` with a `signingKeyRef` for each product the role reaches. It keeps
these keys in the private run directory. Modules used solely under
`asService` in that preview have `signIns: []` and admit no people.

When scopes are configured, Session requires every requested scope in the
issuer-returned access token's `scope` claim and in the OAuth response's
`scope` member if present. A missing, malformed or insufficient claim makes
the swap unavailable before the token can enter the cache. The acquisition
log names the role, audience and missing configured scopes. The product
verifies the token's signature and applies its own access policy.
The pass door audits each service swap before releasing its token.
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
          roles: []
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
| `functions.serviceId` | Required. The id of the service the functions belong to. |
| `functions.declarationDigest` | The digest of the service declaration the functions were built from, `sha256:` and 64 lower-case hex. Required. A swap sends the 64 hex in `registry-declaration-digest`, and any other value is refused. |
| `functions.passes` | How many passes may be live: `perSession` (1 to 64, default 16), `perFunction` (default 64) and `total` (default 1024). A call over any of them is answered `session.busy` at once. A call holds its slots until the host gives its pass back, or until the service lets the call go. |
| `functions.entries` | The functions, a mapping keyed by each function's id, a local id. A repeated id is refused. No module or page prefix may sit at or under `/api/functions`, or hold `/registry-call-pass`. |
| `prefix` | The function's path, `/api/functions/<id>` with no closing `/`. |
| `asCaller` | The products the function reaches as the caller. Each is a `product`, the name the service's author gave it, and a `module`, the id of the module of this file that reaches it, which declares a `product` of its own. A product is named once per function, and with the same module in every function: the internal door has one route per product. Two projects of one product kind are two products. The module must admit one of the function's `callers.page.signIns` kinds, and a call reaches a product only when its module admits the caller's sign-in kind. May be empty. |
| `callers.page.signIns` | The sign-in kinds that may call the function from a page of the service. |
| `callers.page.roles` | Required. `[]` admits every person on those sign-ins. Otherwise Session requires at least one named role before issuing a pass. |
| `timeoutSeconds` | The time to the answer's first byte, and the pass's lifetime: 1 to 60 with a page or public caller, 1 to 900 otherwise. Default 10. Without `stream` the whole answer must end in this time. The gateway's route waits 2 seconds more, so the host's own timeout answer reaches the page. |
| `stream` | The function streams its answer. Write `{}` for the defaults. `idleSeconds` (1 to 900, default 30) bounds the gap between chunks, and `maximumSeconds` (`timeoutSeconds` to 900, at most 60 with a public caller, default 60) the whole answer. With `productCalls: true` (default `false`) the pass works until `maximumSeconds` instead of `timeoutSeconds`. A streaming function has no `webhook` caller. Omit it for a whole answer. |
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
| `registry-call-timeout` | The milliseconds left until the answer's first byte is due, `timeoutSeconds` after admission. |
| `registry-call-caller` | base64url, without padding, of the JSON `{"kind": "person", "via": "page", "person": {"subject", "issuer", "signInKind", "claims"}}`, with the person's allow-listed claims. |
| `registry-call-acting-for` | base64url, without padding, of the JSON `{"party", "register"}` for the party of this admission, or of `null` for a person who acts in their own name. Page calls only. |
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
is not one pass, an authority other than one `caller` or `service` value,
or a product the pass may not reach under that authority. A pass of this start that is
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
status the function answered, `registry-function-answer-ended`, how the
answer ended (`completed`, `timeout`, `idle`, `max`, `caller-gone` or
`failed`), and `registry-bundle-digest` for the pass's
end record. It answers 204 for any bearer of the pass's
shape, live, ended or unknown, since release is best effort and the
deadline is the guarantee, and 403 `session.refused` otherwise. The internal
door answers 404 to every other path.

A streaming function's pass stops working at `timeoutSeconds`, as any
other, or at `maximumSeconds` with `productCalls: true`, while its answer
may run on to `maximumSeconds`. Each swap's signed call context still
expires within 60 seconds. Session holds the
call until the host gives the pass back, or two seconds after
`maximumSeconds` at the latest. Meanwhile the call keeps its slots, and a
swap with its pass is 403 `session.call-ended` and counts as refused in the
call's end. A release that arrives after the pass stopped working ends the
call at once, with what it sent. When the person signs out, the pass stops
at once and the answer already being sent runs on, to `maximumSeconds` at
the latest: Session cannot cut it, as the gateway holds it. A streaming
function's routes wait `maximumSeconds + 2` seconds for the whole answer,
`idleSeconds + 2` between chunks, in place of the manager's idle wait, and
`timeoutSeconds + 2` for the answer to start, never retried.

With a function declared, the gateway removes every `registry-call-*`
header from requests before the check and from every answer, on both
listeners. On every route but the service's own, it removes any `Set-Cookie` that names one of the service's
cookies from the upstream's answer, so neither a product nor a function's
host can set, replace or clear them. A function route adds
`X-Content-Type-Options: nosniff` to the host's answers.

Every answer to a signed-in page function call carries one `Registry-Call-Id`
for the page to report: the host's answer carries the id the check gave the
call, and each refusal of the service's own (`session.expired`,
`session.refused`, `session.busy`, `session.unavailable`) carries a fresh one.
Machine calls carry `Registry-Call-Id` on admitted calls (and
gateway `function.*` answers after admission) and on audited post-authentication
refusals (`session.function-timeout` and
capacity `session.rate-limited`). The gateway removes any call id the host or a
product writes. These paths carry no external `Registry-Call-Id`:

- public functions (`callers.public: {}`), on both admitted answers and refusals
  (the check still mints an internal call id for the gateway-to-host pass, and
  the gateway never stores it in call metadata or returns it to the caller),
- public pages (`public: true`), signed-in pages, and ordinary product module
  routes,
- unknown function paths under `/api/functions/` (`404 session.not-found`),
- unauthenticated or pre-admission refusals at the machine door (`401
  session.refused`, `404 session.not-found`, `400 session.refused` for a
  missing `idempotency-key`, or `503 session.unavailable`),
- internal pass-door answers to function hosts, and
- answers the gateway gives before the service decides: the
  `registry-session.csrf` filter's plain 403, and the 503 `session.unavailable`
  when the service cannot be reached.

When the gateway cannot send a function call or finish reading the answer, it can answer the call itself,
with the call id the check set, as `application/problem+json` in the shape
of the binding's own problems: `type`
`https://id.registrystack.org/problems/registry-platform/function/<suffix>`,
`title`, `status`, `code`, `detail`, `traceId` (the call id) and
`outcomeUnknown`. These answers carry `Cache-Control: private, no-store` and
`X-Content-Type-Options: nosniff`. They do not carry the Session answer marker.

| Code | Status | When |
| --- | --- | --- |
| `function.not-started` | 503 | The call never reached the host: the connection failed or was refused, no host was healthy, the cluster was full, or the host's name did not resolve. `outcomeUnknown: false`. Carries `Retry-After: 1`. |
| `function.upstream-failed` | 502 | The connection was reset or ended, the call ran out of time, the host sent an invalid HTTP answer, or an answer exceeded the gateway's buffer. `outcomeUnknown: true`: the call may have acted. |

For machine calls, the gateway serves `function.upstream-failed`
as 503 with `Retry-After: 1` and `outcomeUnknown: true`.

The gateway includes `registry-function-outcome: unknown` whenever its local problem
reports `outcomeUnknown: true`. This includes fallback replies for upstream failures.
A timeout before Envoy gets an upstream connection carries no outcome header.
If the client has already received response headers, a later transport failure ends the stream.
The service's refusals keep their status, code, `Retry-After` and call id.
That holds for the check's own 503s
too (`session.busy`, `session.unavailable`): the check listener carries them
as 424 with `Registry-Session-Status: 503`, and the gateway's first mapper
gives them their 503 back with the check's body and headers. Only a check
the gateway cannot reach, or one that fails with a 5xx it did not carry,
reaches the page as the gateway's `session.unavailable`, without
`Retry-After` or a call id.

The audit journal, schema `registry-session-audit/v1`, writes a request and
a response entry with one correlation for each of these actions (per-call
`function-admit`, `function-swap` and `function-end` entries apply to signed
page and machine callers). Webhooks use `webhook-admit`, `function-swap` and `function-end`. Public functions use aggregate minute
counts under `registry-session-public-audit/v1` as described below.

| Action | Written |
| --- | --- |
| `sign-in` | For each sign-in the service completes (`ok`) or refuses after a valid pending sign-in (`refused`). |
| `sign-out` | For each sign-out, `ok` or `revocation-failed`. |
| `session-ended` | For some ends of a session without a sign-out, such as a renewal the issuer refused. |
| `acting-for-set` | For each choice of a party, `ok`, written before the choice takes effect. `refused` if the session ended first. |
| `acting-for-cleared` | For each clear, `ok`, written after it takes effect. Never refused for the journal: one the journal refuses is logged. |
| `function-admit` | For a signed function call (page or machine), admitted (`ok`) or refused (`refused`, `busy`), before the check answers. |
| `webhook-admit` | For a verified webhook delivery, admitted (`ok`) or refused at capacity (`busy`), before the check answers. A delivery that fails verification writes nothing. |
| `function-swap` | For each swap presented with a live signed pass to a product path, allowed (`ok`) or refused (`refused`, `unavailable`), before the pass door answers. |
| `function-end` | Once per signed call, when the service lets it go: once the host gave the pass back and the pass's deadline passed, when the call's bound passed with no release, found by a swap or by the sweep every 15 seconds, or when the service stops. Not awaited: one the journal refuses is logged. |
| `service-token` | When Session first uses a distinct token for a service role and audience. Not awaited. The record carries `serviceRole`, `audience` and `expiresAt`, a UTC RFC 3339 timestamp like the journal's `time`. |
| `journal-resumed` | Once after a fault, the first entry the reopened journal writes, with `faultBegan`. Awaited: a reopened writer that cannot take it is not used. |

A refusal that needs no signed-in caller writes nothing: an entry-rule
failure, a missing session, a path no function holds, or a swap presented
with an unknown, given-back or expired pass, or none. So an anonymous flood
cannot fill the audit disk. A refused change of the chosen party writes nothing
either: Session decides nothing about the party. A no-op (`DELETE` with no
choice, or `PUT` of the stored pair) and direct page calls (including a direct
call refused with `acting-for.unsupported`) also write nothing. Ending a
session while a party is chosen writes no `acting-for-cleared` entry: the
choice ends with the session. Records for a signed-in person name the
`signIn`, `clientPseudonym` and `principalPseudonym` alongside
`event`, `action` and `outcome`. A function call record adds:

| Field | In | Value |
| --- | --- | --- |
| `reason` | admit, swap | When `outcome` is not `ok`: the suffix of the problem code the caller got, such as `refused` or `busy`. |
| `credentialWithheldFor` | function or source swap | Correlation of the authorized swap if its pass or session stopped being live before the check could release the credential. A separate refusal carries this field. |
| `function`, `callId` | all three | The function's id, and the call id the page and the host were given. |
| `door` | all three | `cookie` for page admissions and ends, `machine` for machine admissions and ends, `webhook` for webhook admissions and ends, and `pass` for swaps. |
| `delivery` | webhook admit | `inline`. |
| `webhookEvent` | webhook admit, swap and end | The delivery's event id: its `webhook-id`, or the call id for a path token. |
| `callerKind` | all three | `person` or `service`. |
| `via` | admit, machine end, webhook swap and end | `page`, `machine` or `webhook`. |
| `callerRole` | admit | The caller's declared machine role, when present. |
| `serviceRole` | swap | The declared role used under service authority. |
| `authority` | swap | The authority the binding named, when it named `caller` or `service`. |
| `module`, `product` | swap | The module the product is reached through, and the kind of product it declares, when the pass reaches the product. |
| `route` | swap | The route value of the path below `/products/<product>`, without the query, as the access log writes it: `/products/permits/records/bn-20261` gives `/records/{id}`. |
| `methodClass` | swap | `read` for `GET` and `HEAD`, `write` otherwise. |
| `declarationDigest` | admit | The hex digest of the service declaration, on allows and journaled refusals. |
| `bundleDigest` | swap, end | The `registry-bundle-digest` the binding sent on the swap or the release, when it is 64 lower-case hex. |
| `ended` | end | How Session learned the call was over, the first of: `released` (the host gave the pass back), `deadline` (the call's bound passed and the host never reported: `timeoutSeconds`, or `maximumSeconds` plus 2 seconds for a stream), `session-ended` (its session ended while it was live), `stopped` (the service stopped while it was live). |
| `swaps` | end | Each module the pass reaches, with `ok` and `refused` counts of the swaps presented to it. Swaps presented after the pass stopped working, while Session still holds the call, count as refused. |
| `status` | end | The `registry-function-status` the release sent, when it is a three-digit HTTP status. |
| `answerEnded` | end | The `registry-function-answer-ended` the release sent, when it is one of its values. |

Party members appear on choice records and on party-bound function records:

| Member | In | Value |
| --- | --- | --- |
| `actingForRegister` | `acting-for-set`, `acting-for-cleared`, `function-admit`, `function-swap` | The configured BReg module's resolved audience, in clear. |
| `actingForReference` | `acting-for-set`, `acting-for-cleared`, `function-admit`, `function-swap` | Keyed reference over `[register, party]` under the journal's audit key and class label `session-acting-for-v1`. Never the raw party UUID. |
| `actingForOmitted` | `function-swap` | `true` when the caller acts for a party and the service swap reached its product without it. The `function-admit` with the same `callId` names the party. |
| `previousActingForRegister`, `previousActingForReference` | `acting-for-set` | The replaced pair (same clear register and keyed reference), present only when replacing a different stored pair on the same session. |

On `function-admit`, the party members appear whenever the session held a
choice, including on journaled admission refusals. On `function-swap`, the
party members appear only when Session signed that party into the swap's call
context (`asCaller` to `breg` or `documents`, `asService` to `flow`),
on both the `ok` record and any linked `credentialWithheldFor` refusal, and are
absent on every other swap record (including `asService` swaps to any other product, swaps refused with `acting-for.unsupported`, and signing refusals).
An `asService` swap to any other product carries `actingForOmitted` instead, on
the same two records.
Like `principalPseudonym`, keyed party references use this journal's own audit
key and do not compare across logs. `source-swap` (including review-door
refusals with `acting-for.unsupported`), `function-end`, `sign-in`, `sign-out`,
`session-ended`, and `service-token` carry no party members, and no raw party
UUID, mandate, role, or register answer appears in the journal. For auditors:
after a clear, a pass admitted earlier still carries the party until it ends,
so a `function-swap` with party members can follow an `acting-for-cleared`.

If an admitted call times out before reaching the function, Session omits `function-swap` and writes `function-end` with `ended: deadline` and no `status`.
A pass that stopped working stays known until the service lets its call
go, so the door can say why and its end can count what is still presented:
its end is written then, at most the call's bound and one sweep after
admission. A given-back pass holds no slot meanwhile, and neither does the
pass of a session that ended once its host gives it back. After a crash no end is written
for the passes the service held; their admissions remain. A record names no
raw path, query, record id, pass, token or subject. The check and the pass
door log one value-free line per call.

### Public functions and pages

A page with `public: true` serves unsigned `GET` and `HEAD` requests without a
session cookie (other methods are refused with `403 session.refused`). A
function with `callers.public: {}` accepts unsigned callers without inheriting
any browser session cookie or caller authority. It cannot declare `page`,
`machine` callers or `asCaller`, and its `timeoutSeconds` is 1
to 60. Instead it declares its own `asService` role with a dedicated issuer
client reserved exclusively for public functions, reaching only declared BReg
and Booking modules. Modules used only by the service authority of
functions may declare `signIns: []`.

Browser and non-browser clients call the public function at
`/api/functions/<id>`. They may omit `Registry-Client` or send
`Registry-Client: page`. When present, `Origin` must match `publicOrigin` and
`Sec-Fetch-Site` must be `same-origin`; methods other than `GET` and `HEAD`
require the same-origin `Origin` header. Any browser cookie is ignored by the
check and stripped by the gateway.

Public pages write no Session audit records. Public functions write no per-call
`function-admit`, `function-swap` or `function-end` records to
`registry-session-audit/v1` and emit no per-request check or pass operational
log lines. Instead, Session aggregates public function outcomes in memory by
UTC minute and writes one response entry under schema
`registry-session-public-audit/v1` per non-zero `(function, declarationDigest,
outcome)` bucket when a minute completes (flushed every 15 seconds) and on
graceful shutdown (bounded by the 5-second stop grace period). Each record holds
only six value-free fields:

| Field | Value |
| --- | --- |
| `windowStart`, `windowEnd` | Start and end of the UTC minute in Unix seconds (`windowEnd - windowStart == 60`). |
| `function` | The function's id. |
| `declarationDigest` | The 64 lower-case hex declaration digest. |
| `outcome` | One of `served`, `refused-at-admission`, `refused-by-product`, or `failed`. |
| `count` | Positive count of calls in that bucket. |

Outcomes map to admission and pass completion as follows:

- `refused-at-admission`: entry-rule refusal (`403 session.refused`), unsigned
  rate-limit refusal (`429 session.rate-limited`), or pass-table capacity
  (`503 session.busy`).
- `served`: a public pass released with HTTP status `200..=399`, including when
  the function caught a product refusal and still returned a 2xx or 3xx answer,
  and with `registry-function-answer-ended` absent, `completed` or
  `caller-gone`. A stream cut by a clock, or one that failed after it started,
  counts as `failed`.
- `refused-by-product`: a public pass released with HTTP status `400..=499` and
  `registry-function-product-refused: true`.
- `failed`: an admission blocked because the audit journal is unavailable (`503
  session.unavailable`), randomness failed, or the pass expired before
  admission finished, or any other pass completion (a 4xx without the product
  refusal marker, a 5xx, a missing status, a deadline expiry without release,
  or a pass ended by shutdown).

At the pass door, a public pass still requires `Registry-Function-Authority:
service`, the matching `Registry-Declaration-Digest`, a declared product, a
live pass, and a ready audit journal (`503 session.unavailable` when the
journal is unavailable). Individual pass-exchange allowances and refusals write
no `function-swap` entry and no separate public count; they are reflected only
in the pass's single completion outcome. Session removes visitor headers and
attaches no `traceparent` on a public pass swap. When Session acquires a new
distinct token from the issuer for the public service role and audience, it
writes one non-awaited `service-token` record (`registry-session-audit/v1`)
naming `serviceRole`, `audience` and `expiresAt`; cache hits and byte-identical
reissues add no entry. BReg and Booking retain their own read audits under
the public service identity.

In memory, Session retains at most two UTC minute windows (the current minute
and the preceding unflushed minute) so a stalled audit destination cannot grow
memory unboundedly. An abrupt stop, a shutdown exceeding the 5-second grace
period, a stalled destination past two minutes, or a write error during a flush
can lose pending or unflushed public counts.

On public page and public function routes, the generated gateway strips visitor
and trace headers on requests, strips `Set-Cookie`, `Traceparent`, `X-Envoy-*`,
and every `registry-*` header (including `Registry-Call-Id` and
`Registry-Session-Answer`) on responses, and forces `Cache-Control: no-store`
(plus `X-Content-Type-Options: nosniff` on public function routes).

The gateway writes an access log line, one JSON object on its standard
output, for each signed request under `/api/functions/`,
`/api/machine/functions/` and `/api/webhooks/functions/` (the `access-log.yaml`
fragment, which the host adds to the `access_log` of the connection manager
that holds the generated routes) and each signed request to the internal door
(the generated internal listener holds its own). When any public page or public
function is declared, public requests are excluded from both access logs: on
the public listener by route metadata (`public: false`), and on the internal
door by the pass check's `registry-public-pass: false` classification (failing
closed to omission for public, ended or unknown passes). `--verify-assembled`
also refuses listener-level `access_log`, router `upstream_log`, extra manager
access logs, and request tracing on any manager serving public routes. The fields:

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
signed admission and swap (and every journaled refusal of either), every
public function admission and pass swap, and every new choice of a party
(`PUT /session/acting-for`) is answered with `session.unavailable`.
Public function admissions refused for an unavailable journal increment the
in-memory `failed` count, subject to the two-minute memory cap and flush
behaviour above. Module calls and public pages do not
use the journal and keep working, and a clear (`DELETE /session/acting-for`)
and a sign-out go ahead without it (still enforcing their normal entry rule
and, for a clear, a live session). No-op `PUT` of the already-stored pair and
`DELETE` with no choice also succeed without writing. The next call that needs
the journal opens the configured destination again, at most once a second. For
a file, the stopped writer is dropped first, so its single-writer lock is free
once the entries begun on it settle. Once the destination takes entries again,
admissions, swaps and party choices go ahead without a restart. Each failed
attempt logs one error and each reopen one warning, and neither names the path.

The first entry a reopened journal writes, before any call's entry, records
the gap: action `journal-resumed` with `faultBegan`, the time of the first
failed write in RFC 3339 UTC. The entry's own `time` closes the gap and marks
the window in which a clear or sign-out entry can be missing. A reopened writer
that cannot take that entry is dropped, and calls stay refused.

`/readyz` on the check and pass listeners stays 200 through a journal fault, so
a probe never takes the gateway out with the service. Its body names the
journal's state and the store's: `{"ready": true, "journal": "ready", "store":
"ready"}`, or `"journal": "unavailable"` while a fault refuses function calls
and swaps. Alert on that field and on the failed-attempt log line. While the
session store cannot be reached, `/readyz` answers `503` with `"ready": false`
and `"store": "unavailable"`, since no request that needs a session can be
served. `/healthz` is unaffected.

| Finding | Meaning and recovery |
| --- | --- |
| `platform.session-runtime.prefix-under-functions` | A module or page prefix is `/api/functions` or under it. Declare the function under `functions`, or move the prefix. |
| `platform.session-runtime.prefix-holds-functions` | With a function, a module prefix holds `/api/functions/` (`/api` or `/api/`), so a call to an undeclared function would reach the module with a product token. Choose another prefix. |
| `platform.session-runtime.prefix-holds-release-path` | A module or page prefix holds `/registry-call-pass`. Choose another prefix. |
| `platform.session-runtime.function-module-unknown` | An `asCaller` entry names a module that `modules` does not declare. |
| `platform.session-runtime.function-module-without-product` | An `asCaller` entry names a module without a `product`. |
| `platform.session-runtime.function-product-not-callable` | A non-public function's `asCaller` or `asService.products` names a module whose `product` is not callable from a service function (such as `evidence-oid4vp`). Remove it from the function, or reach that module from a page instead. |
| `platform.session-runtime.module-takes-no-person` | A Flow module admits a sign-in without a page client. Generate `pageCalls` or set `signIns: []` for a service-only module. |
| `platform.session-runtime.function-as-caller-product` | An `asCaller` entry names a module with `product: flow`. Flow takes no token of a person. Name the module in `asService.products`. |
| `platform.session-runtime.function-module-not-admitted` | An `asCaller` entry names a module that admits none of the function's `callers.page.signIns` kinds, so the function could never reach the product. Name another module, or add a caller kind to the module's `signIns`. |
| `platform.session-runtime.function-product-repeated` | A function names the same `product` twice in `asCaller`. Name it once. |
| `platform.session-runtime.function-product-two-modules` | Two functions reach one `product` through different modules, but the internal door has one route per product. Use the same module in both. |
| `platform.session-runtime.function-without-caller` | A function names no caller. Add `callers.page`. |
| `platform.session-runtime.pass-check-listener-missing` | The file declares functions but no `passCheckListener`. |
| `platform.session-runtime.pass-check-listener-without-function` | `passCheckListener` is named, but no function is declared. |
| `platform.session-runtime.pass-check-listener-not-loopback` | `passCheckListener` is not a loopback address. |
| `platform.session-runtime.pass-check-listener-not-distinct` | `passCheckListener` is the address of another listener. |
| `platform.session-runtime.function-prefix-not-its-own` | A function's `prefix` is not `/api/functions/<id>`. |
| `platform.session-runtime.function-stream-caller` | A function with `stream` has a `webhook` caller. |
| `platform.session-runtime.function-stream-range` | A function's `stream.maximumSeconds` is below its `timeoutSeconds`, or above 60 with a public caller. |
| `platform.session-runtime.gateway-pass-check-port-missing` | The file declares functions, but `gateway.service` names no `passCheckPort`. |
| `platform.session-runtime.gateway-pass-check-port-mismatch` | `gateway.service.passCheckPort` differs from the port of `passCheckListener`. |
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
| `platform.session-runtime.function-host-session-listener` | `functionHost.address` overlaps a Session listener. |

## Build and test

Run from the workspace root:

```sh
cargo build --locked -p registry-session
cargo test --locked -p registry-session --all-features
cargo clippy --locked -p registry-session --all-targets --all-features -- -D warnings
```

The tests exercise the public and check listeners over loopback HTTP with a
test issuer, the review door through pinned Envoy,
token renewal and revocation, offline checks and deterministic gateway
generation and verification.

The `postgres-test` feature, which `--all-features` turns on, adds the tests
that serve against PostgreSQL. They need `SESSION_TEST_DATABASE_URL` to name a
disposable PostgreSQL server the tests may create schemas and roles in, and fail
without it.

Two groups of tests are ignored by default. The ones that run the generated
Lua filters need a Lua 5.2 or later interpreter (`lua5.4`, `lua5.3`,
`lua5.2` or `lua`) on `PATH`, and fail without one. The ones that run the
generated configuration under Envoy need Docker and the pinned Envoy image.
One of them also drives a browser, so it needs Node, the pinned Playwright
(`npm --prefix clients/typescript ci`) and its Chromium
(`node clients/typescript/node_modules/playwright-core/cli.js install chromium`).
Run both groups with:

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

### The pass door must be reachable only by the gateway

The pass door answers a live call pass with a person's token for a module
the pass may reach. It has no authentication of its own beyond the pass,
and trusts the gateway's internal door to have removed every other
credential. A function host that reached it directly could swap its pass
there and keep the token it got back: that token works at the module until
the token's own expiry, which can be an hour. A page pass works through the
gateway for up to 60 seconds, or up to 900 seconds when a stream allows
product calls throughout the answer. So the runtime file refuses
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
seconds after the call, or `maximumSeconds` (at most 900) when the function
declares `productCalls: true`. A sign-out, a refused renewal or any other end of
the session removes its passes at once, and a swap whose renewal was under
way when the pass or session ended carries no token. A swap is the host's use
of the session, not the person's, so it does not keep the session from
going idle.
The host's own answers to the page, and what it does with what it reads,
are its own. Each product still checks the token and decides.

### The source audience joins sign-in

Every kind the Casework module admits gets `sourceAudience` in its audience
set, so sign-in takes one more audience hop for it. Every hop must complete
before a session opens: a staff member whom the issuer will not give a token
for that audience cannot sign in at all, administrators included.
`check --identity-receipt` compares the source audience with the receipt. It
does not require a BReg role for the kind, because BReg refuses a read
without one.

Session requires the requested source audience to be the token's only
audience at sign-in and renewal.

### The session store is bounded

PostgreSQL keeps sealed sessions and pending sign-ins across restarts.
The one replica holds passes and choice locks in memory.
The store holds at most `session.maximumSessions` sessions. A session ends in any
of these ways:

- the person signs out,
- it passes `session.absoluteLifetimeSeconds`,
- no request presents it for `session.idleLifetimeSeconds` (default 1800, between
  300 and the absolute lifetime),
- a sign-in by the same person pushes out their oldest session (three at once),
- the issuer refuses its renewal.

A sign-in counts only live sessions: one past its absolute or idle lifetime no
longer counts, and the reaper, every 15 seconds, removes it. If live sessions fill
the store, the sign-in is refused with 503 `session.busy`. New sign-ins are refused rather than live sessions evicted.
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
  opens with nobody left to receive it is ended at once. If the store cannot be
  reached at that moment, its tokens are revoked at once and its row ends at its
  expiry.

A full queue or a revocation the issuer does not confirm is logged in fixed text and
counted, never hidden. Keep the issuer's refresh token lifetime no longer than
`session.absoluteLifetimeSeconds` as well.

A restart or a shutdown keeps every session and every sign-in in progress in the
store. A sign-out whose removal is read but cannot be committed answers
`503 session.unavailable` and keeps the cookie, so the person can try again, and the
refresh tokens it read are revoked all the same.

### Rate limits

`rateLimits.globalSignIn` (default 900 a minute, burst 300) is one bucket shared
by everyone starting a sign-in. A sign-in start is charged only once its return
path is accepted. A callback is never charged, because it needs the pending
sign-in a charged start created, so a person already at the issuer always comes
back. `session.maximumPendingSignIns` must be large enough to hold every sign-in
`globalSignIn` can admit within `session.signInLifetimeSeconds`.

`rateLimits.globalPublic` (default 900 a minute, burst 300) is a separate bucket
shared by all unsigned visitors across public pages (every `GET` or `HEAD`,
HTML and assets included) and public functions (every call that passes the
method and origin checks). It is independent of `globalSignIn`, does not take
part in the `session.maximumPendingSignIns` rule, and is accepted even when no
public routes are configured. The service reads no peer address and no forwarded
header. Limit `/session/sign-in` and unsigned public requests per client address
in a proxy in front of this gateway. Public function passes also share
`functions.passes.total` with signed-in and machine function passes (while
`functions.serviceCallsPerPerson` applies only to signed-in person passes).

`rateLimits.perPerson` is one bucket per signed-in person, shared by their sessions. It
covers the sign-in that names the person (once, when the first hop returns),
`GET /session/me` and direct page calls to Flow. Sign-out always ends the session.
The gateway and the other modules set limits on their own calls.

### Access token audience

After each hop and each renewal the service reads the `aud` of the access token the
issuer returned, from the token's payload, and refuses the sign-in (or ends the
session) when it does not contain the resource the request asked for, revoking what the
issuer issued. The payload comes from the issuer's own token endpoint, so its signature
is not checked here: this guards against an issuer that ignores the requested resource.
A token that is not a JWT with a readable `aud` is refused the same way, with a fixed-text
log line, so an issuer that returns opaque access tokens cannot be used with this service.

The same payload's `sub` must equal the person's subject: at sign-in, the `sub` of the
verified ID token of that hop; at renewal, the subject the session signed in. A token
with another `sub`, or none, is refused the same way, revoking what the issuer issued,
with the fixed log line "the issuer returned an access token for another subject". A
renewal that also returns an ID token must name that subject in it too. An exchanged
product token is held to the same subject.

### Proving a role on a page

`rstack identity generate thunderid` writes `personRoles` to the receipt and
the generated Session file. A binding pairs an audience with an exclusive
permission. For a native sign-in, Session renews the person's token when
due, verifies its signature, issuer, audience, sign-in client, subject and
lifetime, and reads the scopes the issuer returned.

Everyone using an external sign-in holds exactly the human roles the
operator assigns in `signIns.<kind>.roles`, regardless of claims from the
provider. By default, the sign-in grants no roles.

A Flow module with `pageCalls` uses its own client and a separate signing
key. Session signs a new `Txn-Token` for each call and sends it beside
the service bearer. The proof names the person and the roles verified at
Flow's audience or assigned to the external sign-in. A page may start a
run, read one run or list the person's runs.
Flow decides which starts and cases the person can access.

### Sign-out is a top-level form post

The issuer's session ends only when the browser visits its end-session endpoint as a
top-level navigation. A sign-out sent by `fetch` follows the 303 as a cross-origin
request, so it cannot end the issuer's session: the next sign-in in that browser may
be silent as the same person. Pages sign out with a form `POST` to `/session/sign-out`.

### A module's `signIns` list is routing, not access control

`signIns` on a module names the kinds of sign-in the gateway routes to it. It does not
decide who may act: a person can sign in through either kind of application, and every
refusal of a staff action must come from the product itself.

Set `directBrowserAccess: false` on a module to refuse every direct browser
method at the check listener. Leave `signIns` in place for declared `asCaller`
functions. The check refuses the browser route before looking up the session.
The pass listener still checks the live session, function and module binding.
The function must limit the operations it offers and the fields it returns.
Omitting the key retains direct routing for admitted sign-ins.

The runtime rejects a direct browser route for an overlapping sign-in when
its effective upstream path namespace overlaps a restricted module's namespace
on the same cluster. It compares paths at segment boundaries. Check distinct
clusters and routes outside Session that reach the same service yourself.
Verify the runtime file with the Session binary you deploy. A binary that
rejects the key needs upgrading before you enable this restriction.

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
omit `product`, which can front Casework.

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
`development-loopback`, HTTP is allowed on `127.0.0.1`, `[::1]` or `localhost`.
An HTTPS origin in this profile requires a preview run's `cookieNamespace`.
All Session listeners in the development profile still use loopback.

### The generated gateway fragments and the host's chain

`registry-session gateway envoy` writes four fragments from the runtime file.
Splice them in as their header comments say, and check the result with
`registry-session --runtime-config <file> gateway envoy --verify-assembled <envoy.yaml>`.
With functions, `access-log.yaml` is added to the connection manager's
`access_log`. The verifier checks it as it checks any access log, for
credentials, but does not require it: a host that leaves it out has no
access log on the function routes.

`--verify-assembled` is an allow-list. It passes only a file it reads exactly as
Envoy reads it and whose every path to a request for the public authority it can
see. Anything else is refused with a finding that names the member and says why;
it does not try to model the rest of Envoy.

- **Reading.** Anchors, aliases, merge keys and tags are refused (Envoy accepts
  them, so a shared connection manager written once with an anchor must be written
  out in full). Every field is written in snake_case: Envoy also reads a field by
  its lowerCamelCase name, and the check refuses any key with an upper-case letter
  outside plain data (`filter_metadata`, node metadata, a JSON format, static
  runtime values) and the names under `typed_per_filter_config`,
  `typed_extension_protocol_options` and `typed_filter_metadata`. A member is
  plain data by its place, not by its name alone: a filter or a map entry with one
  of these names is read as configuration. Booleans are `true` or `false`: a plain `y`, `n`,
  `yes`, `no`, `on` or `off` is a boolean to Envoy and is refused. Enum values are
  read in any case or by number, and numbers and booleans also from a text, as
  Envoy reads them. A port or a status in another form than decimal digits, such as
  a quoted hexadecimal number, is refused. The lists that the check reads by place
  are written as lists, also for one entry: a single object there is refused. Envoy reads a file whose name does not end in
  `.yaml` or `.yml` as JSON: a backslash in single quotes is refused there.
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
  not name the a private Session cluster, pick its cluster at request time, or
  put a virtual host's routes in a `matcher` the check cannot read, because private Session listeners may return credentials.
- **Private listener endpoints.** At a private Session listener's port (as the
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
  generated routes and checks judge the same path spelling.
  `--standalone-out` writes these values; regenerate a standalone file written by
  an earlier binary.
- **No host code.** With a functions or review door, no typed configuration anywhere in
  the gateway file may be a Lua, Wasm, Go or dynamic-module extension, in any
  category (HTTP, network or listener filters, access logs including
  `access_log` and `upstream_log`, bootstrap extensions, stat sinks, cluster
  specifiers), wrapped or not. Envoy shares its clusters across the file, so
  such code could call the a private Session cluster or read a credential where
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
  `raw_value`, a format read from a file). Added request headers above a
  generated route are held to the same rule.
- **Host filters.** No host filter in the public manager, and no per-route
  configuration of one at any level, may name the a private Session cluster. A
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
  path under `/session/`. With the machine door, a carried 504 restores
  Session's timeout. With functions, additional mappers cover upstream
  failures. Envoy uses the first matching mapper. A later mapper may not
  answer with a 3xx status or add the answer marker.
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
  a Session listener address, because they compare
  cluster endpoints with those addresses. Fragment generation accepts one.
- **Writes need an `Origin`.** A write to a module is refused (403 `session.refused`)
  unless it carries the page header, an `Origin` equal to the public origin, and, when
  sent, `Sec-Fetch-Site: same-origin`. A browser sends `Origin` on every write, so its
  absence means the gateway dropped it.
- **Another site never reaches a module.** A module or function request whose
  `Sec-Fetch-Site` is `cross-site` or `same-site` is refused (403 `session.refused`)
  on every method, reads included, before the session is read. A page on a sibling
  subdomain of the same registrable domain is `same-site`. A module read is admitted
  with `same-origin`, `none` (the person typed the address or followed a bookmark) or
  no header.

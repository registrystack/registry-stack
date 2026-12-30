# Registry Confirmation

Registry Confirmation is a small server-rendered page where a signed-in person
reads their own draft request beside the record it would change, and submits it.
It is the place a person confirms a change another tool, such as an agent
acting for them, prepared as a draft. Today the draft is a Base Registry Engine
Proposal, the only source the page works with.

`confirmation` and the paired [`registry-mcp`](../registry-mcp/README.md)
gateway are experimental supporting services, outside Registry Stack's 1.0
compatibility and deployment promise.
The [gateway deployment boundary](../registry-breg-mcp/README.md#tools) requires
an external task authority for the assistant's current, exact per-Proposal
grants. Neither service provisions that authority; maintained provisioning is
deferred until after 1.0. The page's human sign-in and submit authority
remain separate from the assistant's delegated grants.

The page has no authority of its own. It signs the person in, keeps their
access token on the server, and makes every read and the submit with that
token through one configured access profile. What the person may see and
submit is the registry's decision, not the page's.

## Configuration

`confirmation --runtime-config /absolute/path/review.yaml serve` reads one
closed YAML document and serves the page until SIGINT or SIGTERM, then stops
accepting connections and exits once the requests in flight are answered.
Before it listens it resolves the secrets the document names and refuses a
client key the sign-in client could not sign with.

`confirmation --runtime-config /absolute/path/review.yaml check` reads the same
document offline, as `serve` reads it, and reports its findings in the shared
diagnostic shape: human lines by default, or one `ConfirmationCtlReport` JSON
document with `--format json`. It resolves no secret, calls no provider,
opens no socket, and writes no audit file. It exits 0 when the file is
accepted, 1 when something is refused (or a warning is reported under
`--deny-warnings`), 2 on a usage error, and 3 when the file cannot be read. A
`${NAME}` expression is checked by syntax and position only, unless
`--environment` substitutes it from the environment first. Unknown keys are
refused, and every finding names the member by its path, line, and column
without echoing its value.

The runtime file
[`products/breg/examples/confirmation-runtime/runtime.yaml`](../../products/breg/examples/confirmation-runtime/runtime.yaml)
is a complete example; its JSON Schema is
[`products/breg/generated/confirmation-runtime/runtime.schema.json`](../../products/breg/generated/confirmation-runtime/runtime.schema.json).

```yaml
apiVersion: id.registrystack.org/formats/confirmation/runtime/v1alpha1
kind: ConfirmationRuntimeConfig
listener:
  bind: 127.0.0.1:8115                           # required
  tlsTermination: operator-controlled-upstream   # or loopback-plaintext
  networkExposure: private-address               # or container-private
publicOrigin: https://review.example
secretProviders:
  file:
    root: /run/secrets/confirmation
signIn:
  issuer: https://issuer.example
  clientId: citizen-review-page
  clientKeyRef: secret:file/client-key.jwk       # private JWK for private_key_jwt
  scopes: [address-correction:self]              # 1 to 16, never openid
registry:
  baseUrl: https://registry.example
  resource: https://registry.example/citizen-address-correction
  action: correct-address                        # the proposal-mode Action
  targetInput: address                           # the reference to the changed record
  accessProfile: citizen-review
audit:
  hashKeyRef: secret:file/audit-key
  destination: file                              # the default, or stdout
  path: /var/lib/confirmation/audit.jsonl         # required for file
  rotateBytes: 104857600                         # optional
  retentionDays: 90                              # optional
rateLimits:                                      # optional
  perCitizen:
    requestsPerMinute: 120
    burst: 30                                    # each signed-in person
  globalSignIn:
    requestsPerMinute: 600
    burst: 120                                   # everyone, sign-in routes only
session:                                         # optional
  maximumSessions: 10000
  maximumPendingSignIns: 10000
  maximumLifetimeSeconds: 3600
  signInLifetimeSeconds: 600
```

Secrets are references (`secret:file/...` or `secret:env/...`), never inline
values. Ordinary deployment values accept `${NAME}`, `${NAME:-fallback}`, and
`${NAME:?message}` substitution. Secret references and the `secretProviders`
block must stay literal. The redirect URI registered with the provider is
`publicOrigin` followed by `/signin/callback`. `loopback-plaintext` is for a
loopback listener behind a TLS proxy on the same host. Production always sends
HSTS and `Secure` cookies with the `__Host-` prefix, also behind that proxy.
Only development on a loopback listener omits HSTS, and only an HTTP
`publicOrigin`, which only development accepts, drops `Secure` and the
`__Host-` prefix. The review service defaults to production. HTTP transport to loopback works
in either posture. For a local HTTP `publicOrigin`, start with `rstack dev`,
set `REGISTRY_STACK_POSTURE=development`, or pass `--posture development`.

`CONFIRMATION_LOG` selects the operational log level when set, otherwise the
runtime file's top-level `logLevel` applies, with `info` as its default. Both
sources accept only `error`, `warn`, or `info`; any other value refuses startup
instead of falling back. `check` validates `logLevel`, reads no environment
override, and emits no operational log. The operational log is JSON on standard
output. A refused runtime file is reported on standard error in the same lines
`check` prints, and any other startup refusal is one line on standard error;
either way the process exits with status 1.

`confirmation` was named `breg-review`. A runtime file written for it is
refused with the `apiVersion` and `kind` to write; the other members keep their
names.

## Sign-in

The page is an OpenID Connect relying party and a confidential OAuth client.

1. `GET /signin?return=/proposals/{id}` starts the authorization code flow with
   PKCE (S256), a `state`, a `nonce`, and the RFC 8707 `resource`. The pending
   sign-in lives on the server; the browser holds only a random identifier in a
   `SameSite=Lax` cookie.
2. `GET /signin/callback` checks the `state` against that cookie and the RFC
   9207 `iss` parameter (required when the provider advertises it), then
   redeems the code with `private_key_jwt` client authentication through
   `registry-platform-httputil`. It verifies the ID token's signature, issuer,
   audience, expiry, and `nonce` against the provider's JWKS.
3. It opens a session keyed by a random identifier in a `SameSite=Strict`
   cookie. Because a Strict cookie is not sent on the cross-site redirect back
   from the provider, the callback answers with a short page that continues to
   the review page from the page's own origin.

One person holds at most three sessions at once, enough for a phone, a
computer, and a spare. Signing in a fourth time ends that person's oldest
session, and its cookie then leads back to sign-in.

A session ends at `maximumLifetimeSeconds` or when the access token expires,
whichever comes first; a token that states no expiry opens no session. When
the registry stops accepting the token, the session ends and the person is sent
to sign in again. A page load without a live session redirects to sign-in. A
submit without one answers a page with a sign-in link instead, and a sign-out
answers the signed-out page: the content security policy's
`form-action 'self'` also covers the redirects a form submission follows, and
sign-in continues on the provider's origin.

## Review and submit

`GET /proposals/{id}` reads the draft, then reads the record its `targetInput`
names, both under the person's token. A draft naming a record this
person may not currently read renders the same neutral not-found page as a missing draft,
with no form. When both reads succeed, the page shows the current values next to
the proposed ones, labelled from caller-filtered registry metadata. Proposal inputs are shown only
when the registry explicitly projects them through `readableInputs`. Get and
List are separate grants, so opening a review never requires collection authority.

The submit form appears only when the registry offers a promoted `submit` link on the
draft. The page prepares and remembers the exact submit attempt, the target record revision it
showed, and a fresh idempotency key as a view bound to the session and the
request; the form carries only the view's random identifier. The action's
`If-Match` binds the draft, and the remembered revision binds the target.
`POST /proposals/{id}/submit` checks the CSRF token, repeats both reads, and
only then revalidates and executes the original attempt under its original key. A crafted form cannot
skip the target read, a replayed submit returns the first receipt while the
target is unchanged, and a stale view renders the current state with a notice
and status 409 instead of submitting. A view is stale when it is unknown, when
the target's revision has changed since it was rendered, or when the registry
refuses the draft's precondition. A retry after the registry's receipt horizon
finds its key still spent and the first receipt gone, so the page answers
`request-conflict` (409) rather than saying nothing changed.

## Security model

- The browser never holds a token. Cookies are `HttpOnly`, `Path=/`, and in
  production `Secure` with the `__Host-` prefix.
- Every response carries a deny-by-default content security policy that allows
  only the page's own stylesheet and form targets. Every response except the
  stylesheet carries `Cache-Control: no-store`.
- Form bodies are bounded, single-valued, and closed to the `csrf` and `view`
  fields. CSRF tokens are compared in constant time.
- The page reads neither peer addresses nor forwarded headers, so it cannot
  tell one browser from another before sign-in, and behind a reverse proxy
  every browser would share one address anyway. It keeps two limits of its
  own:
  - `rateLimits.perCitizen` applies to every request that presents a session,
    keyed by the signed-in person, so one person's sessions share it and
    never slow anyone else.
  - `rateLimits.globalSignIn` is one limit shared by everyone on `/signin` and
    `/signin/callback`. It bounds the sign-in work the page does, and a flood
    of sign-in starts can use it up for everyone until it refills. A callback
    it refuses still ends that sign-in, its cookie and its pending entry
    together, so the person opens their link again to sign in.
- Per-client limiting belongs at the edge proxy, and operators must configure
  it there: the page's global sign-in limit is a ceiling, not a defense for
  any one person.
- Every started sign-in waits in memory until its callback or
  `signInLifetimeSeconds`. `check` and startup refuse a
  `maximumPendingSignIns` smaller than the sign-ins `globalSignIn` admits in
  that lifetime (its burst plus its rate over the lifetime), so the limit, not
  a full store, is what refuses a sign-in. A full store would still answer a `sign-ins-exhausted` page.
- Every session is held in memory, at most `maximumSessions` of them. One
  person holds at most three: a sign-in past that share ends their oldest
  session before the store's bound is checked, so signing in again and again
  cannot fill the store: one person takes at most three of the
  `maximumSessions` slots. A full store answers a `sessions-exhausted` page.
- The `registry-confirmation-audit/v1` stream records a `confirmation` event
  in a `request` before each admitted sign-in, read,
  submit, and sign-out and a correlated `response` with its outcome. An
  interrupted or uncertain operation records `unfinished`. When an audited
  request carries one valid W3C version 00 `traceparent` header, both its `request` and
  `response` entries (including `refused` and `unfinished`) record that
  trace identifier as optional `record.traceId`. Absent, duplicate or malformed
  headers omit it. Pair entries by [local correlation](https://docs.registrystack.org/configure/citizen-chat-assistant/#trace-ids-in-the-audit-journal).
  The page generates no fallback trace, never persists
  span identifiers or raw trace headers, and never reflects `traceparent` or
  `tracestate`. It names people
  and the client only by keyed pseudonyms and never holds a token, cookie,
  CSRF value, record value, or network address. When the stream cannot accept
  a request entry, the page refuses the operation. When it cannot accept a
  response entry, the page withholds a read, answers a committed submit as
  `registry-unavailable` so a retry shows its stored result, and still signs
  out a person whose session it has already removed; the unanswered request
  then records `unfinished`.
- Neither the operational log nor the journal carries a token, code, state,
  nonce, cookie, or subject identifier.

## Tests

`cargo test -p registry-confirmation` runs the page against a mock registry and
the platform test authorization server, and runs the built binary to check
its offline `check`, its startup refusals, its shutdown on SIGINT and SIGTERM, and that a
full journey leaves no credential in its log or journal.

The protocol suite exercises native Proposal metadata and promoted links,
current human Record disclosure, browser sessions, CSRF, source ownership,
exact submit replay and receipt expiry against loopback substitutes. The engine's
native PostgreSQL suite owns database authorization and transaction proof.

The page depends on the engine only through `registry-breg-client`.
`products/breg/scripts/check-service-dependencies.sh` checks that boundary.

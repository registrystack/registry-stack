# Business registration on the Compose reference host

Run the business-registration preview's compiled function and static page with
Registry Session, Envoy, ThunderID, BReg and PostgreSQL. The Node host serves
every function the preview bundle's manifest names, through the
`defineFunction` binding each compiled function exports, as `rstack dev`
serves it. The application opens
at `https://127.0.0.1:8443/apply/`. Use a disposable project and synthetic
registrars. The example uses production posture and loopback host bindings.
Product, Session and database connections use verified TLS. Two issuer hops on
internal Docker networks are plain HTTP, as described in
[Plain HTTP issuer hops](#plain-http-issuer-hops).

The browser receives an opaque Session cookie. On a function call, the
gateway asks Session to check the cookie and forwards
`/api/functions/register-business` with its original path. Session gives the
call an opaque pass and call headers. The gateway removes the Session cookie
and any incoming Authorization header before sending the request to the host.

The binding gives the function a product client. The client presents the
pass at the gateway's functions door when it calls BReg. Session checks the
pass against the function's declaration and supplies the registrar's access
token to BReg. The binding keeps the pass out of the handler's request.
`register-business` calls the existing Action through that client. The
Action declares two registration fields and its plan writes the registering
office, `central`. BReg verifies the registrar's `registry_office` claim
and applies its own access profile, issuer and scope rules.

The browser receives the function's status, body and response headers.
A function can set its own cookies. The gateway filters Session's own
cookies both ways. Function code runs in the host process, so serve reviewed
code. The Node host has read-only bundle files and an outbound relay to the
gateway's functions door. Each binding gets that door's address and the
secrets the function declared.

The host checks the manifest's shape before it imports
anything: a manifest of at most 1 MiB, distinct function names of 1 to 64 lowercase letters, digits, `-` or
`_`, starting with a letter, exactly the page, machine and webhook functions
the preview selects, a relative `staticOutput` with no empty, `.` or `..`
segment, the preview's HTML page in it, only directories and regular files,
and every named module present and covered by the bundle digest. It loads each
module under its own file URL in the bundle, as `rstack dev` does, from the
bytes it hashed. The URL carries a query unique to each function at each host
start, so a module the process imported before from the same file never stands
in for those bytes, and no function derives another's entry URL from its own. A function's build bundles everything but Node's builtins into it, so
the host refuses any other import from a function, a `data:` module or a native
addon included, before Node resolves it. Whatever module asks, the host refuses
a request that names a bundle file or resolves to one, in any spelling Node reads
as the same file URL, compared after links and letter case, and it imports a
function's entry only for itself. The digest
therefore covers the source bytes the host imports. That is all the load hook
guarantees: it is not a sandbox. A function holds Node's builtins, so reviewed
code can still read a file, or build source, and run it by its own means. The
host applies the manifest's `bodyBytes` while reading the request and refuses
a larger body with 413 `function.body-too-large`. The binding receives the
function's `bodyBytes`, `timeoutSeconds` and, when declared, `stream` limits.
The host also applies the manifest's per-caller and total concurrency
limits for each function.
An excess call receives the binding's 503 `function.not-started` with
`Retry-After: 1`. The host holds the slot until the answer finishes or the
caller disconnects.

Both this host and `rstack dev` forward `Accept-Encoding` unchanged. For
statuses below 400 they pass on chunks as the function produces them, with
no size cap, even when `Content-Length` exceeds `bodyBytes`. They preserve
the body's bytes and `Content-Encoding`, even for an unknown coding. The
reference host lets other calls run even during a stream of empty or
one-byte chunks.

For a response with status 400 or above, even a streaming function must
return the whole error body within `timeoutSeconds`. The binding reads it
before sending it and counts bytes as the function produced them. If the
declared or actual size exceeds `bodyBytes`, or the read fails or misses
the deadline, the caller gets 503 `function.busy` with `outcomeUnknown: true`.
The same applies if write activity changes during the read or a 429 response
has an unknown outcome.

The reference host inspects only unencoded 500 `application/problem+json`
answers (no coding or only `identity`). For `function.failed` it scrubs
`detail`, `message` and `stack` and drops `Content-Length` if the body changes.
If the problem exceeds `bodyBytes` at this check, the host returns its own
500 `function.failed` with `outcomeUnknown: true`. Encoded errors pass
through without inspection.

Without `limits.stream` in `service.yaml`, `limits.timeoutSeconds` (10 seconds
by default) covers the upload and the whole answer, even if the handler
returns a stream.

With `limits.stream`, `timeoutSeconds` covers the upload and the wait for
the first non-empty chunk or an empty answer. Each non-empty chunk restarts
the idle timer (`idleSeconds`, 30 seconds by default). The whole answer must
finish within `maximumSeconds` (60 seconds by default). This limit must be
at least `timeoutSeconds` and at most 900 seconds, or 60 for public functions.
Both the first-byte and total limits run from admission. The gateway waits
two extra seconds for the host to enforce each answer deadline, even for
plain answers. This gives no extra time for uploads or product calls.

By default the pass for product calls expires at `timeoutSeconds`, even if
the answer continues. Set `limits.stream.productCalls: true` only if the
function needs to call its declared products later, up to `maximumSeconds`.
Signing out revokes the pass immediately. An answer in progress can continue
until `maximumSeconds`.

If the handler misses its deadline or a declared stream starts too late,
a page gets 504 `function.timeout` with the call ID. A machine
caller gets 503 `function.timeout` with `Retry-After: 1`.
Once bytes have gone out, a timeout or stream failure aborts the transfer.
The status already sent stands, even a 200. Treat an
incomplete answer as an unknown outcome and keep the same idempotency key
if the call could have made a change.

A webhook delivery is a service call too. If its function misses the
deadline before the first byte, the provider gets 503 `function.timeout`
with `Retry-After: 1`, the signal a provider needs to send the delivery
again. A redelivery keeps its `webhook-id`, so the function sees the same
`ctx.webhook.eventId` and call key and can recognise work it already did.
A stream that stops after its first byte is different: the provider has
already received the status, often 200, and then sees the body end early.
It gets no `Retry-After`, so treat a cut answer as an unknown outcome.

To read how a call ended, look at two places. The function host logs one
line per call, such as `{"function":"receive","caller":"webhook","status":503}`.
Session's audit journal under `session/audit/` holds one `function-end`
entry per page, machine or webhook call. It names the `door`
(`cookie`, `machine` or `webhook`), the `callerKind`, the product calls the
pass made (`swaps`), and `ended`, how Session learned the call was over:

- `released`: the host reported the end in time. The entry also carries
  the `status` the function answered and `answerEnded` (`completed`,
  `timeout`, `idle`, `max`, `caller-gone` or `failed`).
- `deadline`: no report reached Session by the call's deadline. Session
  does not know how the answer ended. The host can still report late.
  Session accepts that report but records none of it, so the entry has no
  `status` or `answerEnded`. Check the host's log line for the status.
- `session-ended` or `stopped`: the person signed out, or Session stopped,
  while the call was running.

Session checks the client's OAuth token at the public machine route.
It admits the exact function and caller configured in its runtime file,
gives the call a fresh
ID and deadline, and forwards it through the same private function listener
that serves page calls. The client's bearer and browser cookies stay
outside the function host.

Public calls produce no log line on the function host.
For each page, machine or webhook call, the host logs one line naming
the function, the caller kind and the HTTP status, for example
`{"function":"register-business","caller":"page","status":200}`. A path that
names no function in the bundle logs `"function":null`. The line carries no
submitted value, Record value, header or token. The logged status alone
cannot tell you whether the transfer finished.

The [parity test](tests/function-parity.test.mjs) covers these differences
from `rstack dev`:

- The page listener runs a machine-only function when a call for it
  reaches the listener, because Session's check decides which functions a page
  may call. The `rstack dev` function host answers 404 to its gateway for one.
- The page listener has no bearer check. A call without the platform's call
  headers reaches the function's binding, which answers 500
  `function.failed`. The `rstack dev` function host answers 401 to a call
  without its key.
- If the handler throws before answering, both return 500 `function.failed`
  with the call ID. Only `rstack dev` exposes the error and stack.
- A webhook handler here sees its function's own path, `/api/functions/NAME`,
  because the edge rewrites the webhook route. Under `rstack dev` it sees
  `/api/webhooks/functions/NAME`.
- For a delivery that is both over 1 MiB and not a POST, the edge answers
  413 `function.body-too-large` before Session reads it, while `rstack dev`
  and Session's own check answer 405 first.

For the test's slow page handler, both hosts return 504 `function.timeout`
with `outcomeUnknown: false` because the binding knows no write occurred.
The test also checks that both hosts agree on methods, request and answer
headers, function cookies, redirects with their `Location` and body, empty
answers, queries including a bare `?`, and 413 `function.body-too-large`.
It compares raw encoded bytes and outcome headers, checks that chunks arrive
before the answer ends and verifies that a disconnect aborts `ctx.signal`,
cancels the stream and frees the slot. For webhooks it checks that both
hosts hand the handler the same caller, `ctx.webhook`, body and provider
headers, and answer a missed deadline with 503 and `Retry-After: 1`. With
`REGISTRY_STORE_TEST_DATABASE_URL` set to a disposable database, it runs one
store function on the `rstack dev` memory store and on this host's
PostgreSQL store and compares the values, versions and conflicting updates.

## Streamed answers behind an ingress

Configure the ingress and every proxy in front of the gateway for the
function paths they serve (`/api/functions/` and, for machine callers,
`/api/machine/functions/`).

1. Turn off response buffering so callers receive chunks as the host sends them.
2. Set the read timeout above the largest `idleSeconds` in the service.
   If any `timeoutSeconds` is longer, set it above that too.
3. Set any total response timeout to at least the largest `maximumSeconds`.
   For functions without `limits.stream`, allow the full `timeoutSeconds`.

The plain function in [session.yaml](session.yaml) has a 10-second limit.
For a service that also uses the default 30-second idle and 60-second total
stream limits, this [Helm chart](../../helm/registry-stack/README.md#streamed-answers-behind-an-ingress)
example sets `session.ingress.annotations` for ingress-nginx. Use your
proxy's equivalent settings for Compose. Check the total timeout separately.

```yaml
session:
  ingress:
    annotations:
      nginx.ingress.kubernetes.io/proxy-buffering: "off"
      nginx.ingress.kubernetes.io/proxy-read-timeout: "65"
      nginx.ingress.kubernetes.io/proxy-send-timeout: "65"
```

## Plain HTTP issuer hops

The edge terminates issuer TLS at `127.0.0.1:9443`. Behind it, two hops carry
issuer traffic as plain HTTP:

- The edge sends issuer requests to `identity-gateway:8080` on the
  `issuer-front` network.
- The identity gateway sends them to ThunderID on port 8090 on the
  `identity-backend` network. ThunderID also listens on the
  `identity-database` network, which it shares with PostgreSQL.

These hops carry registrar passwords from the sign-in form, the Session client
secret, authorization codes, and access, ID and refresh tokens. The reference
accepts them because each network is internal, has only those members, and
every container drops all capabilities. The generated front gateway addresses
ThunderID by its service name, `thunderid:8090`, so the gateway cannot share
ThunderID's network namespace without putting plain ThunderID on the edge's
network. Treat any process that can join these networks as able to read issuer
traffic. A deployment across hosts needs TLS on both hops.

The function host runs in a network namespace held by the
`function-relay` Envoy. Its isolated Docker bridge joins it to the HTTP
egress proxy. The gateway reaches the
function listener directly at the host-owned `/run/registry/functions/host.sock`. The host's relay
forwards `127.0.0.1:8130` to the gateway's internal functions door at
`/run/registry/doors/functions/functions.sock`. The gateway checks each product call
with Session on `127.0.0.1:8124` before forwarding it. Product sockets live in
a separate directory mounted by the edge and the products' relay.

### HTTP and HTTPS egress

The isolated bridge has no default route, and only the proxy joins the
outbound network. Use Docker Engine with support for the isolated bridge
gateway mode. The recipe reserves the bridge subnet `172.30.51.0/28`.

The host image configures Node and its HTTP clients at startup from
`REGISTRY_FUNCTIONS_EGRESS_PROXY`, which Compose defaults to
`http://egress:3128`. The functions door at `127.0.0.1:8130` and each mapped
connection relay `host:port` bypass the proxy automatically, while inherited
`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `http_proxy`, `https_proxy` and
`no_proxy` values are discarded. Use a DNS name or an IPv4 address for the
products door (PF-8).
Each `NO_PROXY` entry also matches names beneath that name for `fetch`, which only
the deployment's own DNS answers. Plain proxy requests must use HTTP on port 80. HTTPS uses CONNECT on
port 443 and retains the client's certificate checks. The proxy denies Squid
cache manager requests. Neither listener is published on the host.
The egress proxy is the default route for HTTP clients that use Node's global
dispatcher, not a loopback boundary inside the network namespace: function code
can open a direct socket or pass its own dispatcher to any listener in its own
namespace, while the isolated namespace having no other outbound route is the
isolation boundary. Same-pod peer services are outside the reference hosts.
Use a named connection for an approved private service, or a Unix socket for a
same-pod peer.

The proxy checks resolved destinations through its own DNS cache. Its address
policy refuses private, loopback, link-local and metadata addresses. It also
refuses IPv4-compatible IPv6 and the well-known and local-use NAT64 prefixes.
The proxy checks redirected requests again. Its rules do not cover a name
that changes address between requests or traffic other than HTTP on an allowed
port. Block the same address ranges on the proxy's outbound network to
enforce the refusals independently of DNS caching.

For one reviewed private HTTP or HTTPS endpoint, set
`REGISTRY_FUNCTIONS_PRIVATE_DESTINATION` to the endpoint's lowercase DNS name,
private IPv4 address and port, separated by spaces, for example
`reports.example.test 10.10.4.12 443`. The proxy pins the name to the address
and permits that tuple. An empty setting admits zero private endpoints. The
proxy applies its loopback, link-local, metadata and bridge address denials
before the private endpoint exception.

A compromised function can send out what it reads through the proxy.
Review function code and the data its product clients can read before
deploying it. The proxy access log records the HTTP method and decision.
Squid's diagnostic log can include request URLs, including when its strict
Host verification detects a mismatch.

### Named connections

Declare a connection in `service.yaml` and list it under the functions that use
it. The exported bundle's manifest gives the deployment its names and kinds.
Set one mapping for each declared name, including any unused declarations.

Use [connections.yaml](connections.yaml) in `$REFERENCE_CONFIG` to choose
where each connection goes. For a `postgres` connection such as `receipts`,
set `provided: true` alone to have Compose create a database on the recipe's
PostgreSQL server. This choice belongs only in the deployment mapping.
For an external database such as `ledger`, supply `host`, `port`, `database`,
`credentialRef` and, for a private CA, `caBundleRef`. A `tcp` connection such
as `mainframe` takes only `host` and `port`. Use only names your bundle declares.

```yaml
apiVersion: id.registrystack.org/formats/platform/connections/v1alpha1
kind: PlatformConnectionsConfig
connections:
  receipts: { provided: true }
  ledger:
    host: ledger-db.example.test
    port: 5432
    database: ledger
    credentialRef: secret:file/ledger-db
    caBundleRef: secret:file/ledger-ca.pem # optional, omit to use the host image's public roots
  mainframe:
    host: 10.20.0.7
    port: 3270
```

For `secret:file/ledger-db`, create an owner-only file named `ledger-db`
in `$REFERENCE_CONFIG/connection-credentials`. Give it the JSON fields `user` and
`password`. Set its owner to the UID that runs the function host. The recipe
mounts it read-only as `/run/secrets/functions/connection-ledger` in the
function host.

When you set `caBundleRef: secret:file/ledger-ca.pem`, place the PEM bundle
(`CERTIFICATE` blocks only, no private key, up to 256 KiB) in the same
`--credential-directory`, readable by the host UID. The renderer mounts it
read-only as `/run/secrets/functions/connection-ledger-ca.pem` and writes
`caBundleFile` into `/run/connections/functions/ledger.json`. Omit
`caBundleRef` to trust the host image's public CA roots. `render-connections.py`
refuses `caBundleRef` on a `tcp` connection
(`connections.<name>.caBundleRef: for postgres connections only.`), non-file or
malformed references, and any unknown key (including TLS-bypass settings).

The renderer writes what the host reads as
`/run/connections/functions/<name>.json` to its own file in
`$REFERENCE_CONFIG/connection-mappings`, and the overlay mounts that file.
Compose cannot copy inline content into the read-only function host. Each
file name carries the SHA-256 of the content, so a later render adds a file
and never rewrites one that a running instance mounts. The files hold no
credentials. Keep the directory with the configuration, and delete a file only
when no overlay you might deploy names it. The renderer creates the directory
0700 and refuses one that is a link, that you do not own, or that its group or
others can write. When `REFERENCE_CONFIG` is not exported, the renderer uses
the parent of `--credential-directory` only if you own it and only you can
write to it, as with the 0700 directories in
[the ownership table](#set-ownership-and-modes). Otherwise, or to
choose another place, pass `--mapping-directory` with an absolute path outside
the credential directory.

#### Provided PostgreSQL databases

Finish the mapping **before** running `tests/prepare-inputs.mjs` in
[manual setup](#prepare-the-breg-deployment-inputs-manually). If any connection
is provided, the generator creates one private directory (0700) and one file
(0600), `$REFERENCE_CONFIG/connections-admin/admin-database-url`. It holds a
separate copy of the PostgreSQL administrator URL used for BReg. A service
that declares a store gets the same file even without connections, because
the store is always a provided database. The generator reads that declaration
from the exported bundle's `manifest.json`. The
administrator needs `CREATEROLE` and `CREATEDB`. Run the generator and renderer
as the owner of the inputs (`REFERENCE_UID` and `REFERENCE_GID`, both 1000 by
default). Keep the dedicated file in place for subsequent deployments.

`render-connections.py` creates one file per provided connection at
`$REFERENCE_CONFIG/connection-credentials/connection-<name>`, creating the
directory if needed (0700). Each file (0600) holds the derived role name and
a password generated from 32 random bytes. A declared store gets the same kind
of file, named `service-store`. The renderer reuses existing files
and refuses symbolic links or files with group or other permissions.

On each deployment, one `connections-provision` service runs on the database
network once `postgres` is healthy. It mounts the executable
`$REFERENCE_ARTIFACTS/bregctl` at `/opt/native/bregctl` and runs its
`rstack-dev hosted-service-provision` command with the exported
`manifest.json`. Only the provisioner mounts the dedicated administrator
file. Both the provisioner and `application`
mount the generated credentials and `trust/postgres-ca.pem`. Only
`application` mounts external connection credentials. All these inputs
are mounted read-only.

Each provided connection, and the store, gets one database and one login role. The provisioner
derives their names from the service ID and connection name and creates only
what is missing. On each run it sets each role's password from its file and
checks the login over verified TLS. The administrator owns the database.
The function role starts with a limit of 20 connections, no superuser
privileges, `CONNECT` on its database and
`USAGE, CREATE` on its `public` schema. It cannot create databases, schemas
or roles, or grant access to its database.

The first two TCP rules in [pg_hba.conf](pg_hba.conf) precede the general
TLS rules.

```text
hostssl /^db_  /^rw_  all  scram-sha-256
hostssl all    /^rw_  all  reject
```

Function roles (`rw_`) can authenticate over TLS with SCRAM only to function
databases (`db_`). The provisioner revokes public access and grants `CONNECT`
only to the matching role. The connection relays and `application` wait for
the provisioner to exit successfully. The host then runs declared migrations
as each connection's role through its relay before accepting calls.

The host opens the store before it serves: it creates the store's layout and
removes expired entries within 30 seconds, or stops. When serving, store waits
follow the function deadline, phase by phase: waiting for a pooled connection
or opening a new one (at most 30 seconds), then running the statement, each
gets the shortest `timeoutSeconds` among the functions that list a store
collection, counted from that phase's start. One store operation can therefore
take up to two deadlines. When a wait runs out, the function sees
`store.unavailable`.

#### Recover a missing administrator file

If you added a provided mapping or a store after generation, Compose cannot
mount the missing administrator file. For a store, the renderer refuses to
render until the file exists. As the same input owner, copy the existing BReg
administrator input without printing it or regenerating the instance's secrets.

```bash
install -d -m 0700 "$REFERENCE_CONFIG/connections-admin"
install -m 0600 "$REFERENCE_CONFIG/breg/admin/secrets/admin-database-url" "$REFERENCE_CONFIG/connections-admin/admin-database-url"
```

Check and render the mapping again. If the final Compose `up` failed during
[startup](#start-with-empty-state), retry just that command.

#### Rotate a provided PostgreSQL password

To rotate `receipts` in the example above, run as the input owner with
the same bundle, mapping and `compose` array as in
[manual setup](#test-and-package-the-breg-project). Delete only
`connection-receipts`. Rendering creates a fresh password for the same
role. PostgreSQL keeps the role, the database and its data.

```bash
(
  set -euo pipefail
  rm -- "${REFERENCE_CONFIG:?}/connection-credentials/connection-receipts"
  python3 "$RECIPE/render-connections.py" \
    --manifest "$REGISTRY_FUNCTIONS_BUNDLE/manifest.json" \
    --mapping "$REFERENCE_CONFIG/connections.yaml" \
    --credential-directory "$REFERENCE_CONFIG/connection-credentials" \
    > "$REFERENCE_CONFIG/connections.compose.json"
  "${compose[@]}" up -d
  "${compose[@]}" up -d --force-recreate application
)
```

The first `up` runs `connections-provision`, which sets the role's password.
The host reads credentials only at startup. New connections from the old host
can fail from the moment PostgreSQL accepts the new password until the
recreated `application` starts with it.

If a command fails, fix the reported problem and resume at that command.
If rendering failed, rerun the renderer before either Compose command to
finish writing the overlay. If the first `up` failed, retry it with the
same generated file before recreating `application`. If only recreation
failed, retry just the last `up`.

For backups, keep the generated files with the configuration. See
[Back up and restore the instance](#back-up-and-restore-the-instance).

#### Remove, rename or switch a provided connection

Suppose `register-business` previously used `ledger: { provided: true }`.
In the mapping above, `ledger` now uses an existing external database and
`receipts` is provided. Switching to that external database leaves the old
database, its data and its login role in place.

Removing the connection has the same effect. Remove its declaration and
function references from `service.yaml` and its mapping from `connections.yaml`
together. Renaming a provided connection triggers the same warnings for the
old name. The new name gets an empty database before startup migrations.
Compose does not move data automatically. If you need the old rows at the new
destination, transfer and verify them before switching traffic.

If the change was accidental, keep the generated credential and restore the
original declaration, function references and provided mapping.

`render-connections.py` warns on every render while it finds the generated
credential file and no mapping uses it. This includes the render after you
remove the last provided mapping, when Compose runs no provisioner.

```text
render-connections: warning: connection ledger is no longer provided. Its database db_register_business_ledger_4f7fb122dfd15006 and role rw_register_business_ledger_4f7fb122dfd15006 are kept in PostgreSQL. Nothing was dropped. Back up or drop the database yourself, then delete connection-ledger from the credential directory to stop this warning.
```

The renderer derives the names from the file without checking PostgreSQL.
If the change was intentional, back up the old database and its credential.
The [instance backup](#back-up-and-restore-the-instance) covers both. To stop
this warning, remove only the unused `connection-ledger` file from
`$REFERENCE_CONFIG/connection-credentials`. Keep `ledger-db` and
`connection-receipts` for the current mappings.

While another mapping such as `receipts` is provided, `connections-provision`
checks PostgreSQL. It warns on every run that finds a marked database for a
connection that is no longer provided.

```text
warning: connection ledger is no longer provided. Its database "db_register_business_ledger_4f7fb122dfd15006" and role "rw_register_business_ledger_4f7fb122dfd15006" are kept. Nothing was dropped. Back up or drop the database yourself when you no longer need it. (platform.provision.database-retained)
```

Deleting the file does not stop this warning or revoke the login. The warning
stops when you provide `ledger` again or retire its database. Verify the backup
and confirm that nobody still needs the data before asking your database
administrator to retire the old database.

#### Connection relays and TLS

The manual setup checks the mapping and file reference syntax offline with
`rstack service check-connections`. The renderer checks every mapping against
the exact manifest from your exported bundle.
Compose starts one relay for each mapping and one for a declared store. The
isolated bridge has room for 11 relays in all. For external destinations, the renderer resolves DNS
names on the deployment machine and pins an address for the relay. It copies
the mapping's original `host` (DNS name or IP address) into
`/run/connections/functions/<name>.json` as
`serverName` for `postgres` mappings. Render again if the resolved address
changes. For a provided database, the relay resolves `postgres` on the database
network and forwards to port 5432. The host verifies `postgres` as the
`serverName` using the recipe's PostgreSQL CA. The relay forwards TCP only.
It holds no credentials or CA bundles and neither terminates nor verifies TLS.

The host separates function calls from its startup migration runner:

- **Function calls (`ctx.connections`):** For a `postgres` connection, the
  `defineFunction` binding exposes one frozen `PostgresConnection` object in
  both `rstack dev` and deployment, with no `kind`, `caBundleFile` path, or
  migration metadata. Supply your own driver and pass the connection object as
  its only argument. Use `new pg.Pool(ctx.connections.ledger)` with `pg` or
  `postgres(ctx.connections.ledger)` with `postgres.js`. Its `host` and `port`
  dial the deployment's TCP relay, while `ssl` verifies the certificate
  against the database's `serverName`. Provided databases use the recipe's CA.
  External databases use `caBundleRef` or the driver's default trust roots.

  When dialing a relay by DNS name, `node-postgres` (`pg`) sends the relay name
  in the TLS handshake, while certificate verification still checks the mapped
  database identity. Use `postgres.js` if routing depends on the database name.
  Do not log connection objects or passwords. The host and binding scrub known
  passwords from logs and diagnostics, while function code can still send
  values it holds.

  For a `tcp` connection, `ctx.connections` exposes a frozen `{ host, port }`
  object only, and author code manages TLS. The host exempts each mapped relay
  `host:port` from the egress proxy automatically, so `fetch` and `node:http`
  calls over a `tcp` connection reach the approved relay directly. Functions in
  a service share a process and network, and each function's declared list
  controls which connections appear on its `ctx.connections`.
- **Host startup migrations:** For declared `postgres` connections with
  `migrations`, the host connects through the relay before serving and verifies
  the upstream certificate against `serverName` and the optional staged CA
  bundle (or public roots), as detailed below.

#### Startup migrations for mapped PostgreSQL connections

When a `postgres` connection declares `migrations` in `service.yaml`,
`rstack dev export-preview` copies the numbered SQL files
(`^[0-9]{4}_[a-z0-9_-]+\.sql$`, ascending numeric order, no duplicate numbers)
into `migrations/<name>/` and covers their raw bytes in the bundle digest. Both
the Compose recipe and the Helm chart run the same host image, so the startup
rules below apply on both.

At startup, before opening its function and page listeners, the host checks
every declared `postgres` connection in ascending connection-name order,
including unused declarations:

- **No `migrations` key:** Does not connect, takes no lock, leaves any existing
  schema and ledger untouched, and logs
  `Connection <name>: no migrations declared.`
- **With `migrations` key:** Connects as the mapped role through the TCP relay
  and verifies the upstream certificate end to end against `serverName` (IP SAN
  for an IP address, DNS name and SNI for a DNS name), trusting the optional
  staged CA bundle or the host image's public roots. Certificate verification is
  never optional: no mapping key, flag, or environment variable turns it off.
- **Lock and ledger check before migration SQL:** Acquires a database-scoped
  PostgreSQL session advisory lock (waiting up to 60 s under `lock_timeout`),
  then checks `to_regclass('public.registry_migrations')`. If the table exists,
  the host verifies every recorded row against the bundle's exact filenames and
  raw-byte SHA-256 digests before running any migration SQL. The lowest version
  with a problem decides the refusal code, and nothing is applied if any check
  fails.
- **One transaction per file:** Unapplied files numbered above the highest
  applied version run in ascending order, each in its own transaction (`BEGIN`,
  creating `public.registry_migrations` inside the first applied file's
  transaction when absent, file SQL, ledger insert, `COMMIT`). Because each file
  commits independently, if a later SQL file fails, its transaction rolls back
  and subsequent files do not run, while earlier files committed during the same
  startup persist in the database and ledger. An empty declared folder with no
  ledger table writes nothing and starts. On success, the host logs
  `Connection <name>: migrations at version <NNNN>, <count> applied now.` (or
  `version none` when empty).
- **No transaction control in a file:** The host opens and commits each file's
  transaction, so a file must not contain `BEGIN`, `START TRANSACTION`,
  `COMMIT`, `END`, `ROLLBACK`, `ABORT`, `SAVEPOINT`, `RELEASE`,
  `PREPARE TRANSACTION`, `COMMIT PREPARED` or `ROLLBACK PREPARED` as a
  statement. A file's own `COMMIT` would keep the statements before it even
  when a later statement fails. Before running any unapplied file, the host
  checks them all and refuses with `migrations.failed`, naming the file and
  the statement. The words are fine inside comments, quoted strings, quoted
  identifiers, dollar-quoted function bodies and `BEGIN ATOMIC` bodies. The
  host does not check files already applied, but `rstack dev` refuses such a
  file whenever it builds the preview, applied or not, so you meet the rule
  locally first. A file an earlier release applied with its own transaction
  statements needs the
  [ledger recovery](#recover-an-applied-file-the-preview-build-refuses).

Migrations run only at host startup, never while serving. To apply new files or
recover after a fix, export a new bundle (or update the mapping or CA) and
restart or redeploy the host. The platform never drops tables or ledger rows and
supports no down migrations or checksum overrides. The one manual ledger edit it
supports is the recovery below.

If startup fails, the host writes one error line to stderr and exits non-zero
without opening its listeners:

- **`migrations.changed`:** An applied file's raw bytes or filename differ from
  `public.registry_migrations`. Restore the exact applied bytes and filename
  from version control (the hash covers raw bytes, so CRLF/LF rewrites count as
  a change: add `*.sql -text` in `.gitattributes`), put new changes in a file
  numbered above the highest applied version, re-export, and restart. If the
  preview build refuses the applied file, follow the
  [ledger recovery](#recover-an-applied-file-the-preview-build-refuses).
- **`migrations.missing`:** A recorded version is absent from the bundle
  (including an empty declared folder over an existing ledger). Restore the
  exact applied file, re-export, and restart. To stop platform migrations
  intentionally without dropping anything, remove `migrations` from
  `service.yaml`, re-export, and redeploy.
- **`migrations.out-of-order`:** An unapplied file has a version below the
  highest applied version. Renumber it above the highest applied version, test
  the new order against a copy of the database, re-export, and restart.
- **`migrations.locked`:** Another host or session held the advisory lock for
  more than 60 s. Confirm no other migration run is stuck, then restart to
  retry.
- **`migrations.failed`** Use the message to identify the failed step.
  Never edit applied files.
  - If the host could not connect, check the database login credentials.
    For an invalid entry in `public.registry_migrations`, ask the database
    administrator to investigate the ledger. Both failures stop this
    connection before any file runs. Restart after correcting the cause.
  - Invalid UTF-8 or a NUL byte stops the named file before its transaction.
    A SQL error rolls back that file. Later files do not run.
    Fix only the unapplied file, re-export, and restart.
  - A message that a file `contains COMMIT` (or another transaction control
    statement) means no unapplied file ran. Remove the statement, re-export,
    and restart.
  - Cleanup can fail after commit. Check the reported cleanup step and the
    ledger, then restart. Committed files stay applied and the host verifies
    and skips them.
- **`migrations.untrusted-certificate`:** The database certificate did not
  match the mapped `host` or did not chain to a trusted CA. The shared host
  names both the Compose and chart CA bundle keys without repeating configured
  hosts, paths, or certificate values. For a connection named `ledger`, startup
  writes one of:
  - Without a configured CA bundle (`caBundleFile` absent):
    `Connection ledger: the database certificate is not valid for the mapped host or not issued by a trusted authority. Set the connection's CA bundle to the database's CA (connections.ledger.caBundleRef with Compose, functions.connections.ledger.caBundleKey in the chart), or fix the certificate. (migrations.untrusted-certificate)`
  - With a configured CA bundle (`caBundleFile` present):
    `Connection ledger: the database certificate is not valid for the mapped host or not issued by the configured CA bundle. Check that the bundle (connections.ledger.caBundleRef with Compose, functions.connections.ledger.caBundleKey in the chart) holds the database's CA and that the certificate names the mapped host. (migrations.untrusted-certificate)`
  For a provided Compose database, check `trust/postgres-ca.pem` and the
  certificate's DNS name `postgres`. Keep `provided: true` alone. For an
  external database, set or update `connections.<name>.caBundleRef` on Compose or
  `functions.connections.<name>.caBundleKey` on the Helm chart (or fix the
  database certificate) and restart.
- **`migrations.unreachable`:** The host could not reach the database through
  its relay. Verify the relay and database are running, then restart.
- **Invalid CA bundle file (`Connection <name> is missing a valid CA bundle
  file.`):** Checked when loading mapped `postgres` connections with
  `caBundleFile`. Ensure the staged PEM file exists, is readable by the host
  UID, is at most 256 KiB, and contains only PEM `CERTIFICATE` blocks with no
  private key, then restart.

#### Recover an applied file the preview build refuses

The preview build refuses a migration file that holds transaction control
statements or is larger than 1 MiB, whether or not a database has applied it.
The host refuses an applied file whose bytes changed. A service that applied
such a file under an earlier release, such as a `0001_init.sql` wrapped in
`BEGIN;` and `COMMIT;`, recovers as follows:

1. Remove only the transaction control statements from the file. Change
   nothing else.
2. Export the bundle again.
3. Compute the edited file's digest as the host does: the lowercase hex SHA-256
   of its raw bytes. For a connection named `ledger`, in the exported bundle:

   ```bash
   sha256sum migrations/ledger/0001_init.sql | cut -d ' ' -f 1
   ```

4. Connected to the connection's database as its role or as the administrator,
   record that digest for the file's version, here version 1:

   ```sql
   UPDATE public.registry_migrations SET sha256 = '<new digest>' WHERE version = 1;
   ```

5. Restart the host. It verifies the edited file and applies the files
   numbered above it.

This is safe only when the file's effect is unchanged, which holds when you
removed transaction statements and nothing else. Until the row is updated, the
host refuses the edited file with `migrations.changed`.

An applied file larger than 1 MiB has no supported recovery: splitting it would
make the host run the moved statements again. Keep its content unchanged, and do
not build that service with this release until the limit is resolved; open an
issue.

#### Machine client overlays

The `casework-seed` client stands in for an institution's backend. It fetches
its token from the issuer in a separate network namespace held by the
`backend-relay` Envoy on the internal `issuer` network. This relay reaches
Casework only through its own owner-only sockets. It cannot reach the
function host.

In the reviewed-source overlay, Casework and its relay have their own
network namespace. Casework's loopback relay is the only route from a
product to Session's review socket. BReg and the issuer readiness helper
can reach the Casework API through a different private socket.

Every process in the products' namespace (`upstreams`) can bind or read the
loopback hops that carry reviewers' tokens, and only platform processes and
products run there: the `upstreams` Envoy, `breg`, `issuer-ready` and, with
the Casework overlay, `casework`.

Other reach is wider than the function needs:

- `pg_hba.conf` admits any role over TLS, including the `postgres` superuser,
  from any address on the database network.
- The `ingress` network is not internal, so the Session and gateway namespace
  has outbound internet access.
- The function listener trusts call headers set by the gateway. Its
  owner-only socket is mounted by the gateway and the function relay. A host
  process running as `REFERENCE_UID` with access to the socket can run a
  function directly. Each product call still needs a live pass that Session
  admits at the gateway's functions door.

## Run the browser smoke on a disposable host

Use the automated runner when you want to verify this recipe from a source
checkout. It exports the business preview with the matching client and starts
the host with the exported directory and the digest rstack prints. It runs the
BReg schema test against its own TLS-backed database, and activates the
sealed package in a second database. It generates temporary certificates and
synthetic identities, starts the reference host, checks the browser receipt,
and tears down its uniquely named Compose project and volumes. The fixed
loopback ports require you to run one profile at a time.

Use Node.js 24, Python 3 and the Linux prerequisites below. Run the recipe as a
non-root user with passwordless sudo (`sudo -n true` must succeed). Build from
the repository root on Ubuntu 24.04 to match the native runner image.

```bash
cargo build --locked --release --bins --features registry-breg/runtime \
  -p registry-rstack -p registry-session -p registry-breg -p registry-bregctl \
  -p registry-casework -p registry-caseworkctl
client="$PWD/clients/typescript"
npm --prefix "$client" ci --ignore-scripts --no-audit --no-fund
npm --prefix "$client" run build
node "$client/node_modules/playwright-core/cli.js" install --with-deps chromium

recipe="$PWD/deploy/examples/business-registration"
bash "$recipe/tests/run-reference.sh" casework "$PWD/target/release" \
  "$client/node_modules/playwright-core/index.mjs" \
  "$client/node_modules/yaml/dist/index.js" "$PWD/reference-casework-receipt.json"
```

With `breg` as the first argument, the driver checks the original
two-registrar BReg sign-ins, exact reads, logout, and stale-cookie refusal.
With `casework`, the [Compose overlay](casework/compose.yaml) adds Casework to
the private upstream namespace with its own database roles and package.
The browser checks that a reviewer can read a newly registered business and
the exact seeded review task through one Session sign-in. The reviewer
claims that task, checks its submitted context and records the decision from
the standalone starter journey. The page sends one decision and drains the
empty response without retaining its status or body. Playwright independently
checks the exact POST and its completed HTTP 204.
After reloading the page, the same signed-in reviewer finds the task through
their own decisions. Its retained receipt must match the task readback.
This checks recovery after losing page state. A service restart or a missing
server response requires separate evidence. The browser compares the Session subject
and cookie across those calls, requires Casework to refuse
the reviewer on an administrator route and the BReg-only citizen on a staff
route, and checks browser requests for Authorization headers. A separate
administrator staffs the queue and a machine client seeds the synthetic work.
That same producer reads its result and checks the request, subject,
submission digest, policy and outcome. The browser never gets its credential.

The `casework` run also follows one signed call across three logs. Before
export, the runner adds a test function, `open-business-review`, to its
disposable preview copy. It is a fixture of this recipe, not part of the
shipped bundle: `register-business`, the preview example and the
`declarationDigest` in [session.yaml](session.yaml) stay as they are. The
function reads one business Record as the registrar who called, then opens a
Casework Review request under the service role `intake`, whose only grant is
Casework's `requester` profile. Session returns the call's identifier as the
`registry-call-id` answer header. That value is the `callId` of the call's
`function-admit` and `function-swap` entries in `session/audit/audit.jsonl`,
and the `record.traceId` of entries in `breg/audit/audit.jsonl` and
`casework/audit/audit.jsonl`. Search the three files for it to see everything
the call did. The identifier only joins entries: a call that sends another
call's identifier as `registry-call-id` or `traceparent` still gets a fresh
one, and no entry gains the old one.

The optional local claim proof adds the disposable OIDC provider defined in
`tests/claim-provider.mjs`. Its two synthetic subjects sign in through the
Session callback. ThunderID exchanges their ID tokens for the BReg audience.
The provider binds loopback port 9543 for Chromium and is removed with the
Compose project. The claim fixture uses ThunderID's shipped SQLite databases
because its generated service client ID exceeds the pinned ThunderID PostgreSQL
certificate reference width. BReg uses PostgreSQL. The existing registrar proof
runs in the same deployment.

Use the same local runner arguments with `--claim breg` in place of `breg`.
When testing released executables, set `REFERENCE_CLIENT_ARCHIVE` to the
absolute path of the matching verified TypeScript package tarball. The claim
variant requires the preview with the aligned `register-business-functions-claim-service`
requester. The runner stages the provider, generates distinct exchange and
service signing keys into the Session secret directory, and checks the compiled
function and protected BReg read in Chromium. The disposable steward sign-in
issues and revokes proofs through the project's standard Actions.

With v0.54.0 executables, the claimant sign-in and exchange complete. The claim
browser check stops when the function tries Lookup. Session's service
client-credentials request carries no scope, so BReg refuses the
`business-claim-service` profile, which requires `registry:business:claim`.

The runner writes only the checked receipt to the path you supply. On a
failure it prints the disposable scratch directory for diagnosis. Keep that
directory private because it holds the fixture credentials and TLS keys.

## Run the reviewed-source service

The [reviewed-source overlay](reviewed-source/) runs BReg and Casework with a
review that reads the record live from BReg under the reviewer's BReg
authority. Casework sends its verified Casework bearer to Session's private
review door. The gateway attaches the matching BReg bearer on the request
to BReg. The overlay README explains the private relay and the journey.

## Prepare the BReg deployment inputs manually

Use the automated runner above for the Casework profile. These manual steps
cover BReg.

Use Linux amd64 with Docker Engine, the Compose v2 plugin, `openssl`, `curl`,
`jq`, Python 3, mikefarah `yq` v4 and root access through `sudo` for the ownership step. Exporting the
preview requires Node.js 24 with npm. The two-person browser check needs
Playwright.
Set `RECIPE` to the absolute path of this directory and prepare a fresh private
directory for `REFERENCE_CONFIG`.

This recipe declares the stable `v1` formats, which v0.52.0 and earlier
releases refuse. Use executables and images built from the same source commit
as this recipe, or from the first release that includes it. For v0.52.0, follow
the recipe in that release's tagged source. Stage `breg`, `bregctl` and the standalone
`registry-session` executable from that build or release in
`REFERENCE_ARTIFACTS`. Put the matching `rstack` on your `PATH`. For a
release, verify each against its manifest. The standalone Session executable
generates and checks the Envoy configuration.

Set `REFERENCE_SESSION_DIGEST` to the Session image digest from the same
verified release manifest. To extract the digest, run
`jq -er '.images[] | select(.name == "registry-session") | .digest' < "$RELEASE_MANIFEST"`,
where `RELEASE_MANIFEST` points to the verified release manifest JSON.
Compose requires the digest and uses it to pull the image.

For development with a locally built Session executable, add
`--file "$RECIPE/compose.local.yaml"` after `compose.yaml` in the Compose
command below. For this overlay, set `REFERENCE_SESSION_DIGEST` to
`sha256:` followed by 64 zeros to satisfy interpolation and prevent the base
recipe from pulling a real image if the overlay is omitted.

Set these inputs in your shell and in a Compose environment file. Use absolute
paths. Set `REFERENCE_UID` and `REFERENCE_GID` if the nonroot owner of these
inputs differs from 1000. Every Envoy container, in the recipe and in its
overlays, runs as this same UID and GID. Run one instance per host: the host
ports 8443 and 9443 are fixed.

| Variable | Value |
| --- | --- |
| `REFERENCE_CONFIG` | Private directory with the layout below |
| `REFERENCE_ARTIFACTS` | Directory with the verified executables |
| `REFERENCE_SESSION_DIGEST` | `sha256:` digest of the `registry-session` image in the verified release manifest |
| `REGISTRY_FUNCTIONS_BUNDLE` | Build output of the business-registration preview |
| `REGISTRY_FUNCTIONS_BUNDLE_SHA256` | Bundle digest `rstack dev export-preview` printed for the reviewed export |

Export the preview bundle with `rstack dev export-preview`. Set `PREVIEW` to a
disposable copy of the release source's
`products/platform/examples/service-previews/business-registration` directory.
These steps stage the registrar-only preview for the base Compose recipe.
Place the matching client archive pinned by the
preview's `package-lock.json` there as `registry-preview-client.tgz`. Set
`REGISTRY_FUNCTIONS_BUNDLE` to a path that does not exist yet. The commands set
`RSTACK_BREGCTL_BIN` to `$REFERENCE_ARTIFACTS/bregctl` for running without a
managed rstack installation. The command checks and builds the preview
without starting a service, and refuses an existing output path.

```bash
export RSTACK_BREGCTL_BIN="$REFERENCE_ARTIFACTS/bregctl"
npm --prefix "$PREVIEW" ci
YAML_MODULE="$PREVIEW/node_modules/yaml/dist/index.js"
node "$RECIPE/tests/claim-config.mjs" "$YAML_MODULE" "$PREVIEW"
rstack --format json dev export-preview "$PREVIEW" --output "$REGISTRY_FUNCTIONS_BUNDLE" \
  | tee export.json
REGISTRY_FUNCTIONS_BUNDLE_SHA256=$(jq -er 'select(.status == "exported") | .bundleDigest' export.json)
```

Compose sets `REGISTRY_FUNCTIONS_LISTEN` and
`REGISTRY_FUNCTIONS_PRODUCTS_URL` to the listener and relay addresses and
`REGISTRY_FUNCTIONS_PUBLIC_ORIGIN` to the Session runtime's public origin.
`REGISTRY_FUNCTIONS_SECRETS_DIR` defaults to `/run/secrets/functions`.
`REGISTRY_FUNCTIONS_CONNECTIONS_DIR` defaults to `/run/connections/functions`.
The startup wrapper uses `REGISTRY_FUNCTIONS_EGRESS_PROXY` to configure
HTTP and HTTPS egress.

The host image holds the host code, its proxy bootstrap and locked dependencies. Every
function it serves comes from the bundle, through the function's own
`defineFunction` binding.

The bundle holds the preview's `manifest.json`, the checked `access-report.json`,
the compiled `functions/register-business.mjs` and every file of the manifest's
`staticOutput` directory, including `index.html`, `app.js` and `service.css`.
The host serves the page the manifest's `preview.page` names at `/`, here
`index.html`, and every other HTML, CSS, JavaScript, icon, image or font file
of the static output whose path segments are plain names, as the `rstack dev`
gateway does. The page loads its assets by relative URL, so the same page runs at `/` under
`rstack dev` and at `/apply/` here. Two exports of the same source give the same
bytes. The bundle digest is the SHA-256 of a compact UTF-8 JSON array of
`["path","sha256"]` pairs, one per bundle file, sorted by the bytes of the path,
and the manifest carries the `declarationDigest` of the checked `service.yaml`
with any `ui.dev` member omitted. Session's functions generator uses the same
deployment digest after checking the identity receipt against the full file.
Derive the digest once from the reviewed export, then include that value in
the instance's input file. The host recomputes the same digest and refuses a
bundle that differs from it:

```bash
bundle_host=$(docker build --quiet "$RECIPE")
docker run --rm --network none \
  --mount "type=bind,source=$REGISTRY_FUNCTIONS_BUNDLE,target=/run/bundle,readonly" \
  "$bundle_host" --digest /run/bundle
```

Both BReg inputs serve the sealed package built from that preview project.
[Test and package the BReg project](#test-and-package-the-breg-project), after
the generator below writes its inputs, builds it once. Activation and serving
use the same package and recorded digest.

| Path under `REFERENCE_CONFIG` | Contents |
| --- | --- |
| `app-tls/app.crt`, `app-tls/app.key` | TLS pair with an IP SAN of `127.0.0.1` |
| `issuer-tls/issuer.crt`, `issuer-tls/issuer.key` | TLS pair for `identity.reference.test` |
| `trust/https-ca.pem`, `trust/postgres-ca.pem` | Trust roots for the HTTPS and PostgreSQL certificates |
| `postgres/server.crt`, `postgres/server.key`, `postgres/bootstrap-password`, `postgres/thunderid-password` | TLS pair for DNS name `postgres`, database admin password and ThunderID database password |
| `postgres/session-migration-password`, `postgres/session-runtime-password` | Passwords of Session's two database roles, `session_migration` and `session_runtime`, which `init-postgres.sh` creates |
| `postgres/schema/` | Four schema files from the pinned ThunderID image, staged below |
| `connections-admin/admin-database-url` | Only for provided PostgreSQL connections or a declared service store. The input generator stages one owner-only administrator file for `connections-provision`. |
| `connection-mappings/` | Written by `render-connections.py` when the bundle declares a connection or a store: one mapping file per relay, named by its SHA-256, without credentials |
| `session/secrets/` | Owner-only `registrar-client`, `audit-key`, `call-context.jwk`, `migration-database-url` and `runtime-database-url` (one URL per Session role, both to the `session` database at `postgres:5432`), `database-ca` (a copy of `trust/postgres-ca.pem`) and `sealing-key` (32 raw bytes) |
| `breg/runtime/` | The serving copy [`stage-runtime.sh`](stage-runtime.sh) makes from `breg/admin/` after activation: `runtime.yaml`, sealed `package/`, and owner-only `secrets/` with only the serving database URL, database CA, cursor key and audit key |
| `breg/admin/` | Same runtime file and package, separately staged for the explicit BReg admin commands. Also provide `admin-database-url` and the migration database URL in `secrets/`. |
| `breg/rehearsal/` | Schema-test runtime, secrets and `credentials.yaml` for a separate database, used once to build the package |
| `thunderid/bootstrap.yaml` | A copy of [thunderid.yaml](thunderid.yaml), used once with writable backing stores |
| `thunderid/deployment.yaml` | The same ThunderID base plus the generated store settings, used by the issuer after setup |
| `thunderid/bootstrap-secrets/` | `DB_CONFIG_PASSWORD` and `ADMIN_PASSWORD` for the one-shot setup |
| `thunderid/secrets/` | `DB_CONFIG_PASSWORD`, `REGISTRAR_CLIENT_SECRET`, `REGISTRAR_PASSWORD`, and `SECOND_REGISTRAR_PASSWORD` for serving |
| `thunderid/resources/`, `thunderid/front-gateway/`, `thunderid/identity-receipt.json` | Output of identity generation |
| `gateway/envoy.json` | Reviewed complete Envoy configuration from the matching Session CLI |
| `gateway-checked/`, `relay/`, `products-relay/`, `functions/`, `doors/functions/`, `breg/audit/`, `session/audit/` | Empty private directories owned by the instance UID |

The reference service has no webhook caller. When a service's function
declares `callers.webhook` with `secret: NAME`, only Session receives that
secret: put it in `session/secrets/webhook-NAME`, owner-only. The function
host never sees it. For `scheme: path-token`, the file holds 32 random bytes
written as base64url without padding, 43 characters.

Make the three TLS pairs from one disposable CA. Keep the CA key in a private
directory outside `REFERENCE_CONFIG`, set as `REFERENCE_CA`.

```bash
umask 077
mkdir -p "$REFERENCE_CA" "$REFERENCE_CONFIG"/{app-tls,issuer-tls,postgres,trust}
ca="$REFERENCE_CA/reference-ca"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj "/CN=Business registration reference CA" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout "$ca.key" -out "$ca.pem"
issue() { # issue DIRECTORY NAME SUBJECT_ALT_NAME
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" \
    -keyout "$1/$2.key" -out "$REFERENCE_CA/$2.csr"
  openssl x509 -req -in "$REFERENCE_CA/$2.csr" -CA "$ca.pem" -CAkey "$ca.key" -days 30 \
    -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n' "$3") \
    -out "$1/$2.crt"
}
issue "$REFERENCE_CONFIG/app-tls" app IP:127.0.0.1
issue "$REFERENCE_CONFIG/issuer-tls" issuer DNS:identity.reference.test
issue "$REFERENCE_CONFIG/postgres" server DNS:postgres
install -m 0644 "$ca.pem" "$REFERENCE_CONFIG/trust/https-ca.pem"
install -m 0644 "$ca.pem" "$REFERENCE_CONFIG/trust/postgres-ca.pem"
chmod 0755 "$REFERENCE_CONFIG/trust"
```

The Session client secret equals `REGISTRAR_CLIENT_SECRET`. Both ThunderID
`DB_CONFIG_PASSWORD` files carry the value in `postgres/thunderid-password`.
Use distinct random values for admin, both registrar passwords, database and
audit credentials.

Stage the mapping before generating inputs. Preserve an existing mapping.

```bash
if [[ ! -e "$REFERENCE_CONFIG/connections.yaml" ]]; then
  cp "$RECIPE/connections.yaml" "$REFERENCE_CONFIG/connections.yaml"
fi
```

The unmodified manual preview declares no connections, so leave
`connections: {}` in place for it. For a bundle with connections, edit
`$REFERENCE_CONFIG/connections.yaml` as shown in
[Named connections](#named-connections). Check the mapping before running
the generator.

```bash
rstack service check-connections "$REFERENCE_CONFIG/connections.yaml"
```

To fill the rest of the layout, use the runner's generator. It writes a fresh
random value for every password, client secret, key and database credential,
the BReg runtime files in `breg/admin/` and a schema-test copy in
`breg/rehearsal/`, `breg/identity-runtime.yaml` for identity generation,
`thunderid/bootstrap.yaml`, `session.yaml`, `identity-deployment.yaml`, and a
`service.yaml` holding the preview's own roles. It also copies the two
registrar passwords into `browser-passwords/` for the browser check. It needs
`trust/postgres-ca.pem` from the step above and the `yaml` package the
preview's `npm ci` installed. It prints nothing.

```bash
YAML_MODULE="$PREVIEW/node_modules/yaml/dist/index.js"
mkdir -p "$REFERENCE_CONFIG"/{postgres/schema,session/secrets,session/audit,breg/audit,breg/runtime} \
  "$REFERENCE_CONFIG"/{thunderid/bootstrap-secrets,thunderid/secrets,browser-passwords,gateway,gateway-checked} \
  "$REFERENCE_CONFIG"/{relay,products-relay,functions,doors/functions}
node "$RECIPE/tests/prepare-inputs.mjs" breg "$REFERENCE_CONFIG" "$YAML_MODULE" "$PREVIEW/project" "$REGISTRY_FUNCTIONS_BUNDLE"
```

The browser function requires Session to sign call contexts. The generator
writes a fresh private P-256 JWK with `alg: ES256` and a unique `kid` for
this run only. Compose mounts it read-only for Session at
`/run/session-secrets/call-context.jwk`, matching `callContext.signingKeyRef`.
For a separate deployment, provision a dedicated key there with mode `0600`
owned by Session: `registry-session call-context generate-key --output <file>`,
run as the Session account, writes one. Keep it separate from sign-in, token exchange, service
identity and product signing keys.

To export the public set, run this command with the Session runtime and
its secrets mounted at the same paths as in the Session container.

```bash
registry-session --runtime-config /run/reference/session.yaml --posture production call-context public-jwks
```

Share only the public JWKS on standard output after exit 0. Configure each
receiving product separately for verification. This recipe prepares the
Session signer only.

BReg URLs target `postgres:5432`; runtime and migration use different roles and
passwords and point at the same registry database. BReg's CA file carries
`postgres-ca.pem`. Configure the local browser to resolve
`identity.reference.test` to `127.0.0.1` and trust the HTTPS CA.

### Test and package the BReg project

The generator writes a schema-test copy of the BReg inputs in
`breg/rehearsal/`: `runtime.yaml` for a separate `business-schema-test`
database whose issuer is a static JWKS (`jwksSource.documentRef`), the
`secrets/` it names (database URLs, `oidc-jwks` for a synthetic signing key and
a `token-` file for each preview journey step, signed with that key),
`credentials.yaml` binding each step to its token, and an empty `package/`. The
reference issuer is not running yet, so the schema test trusts only that
synthetic key. The tokens end after 30 minutes, so the block with the schema
test writes new ones first.

The schema test needs the recipe's PostgreSQL. Set `REFERENCE_ENV` to the
absolute path of the Compose environment file, extract ThunderID's database
scripts, hand the PostgreSQL inputs to its user and start it. The
initialization script creates ThunderID's four databases and applies the
matching schemas as the ThunderID role.

```bash
python3 "$RECIPE/render-connections.py" \
  --manifest "$REGISTRY_FUNCTIONS_BUNDLE/manifest.json" \
  --mapping "$REFERENCE_CONFIG/connections.yaml" \
  --credential-directory "$REFERENCE_CONFIG/connection-credentials" \
  > "$REFERENCE_CONFIG/connections.compose.json"
compose=(docker compose --project-name business-reference \
  --env-file "$REFERENCE_ENV" --file "$RECIPE/compose.yaml" \
  --file "$REFERENCE_CONFIG/connections.compose.json")
```

For initial setup only, extract the schemas and start PostgreSQL.

```bash
for schema in config:configdb entity:entitydb runtime_transient:runtime_transient runtime_persistent:runtime_persistent; do
  "${compose[@]}" run -T --rm --no-deps --entrypoint cat thunderid-setup \
    "dbscripts/${schema#*:}/postgres.sql" > "$REFERENCE_CONFIG/postgres/schema/${schema%%:*}.sql"
done
sudo chown -R 999:999 "$REFERENCE_CONFIG/postgres"
sudo chmod -R u=rwX,go= "$REFERENCE_CONFIG/postgres"
"${compose[@]}" up --detach --wait postgres
```

Provision the schema-test database, run the schema test and package the
project with the BReg admin tool, mounting `breg/rehearsal/` in place of
`breg/admin/`. Then copy the sealed package into `breg/admin/package`, where
identity generation and activation read it, and record its digest.

```bash
rehearsal=$(mktemp -d)
rehearse() {
  "${compose[@]}" run -T --rm --volume "$REFERENCE_CONFIG/breg/rehearsal:/run/breg:ro" \
    --volume "$rehearsal:/run/rehearsal" --volume "$PREVIEW/project:/run/project:ro" breg-admin "$@"
}
node "$RECIPE/schema-test-credentials.mjs" "$REFERENCE_CONFIG/breg/rehearsal" "$YAML_MODULE" "$PREVIEW/project"
rehearse provision /run/project --posture production --runtime-config /run/breg/runtime.yaml \
  --admin-url-file /run/breg/secrets/admin-database-url
rehearse test /run/project --posture production --runtime-config /run/breg/runtime.yaml \
  --credentials /run/breg/credentials.yaml --output /run/rehearsal/receipt.json
rehearse package /run/project --posture production --test-receipt /run/rehearsal/receipt.json \
  --output /run/rehearsal/build --format json > "$rehearsal/package.json"
BREG_PACKAGE_DIGEST=$(jq -er '.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))' "$rehearsal/package.json")
cp -R "$rehearsal/build/package" "$REFERENCE_CONFIG/breg/admin/package"
```

The schema-test database stays in the PostgreSQL volume. The serving instance
never reads it.

### Generate the issuer and the gateway

Generate the issuer inputs with the matching `rstack identity generate thunderid`
command and the staged `identity-deployment.yaml`. Identity generation reads
the roles from the `service.yaml` beside the deployment file. The generator
writes that file from the preview's own `service.yaml`, so the issuer's roles
cannot drift from the service's. The recipe keeps no copy. Use the preview's
BReg project and `breg/identity-runtime.yaml`, the host-side copy of the BReg
runtime file whose package and secret-provider roots point at the staged admin
inputs. Check the runtime as a production runtime and pin the expected issuer.
The private resource files carry references to the secret names above.

```bash
identity_work=$(mktemp -d)
rstack identity generate thunderid --deployment "$REFERENCE_CONFIG/identity-deployment.yaml" \
  --breg-project "$PREVIEW/project" --breg-runtime-config "$REFERENCE_CONFIG/breg/identity-runtime.yaml" \
  --breg-production --expected-issuer https://identity.reference.test:9443 \
  --output "$identity_work/generated"
install -d -m 0700 "$REFERENCE_CONFIG/thunderid/resources" "$REFERENCE_CONFIG/thunderid/front-gateway"
install -m 0600 "$identity_work/generated/resources/resources.yaml" "$REFERENCE_CONFIG/thunderid/resources/"
install -m 0600 "$identity_work/generated/front-gateway/envoy.yaml" "$REFERENCE_CONFIG/thunderid/front-gateway/"
install -m 0600 "$identity_work/generated/identity-receipt.json" "$REFERENCE_CONFIG/thunderid/"
```

Merge the generated ThunderID store settings into the serving deployment
file. The script keeps the supplied `server`, `jwt`, `crypto` and `database`
blocks, adds the generated ones, and refuses to overwrite an existing file.
The generated issuer, application registration, subject claims and registrar
scope must agree with the BReg and Session files.

```bash
node "$RECIPE/merge-thunderid-deployment.mjs" "$YAML_MODULE" "$REFERENCE_CONFIG/thunderid/bootstrap.yaml" \
  "$identity_work/generated/deployment.yaml" "$REFERENCE_CONFIG/thunderid/deployment.yaml"
```

Use a matching Session CLI that supports standalone TLS assembly and checked
route export. Generate the complete Envoy file from [session.yaml](session.yaml).
The gateway itself terminates app TLS at `127.0.0.1:8443`. Use
`/run/tls/app.crt` and `/run/tls/app.key` as its TLS paths and these three
distinct private first hops.

| Session route | Upstream | Rewrite |
| --- | --- | --- |
| `/registry/businesses/` | `registry=127.0.0.1:8100` | `/` |
| `/api/functions/register-business` | `gateway.functionHost.address` | Original path |
| `/apply/` | `pages=127.0.0.1:8200` | `/` |

```bash
session=("$REFERENCE_ARTIFACTS/registry-session" --runtime-config "$RECIPE/session.yaml")
"${session[@]}" gateway envoy --posture production \
  --standalone-out "$REFERENCE_CONFIG/gateway/envoy.json" --listen 127.0.0.1:8443 \
  --upstream registry=127.0.0.1:8100 --upstream pages=127.0.0.1:8200 \
  --tls-certificate /run/tls/app.crt --tls-key /run/tls/app.key
"${session[@]}" gateway envoy --posture production \
  --verify-assembled "$REFERENCE_CONFIG/gateway/envoy.json" \
  --route-inventory-out "$REFERENCE_CONFIG/gateway/route-inventory.json" --checked-route businesses
```

Session's `functions.entries` declares the exact browser function
`register-business`. The gateway uses that entry to preserve the public path
and sends the call to `gateway.functionHost.address`.
`tests/prepare-inputs.mjs` refuses to stage a `session.yaml` that forwards any
other function, and `tests/routes.test.mjs` checks the two files against each
other. An undeclared function path answers 404.

The `businesses` module stays at the BReg product root (`/registry/businesses/`
rewritten to `/`), so it forwards more BReg routes than the browser uses (the
two record reads the preview declares). Session's checked product-client
binding requires a BReg module that rewrites to the product root, and Session
modules match path prefixes, not methods or exact routes. BReg still decides
every request through the registrar's access profile. The module narrows to
the declared reads when Session can carry exact routes on a checked module.

Only the `businesses` module supplies the browser's product-client route
inventory. At startup, Compose runs the strict export for `businesses` against
a staged copy of the supplied Envoy file. It installs those exact bytes after
the export succeeds. The startup inventory is temporary. BReg runs in the
upstream namespace and the application in its own. Session's check listener
is in the separate gateway namespace. Three Envoy relays connect these
namespaces over four private owner-only Unix sockets. The host app port passes TLS through to
the Session-checked gateway.

### Set ownership and modes

Each container reads its inputs under its own UID. Compose mounts each path
directly, so the modes of the parent directories do not matter to the
containers.

| Paths under `REFERENCE_CONFIG` | Owner | Mode | Read by |
| --- | --- | --- | --- |
| `postgres/` and everything in it | 999:999, needs root | directories 0700, files 0600 | PostgreSQL, which refuses a key that its user does not own |
| `thunderid/bootstrap.yaml`, `thunderid/deployment.yaml`, `thunderid/resources/`, `thunderid/secrets/`, `thunderid/bootstrap-secrets/` | 10001:10001, needs root | directories 0700, files 0600 | ThunderID setup and the serving issuer |
| `trust/` | `REFERENCE_UID` | directory 0755, files 0644 | Every service, including ThunderID through `PGSSLROOTCERT` |
| Everything else | `REFERENCE_UID`:`REFERENCE_GID` | directories 0700, keys and secrets 0600 | Envoy, Session, BReg, the gateway check and the Node host |

Apply the `postgres/` row when you stage the schema files, before the schema
test, and the ThunderID row after identity generation, when you start with
empty state.

## Start with empty state

PostgreSQL is already running from the schema test. Hand the issuer inputs to
the ThunderID user, bootstrap the issuer, then provision and activate BReg
with the package and digest from the schema test.

```bash
thunderid_inputs=("$REFERENCE_CONFIG"/thunderid/{bootstrap.yaml,deployment.yaml,resources,secrets,bootstrap-secrets})
sudo chown -R 10001:10001 "${thunderid_inputs[@]}"
sudo chmod -R u=rwX,go= "${thunderid_inputs[@]}"

"${compose[@]}" run -T --rm thunderid-setup

"${compose[@]}" run -T --rm breg-admin provision --posture production \
  --runtime-config /run/breg/runtime.yaml --admin-url-file /run/breg/secrets/admin-database-url \
  --package /run/breg/package
"${compose[@]}" run -T --rm breg-admin apply --posture production --initial \
  --runtime-config /run/breg/runtime.yaml --package /run/breg/package \
  --expected-digest "$BREG_PACKAGE_DIGEST"
bash "$RECIPE/stage-runtime.sh" "$REFERENCE_CONFIG" breg cursor-key

"${compose[@]}" up --wait --wait-timeout 60 --build
"${compose[@]}" ps
```

`stage-runtime.sh` copies the activated runtime file and package from
`breg/admin/` into `breg/runtime/`, with only the secrets BReg reads while
serving. The BReg administrator and migration files stay in `breg/admin/`.

The ThunderID setup job creates the built-in password flow first. The serving
issuer then loads the registrar app and two synthetic users from the generated
resources.
Before BReg starts, a one-shot checks the issuer's HTTPS discovery document and
signing keys from BReg's network namespace.
The setup containers are for fresh state. PostgreSQL data and ThunderID signing
and encryption material live in project-owned volumes. `docker compose stop`
preserves those volumes. Session runs as one replica and keeps sessions and
sign-ins in progress, sealed with `session/secrets/sealing-key`, in its own
`session` database in the same volume. At start it applies its own migrations
as `session_migration` and grants `session_runtime` the store's tables, so a
Session restart keeps people signed in.

Some services run in another service's network namespace, so they restart
together. `gateway` and `session` share `edge`'s namespace, `breg` (and the
products an overlay adds there) shares `upstreams`'s, and `application` shares
`function-relay`'s. When the namespace owner restarts, its members lose their
network: restart them with it, for example
`"${compose[@]}" restart edge gateway session`, or let
`"${compose[@]}" up --detach --wait` recreate them. A restart that includes
`session`, such as restarting `edge`, keeps sign-ins, but function calls in
progress across the restart fail. Restarting `upstreams` or `function-relay`
alone also keeps sign-ins, but calls fail until their members are back.

After setup, remove the bootstrap administrator password, or move it offline:
`sudo rm "$REFERENCE_CONFIG/thunderid/bootstrap-secrets/ADMIN_PASSWORD"`.

## Check the routes

Run `bash "$RECIPE/tests/smoke.sh" "$REFERENCE_CONFIG/trust/https-ca.pem"`.
The probe checks TLS, the issuer discovery document and administrative route
refusals, the sign-in redirect, and Session and origin refusals. Then open
`https://127.0.0.1:8443/apply/`, sign in as the disposable registrar and
register a synthetic business. The page should show its Record ID from BReg.
Verify the Record through the same BReg route and registrar session.

For the two-person browser check, use a Playwright installation with Chromium
and set `PLAYWRIGHT_MODULE` to the absolute path of its module entry point. Set
`REFERENCE_TEST_CHROMIUM` if you use a separately installed Chromium executable.
The generator's `browser-passwords/` directory holds owner-only copies of the
two synthetic registrar passwords. The check pins the fixture certificates and
resolves the issuer to loopback inside Chromium.

The check also proves that no browser request carries an Authorization header.
It takes that evidence from a test-only HTTPS edge, `tests/browser-edge.mjs`,
which takes the published ports 8443 and 9443, records each request's headers
in `browser-authorization.jsonl`, and forwards to the recipe's edge. Run it only
on a disposable instance: the test overlay moves the recipe's edge to random
loopback ports, so restore them afterwards. The receipt check reads the records
after the browser edge stops.

```bash
browser=("${compose[@]}" --file "$RECIPE/tests/browser-edge.compose.yaml")
"${browser[@]}" up --detach --wait --no-build
ready=$(mktemp -u)
node "$RECIPE/tests/browser-edge.mjs" "$REFERENCE_CONFIG" \
  "$("${browser[@]}" port edge 8080)" "$("${browser[@]}" port edge 9443)" "$ready" &
browser_edge=$!
until [[ -f "$ready" ]]; do sleep 0.1; done
install -m 0600 /dev/null "$REFERENCE_CONFIG/browser-authorization.jsonl"
node "$RECIPE/tests/browser.mjs" "$PLAYWRIGHT_MODULE" "$REFERENCE_CONFIG" \
  "$REFERENCE_CONFIG/browser-passwords" "$REGISTRY_FUNCTIONS_BUNDLE" >browser-receipt.json
kill -TERM "$browser_edge"
wait "$browser_edge"
node "$RECIPE/tests/receipt.mjs" breg browser-receipt.json "$REFERENCE_CONFIG/browser-authorization.jsonl"
"${compose[@]}" up --detach --wait --no-build
```

The test signs in two distinct registrars for the central office in separate
browser contexts with one BReg audience. Each uses the frozen page to register
a business and reads back its exact BReg Record. The test signs out the first
registrar through a top-level form and verifies that the old session cookie
is refused, the protected page asks for sign-in again, and the second registrar
can still read its Record. It checks application requests for browser-sent
Authorization headers throughout.

## Run with a local service runtime image

The [service runtime overlay](casework/compose.service-runtime.yaml)
runs BReg and Casework in separate containers from one image. Session,
the gateway, Node.js Functions and the administration tools stay separate.
Use the [disposable host setup](#run-the-browser-smoke-on-a-disposable-host)
above with `caseworkctl` built too. Load and verify a matching Linux
[runtime image](../../../release/docker/Dockerfile.registry-service-runtime)
locally. Set `image` to its full `sha256:…` image ID or `repository@sha256:…`
digest and choose a new receipt path.

```bash
REFERENCE_SERVICE_RUNTIME_IMAGE="$image" \
  bash "$recipe/tests/run-reference.sh" casework "$PWD/target/release" \
    "$client/node_modules/playwright-core/index.mjs" \
    "$client/node_modules/yaml/dist/index.js" "$PWD/reference-service-runtime-receipt.json"
```

The runner never pulls this image and rejects tags and candidate mode.
The receipt's `service_runtime.image_id` records the immutable local image ID
matched by both containers. It establishes no release or publication status.
Before the browser checks, the runner restarts Functions
alone. It checks container IDs and start times for Functions, BReg, Casework,
the gateway, Session and the function relay before recording
`functions_restarted` and `peers_unchanged`.

The disposable code-only rollout also delays one successful registration
reply past the Functions deadline. The caller must see HTTP 504 with
`outcomeUnknown: true`. The test checks Session and BReg audit records,
reads back the committed registration, and repeats the same request with
the same idempotency key. It requires the same record and no duplicate
before recording `committed_timeout` in the receipt. This recovery depends
on BReg's idempotency guarantee. Check an external provider's outcome
before retrying an operation that may have taken effect.

To exercise a crash on this disposable host, add
`REFERENCE_SERVICE_RUNTIME_CRASH=1` to the same command with a new receipt
path. The runner kills only the test Functions container after observing
the committed record. It checks the HTTP 502 response and a refused restart
on the occupied socket. After confirming that the old process stopped, it
moves the test socket aside and starts Functions again. The restarted
fixture delays its first successful reply too, so the same request sees
504 before returning 200. The receipt adds `committed_timeout.interruption`
only after three distinct audited calls, one record and unchanged peers.
Never move a production socket until you have confirmed exclusive ownership.

The receipt also records three Functions pins. For a reviewed deployment,
take these values from the trusted `rstack dev export-preview` output, each
as 64 lowercase hexadecimal digits without a prefix.

| Host setting | Reviewed value |
| --- | --- |
| `REGISTRY_FUNCTIONS_BUNDLE_SHA256` | Export report's `bundleDigest` |
| `REGISTRY_FUNCTIONS_MANIFEST_SHA256` | SHA-256 of the exact exported `manifest.json` bytes |
| `REGISTRY_FUNCTIONS_DECLARATION_SHA256` | Export report's `declarationDigest`, which excludes `ui.dev` |

With these pins the host reserves the private socket before running migrations
or loading handlers. It also accepts `127.0.0.1:8300` behind a local relay.
After an abrupt stop, a leftover socket blocks startup. Confirm the previous
host has stopped, check the private directory and socket owner, and verify
that no process is listening before removing only the orphaned
`$REFERENCE_CONFIG/functions/host.sock`. Then restart Functions.

## Back up and restore the instance

The instance keeps its state in three project volumes and in
`REFERENCE_CONFIG`. Back them up together, from one stopped instance, so the
databases, the issuer's keys and the audit files describe the same moment.

| State | Where | In the backup |
| --- | --- | --- |
| Every product database, Session's `session` database, ThunderID's four databases and provided function databases | `postgres-data` volume | Yes, including PostgreSQL roles and comments |
| ThunderID's signing and encryption material | `issuer-certs` and `issuer-secrets` volumes | Yes |
| Audit files | `audit/` directories under `REFERENCE_CONFIG` | Yes, from the same stop as the databases |
| Inputs, packages, secrets, keys and TLS material | `REFERENCE_CONFIG` | Yes, as secret material |
| Session sign-ins | Session's `session` database, sealed with `session/secrets/sealing-key` | Yes. Store the configuration archive containing the key separately from the database backup. Restore the matching key or affected people must sign in again |
| Relay sockets | `relay/`, `products-relay/`, `functions/` and the directories under `doors/` | The backup keeps the empty directories and their owners. Services recreate the sockets at start |
| Checked gateway file | `gateway-checked/` | Recreated at start |
| The preview bundle and the executables | `REGISTRY_FUNCTIONS_BUNDLE` and `REFERENCE_ARTIFACTS`, outside `REFERENCE_CONFIG` | Yes. The instance mounts both |
| The Compose environment file | `REFERENCE_ENV` | Yes, as private material: it names where every secret lives, and the digests and paths the instance needs |

The stopped physical backup preserves each provided database, its login role
and the comments that identify both. You must also back up the credential
directory. The configuration archive below includes
`$REFERENCE_CONFIG/connection-credentials` and the mapping files the overlay
names in `$REFERENCE_CONFIG/connection-mappings`. If you use another directory
for either, archive and restore it with the configuration. On the next deployment the
provisioner reports the role and database as `present` and sets the password
from the restored file.

The backup below archives the three inputs outside `REFERENCE_CONFIG` with
their absolute paths, because the environment file names them and a restore
on another host needs them at the same paths. Both archives use
`--dereference`, so a link is stored as its contents: a service's
`service.yaml` in `REFERENCE_CONFIG` linked into the source checkout, or a
`REFERENCE_ARTIFACTS` path that links to a release directory, restores without
the link's target. They also use `--numeric-owner`, so the files keep the user
IDs the containers run as, such as 999 for PostgreSQL and 10001 for ThunderID,
even where a new host gives those IDs other names. The backup then makes every
archive readable by root only.

The volume copies restore only into the same PostgreSQL major version as the
pinned `postgres` image. Keep the backup directory private: it holds every
credential of the instance. Set `PROJECT` to the Compose project name, which
prefixes the volume names.

```bash
PROJECT=business-reference
backup=/srv/backups/reference-$(date -u +%Y%m%dT%H%M%SZ)
sudo install -d -m 0700 "$backup"
"${compose[@]}" stop
for volume in postgres-data issuer-certs issuer-secrets; do
  docker run --rm --network none --volume "${PROJECT}_${volume}:/from:ro" --volume "$backup:/to" \
    ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8 \
    tar -C /from -cpzf "/to/$volume.tgz" .
done
sudo tar -C "$REFERENCE_CONFIG" --exclude "./relay/*" --exclude "./products-relay/*" --exclude "./functions/*" --exclude "./doors/*/*" --dereference --numeric-owner -cpzf "$backup/reference-config.tgz" .
sudo tar -C / --dereference --numeric-owner -cpzf "$backup/outside-inputs.tgz" "${REGISTRY_FUNCTIONS_BUNDLE#/}" \
  "${REFERENCE_ARTIFACTS#/}" "${REFERENCE_ENV#/}"
sudo chmod 0600 "$backup"/{postgres-data,issuer-certs,issuer-secrets,reference-config,outside-inputs}.tgz
"${compose[@]}" up --detach --wait --no-build
```

The commands stage the archives together. Move `reference-config.tgz` to
separate protected storage and bring it back to the backup directory for
the restore.

To restore, start from no instance, an empty `REFERENCE_CONFIG` at the same
path, the same `REFERENCE_UID` and `REFERENCE_GID`, and this recipe from the
same release. Set `RECIPE`, `REFERENCE_CONFIG` and the three input paths,
`REGISTRY_FUNCTIONS_BUNDLE`, `REFERENCE_ARTIFACTS` and `REFERENCE_ENV`, as
before, and the `compose` array as in the manual steps. Stop any other copy of
the instance first, so two copies never serve the same databases. Keep the
audit files of an instance you replace: they can hold entries newer than the
backup.

The restore first makes any missing parent directory of the three inputs, owned
by `REFERENCE_UID` and `REFERENCE_GID` (1000 unless you set them, as for
Compose) and private, and leaves an existing one as it is. Otherwise
`sudo tar` would create it owned by root, and with the caller's umask on hosts
where `sudo` keeps it. It then puts the inputs back at their paths and
rebuilds the application image: removing the instance
deletes that image, and a new host never had it.
`docker compose create --build` makes the empty project volumes and builds the
image without starting a service. Do not run the setup jobs: the restored
databases are already provisioned and activated, and PostgreSQL skips its
initialization scripts on a restored data directory.

```bash
for dir in "${REGISTRY_FUNCTIONS_BUNDLE%/*}" "${REFERENCE_ARTIFACTS%/*}" "${REFERENCE_ENV%/*}"; do
  [[ -d "$dir" ]] || sudo install -d -m 0700 -o "${REFERENCE_UID:-1000}" -g "${REFERENCE_GID:-1000}" "$dir"
done
sudo tar -C / --numeric-owner -xpzf "$backup/outside-inputs.tgz"
sudo tar -C "$REFERENCE_CONFIG" --numeric-owner -xpzf "$backup/reference-config.tgz"
"${compose[@]}" create --build
for volume in postgres-data issuer-certs issuer-secrets; do
  docker run --rm --network none --volume "${PROJECT}_${volume}:/to" --volume "$backup:/from:ro" \
    ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8 \
    tar -C /to -xpzf "/from/$volume.tgz"
done
"${compose[@]}" up --detach --wait --no-build
```

After a restore, sign in again, read a Record written before the backup, and
check that the issuer still serves the same signing keys.

### Renew the certificates

Set `RECIPE`, `REFERENCE_ENV`, `REFERENCE_CONFIG`, `REFERENCE_CA` and the
`compose` array as in the [manual steps](#prepare-the-breg-deployment-inputs-manually).

<!-- upgrade: base-same-instance -->
```bash
run=("${compose[@]}" run -T --rm)
same_instance() {
  if [[ " ${compose[*]} " != *" --env-file $REFERENCE_ENV "* ||
    "$REFERENCE_CONFIG" != "$(sed -n 's|^REFERENCE_CONFIG=||p' "$REFERENCE_ENV" | tail -n 1)" ]]; then
    printf 'Stopped: REFERENCE_CONFIG in this shell is not the one in %s.\n' "$REFERENCE_ENV" >&2
    return 1
  fi
}
```

The three certificates and their CA last 30 days. After that the products cannot
reach PostgreSQL or the issuer, and nobody can sign in. Nothing renews them by
itself. Run this check each day and raise an alert when it prints `Renew now`,
which is ten days before the end:

<!-- upgrade: certificate-dates -->
```bash
for file in app-tls/app.crt issuer-tls/issuer.crt postgres/server.crt trust/https-ca.pem trust/postgres-ca.pem; do
  sudo openssl x509 -in "$REFERENCE_CONFIG/$file" -noout -subject -enddate -checkend 864000 || printf 'Renew now: %s\n' "$file"
done
```

Run the next block to renew the certificates. It keeps the keys and the names and changes only the dates, so old and new
files fit together also when it stops halfway. It writes nothing to
`REFERENCE_CONFIG` before all new files are made and checked, and it refuses
certificates that the CA in `REFERENCE_CA` did not sign. It also works after the
certificates and the CA have ended. **It stops the whole
instance** for a minute or two, because every service reads these files only at
its start:

<!-- upgrade: renew-certificates -->
```bash
(
  set -euo pipefail
  umask 077
  same_instance
  ca=$REFERENCE_CA/reference-ca
  leaves=(app-tls/app.crt issuer-tls/issuer.crt postgres/server.crt)
  copies=(trust/https-ca.pem trust/postgres-ca.pem session/secrets/database-ca breg/rehearsal/secrets/database-ca)
  for product in breg casework; do
    if sudo test -d "$REFERENCE_CONFIG/$product/runtime/secrets"; then copies+=("$product"/{admin,runtime}/secrets/database-ca); fi
  done
  for file in "${leaves[@]}" "${copies[@]}"; do
    if ! sudo test -f "$REFERENCE_CONFIG/$file"; then
      printf 'Stopped: %s is not there.\n' "$file" >&2
      exit 1
    fi
  done
  new=$(mktemp -d "$REFERENCE_CA/renewed.XXXXXX")
  openssl x509 -in "$ca.pem" -signkey "$ca.key" -days 30 -out "$new/ca.pem"
  for leaf in "${leaves[@]}"; do
    name=${leaf##*/}
    sudo cat "$REFERENCE_CONFIG/$leaf" >"$new/old-$name"
    openssl verify -no_check_time -CAfile "$new/ca.pem" "$new/old-$name"
    openssl x509 -x509toreq -copy_extensions copyall -in "$new/old-$name" -out "$new/$name.csr" \
      -signkey <(sudo cat "$REFERENCE_CONFIG/${leaf%.crt}.key")
    openssl x509 -req -copy_extensions copyall -in "$new/$name.csr" -CA "$new/ca.pem" -CAkey "$ca.key" -days 30 -out "$new/$name"
    openssl verify -purpose sslserver -CAfile "$new/ca.pem" "$new/$name"
  done

  # Each file keeps its owner and its mode.
  put() {
    local owner group mode
    read -r owner group mode < <(sudo stat -c '%u %g %a' "$2")
    sudo install -o "$owner" -g "$group" -m "$mode" "$1" "$2.renewed"
    sudo mv -T "$2.renewed" "$2"
  }
  for file in "${copies[@]}"; do put "$new/ca.pem" "$REFERENCE_CONFIG/$file"; done
  for leaf in "${leaves[@]}"; do put "$new/${leaf##*/}" "$REFERENCE_CONFIG/$leaf"; done
  put "$new/ca.pem" "$ca.pem"

  "${compose[@]}" stop
  "${compose[@]}" up --detach --wait --wait-timeout 120 --no-build

  # Connect to each service. It must show the new certificate.
  serves() { # serves NAME COMMAND...: the command prints what the service shows
    local name=$1 try wanted served
    shift
    wanted=$(openssl x509 -in "$new/$name.crt" -noout -fingerprint -sha256)
    for ((try = 0; try < 30; try++)); do
      served=$("$@" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null) || served=
      if [[ "$served" == "$wanted" ]]; then return 0; fi
      sleep 2
    done
    printf 'Stopped: %s does not serve its new certificate.\n' "$name" >&2
    return 1
  }
  app=$("${compose[@]}" port edge 8080)
  issuer=$("${compose[@]}" port edge 9443)
  serves app openssl s_client -connect "$app" -CAfile "$new/ca.pem" -verify_return_error
  serves issuer openssl s_client -connect "$issuer" -CAfile "$new/ca.pem" -verify_return_error
  serves server "${compose[@]}" exec -T postgres openssl s_client -starttls postgres -connect 127.0.0.1:5432
  "${run[@]}" breg-admin status --runtime-config /run/breg/runtime.yaml
  printf 'Certificates renewed until %s\n' "$(openssl x509 -in "$new/ca.pem" -noout -enddate)"
)
```

It ends with `Certificates renewed until`. Anything else is a failure. Correct
the cause and run the block again. Then check that each product has a new
`serving` line in its log, [take a backup](#back-up-and-restore-the-instance), and delete
the folder `renewed.*` in `REFERENCE_CA`. A browser or a client that trusts
`trust/https-ca.pem` needs the new file before the old one ends.

The issuer has two more certificates, in the `issuer-certs` volume. They hold the
keys that sign the tokens. Look at their dates each day too:

<!-- upgrade: issuer-dates -->
```bash
for file in signing.cert ecdsa-signing.cert; do
  printf '%s ' "$file"
  "${compose[@]}" exec -T thunderid cat "config/certs/$file" | openssl x509 -noout -enddate -checkend 7776000 ||
    printf 'Ends within 90 days, or cannot be read: %s\n' "$file"
done
```

`signing.cert` ends one year after the installation, `ecdsa-signing.cert` after
ten years. Check issuer compatibility on an isolated copy before upgrading. Keep both files to preserve the signing keys.

### List provided databases for a logical backup

With the exported bundle and the same `rstack` setup as for export, repeat
`--provided` once for each provided connection in your mapping. For the
[named connections example](#named-connections), only `receipts` is provided.

```bash
rstack service provision --manifest "$REGISTRY_FUNCTIONS_BUNDLE/manifest.json" \
  --provided receipts --print-sql --format json
```

Read `database` and `role` in each entry of `databases`. This offline report
lists the connections you specified and, without `--store`, the database of
a declared store, whose `connection` is `_store`. The command does not connect
to PostgreSQL, write credentials or back up data.

Preserve the role and both `registry-functions:<serviceId>/<connection>`
comments, which end in `/_store` for the store. If a logical restore loses a
comment on a database open for connections or on its role, the provisioner
refuses the collision. First verify that the restored object belongs to that
service and connection.
Only then, as a PostgreSQL administrator, run the `COMMENT ON DATABASE`
or `COMMENT ON ROLE` statement in the diagnostic and retry the deployment.

## Upgrade the release

**Use v0.63.0 for fresh installations only.** Keep v0.62.0 and earlier
installations on their original recipe and recovery procedure.

The steps below are for an isolated rehearsal only. Use a disposable copy
of the example with synthetic data. Point every path and Compose command
at that copy, including the backup, database volumes and runtime files.
Discard the copy after the rehearsal. Do not apply these steps to a live
installation or reuse the resulting state for a new installation.

Read the target release notes. Prepare the successor as the
[Helm upgrade](../../OPERATIONS.md#upgrade-a-release)
describes: step 5 rebuilds the BReg package against the active one. Keep
`project.version`, and follow the
[BReg reviewed migration procedure](https://docs.registrystack.org/operate/breg-changes/)
for anything other than a compatible addition. If the recipe names another
`postgres` image digest,
[check the text sorting](#check-the-text-sorting-after-a-new-postgresql-image)
before BReg starts.

1. Before upgrading, move any existing `rw_` login that needs a database
   outside the `db_` prefix to a different role. The recipe's
   [pg_hba.conf](pg_hba.conf) rejects those connections.
2. Verify and stage the successor executables in a separate directory.
   Take a [backup](#back-up-and-restore-the-instance) with the active
   inputs, skipping the final `up` so it stays stopped.
3. Set `RECIPE` to the successor recipe. In both your shell and
   `REFERENCE_ENV`, update `REFERENCE_ARTIFACTS` and set
   `REFERENCE_SESSION_DIGEST` from the release manifest.
   If the preview or client changed, export to a fresh bundle directory and
   update the bundle path and digest too.
   Repeat the [first setup block](#test-and-package-the-breg-project) with
   the successor manifest and current `connections.yaml` to regenerate the
   overlay and reset the `compose` array. Stop if `render-connections.py` fails.
   Reusing the old overlay can leave a stale manifest pin or omit the
   PostgreSQL certificate name.
4. Session now keeps sign-ins in its own `session` database. PostgreSQL runs
   `init-postgres.sh` only on an empty volume, so a `postgres-data` volume
   kept from an earlier release needs that database and its two roles once,
   by hand. As the input owner, ask PostgreSQL whether the volume has it. The
   query prints `session` or nothing.

   ```bash
   "${compose[@]}" up --detach --wait postgres
   "${compose[@]}" exec -T --user postgres postgres psql --username postgres --dbname postgres --tuples-only --no-align --command "SELECT datname FROM pg_database WHERE datname = 'session'"
   ```

   If it prints `session`, the database is already set up: change nothing in
   this step and go on to step 5. Otherwise keep the existing volume and
   every existing credential: do not run the input generator again, because it
   writes fresh values for all of them. Stage only Session's new inputs. The
   commands print no value. Nothing uses these files until the database
   exists, so if the block stops with an error, or you are not sure it
   finished, run it again.

   ```bash
   (
     set -euo pipefail
     umask 077
     for role in migration runtime; do
       password=$(openssl rand -hex 32)
       printf '%s' "$password" | sudo tee "$REFERENCE_CONFIG/postgres/session-$role-password" > /dev/null
       printf 'postgresql://session_%s:%s@postgres:5432/session' "$role" "$password" \
         > "$REFERENCE_CONFIG/session/secrets/$role-database-url"
     done
     sudo chown 999:999 "$REFERENCE_CONFIG"/postgres/session-{migration,runtime}-password
     sudo chmod 0600 "$REFERENCE_CONFIG"/postgres/session-{migration,runtime}-password
     install -m 0600 "$REFERENCE_CONFIG/trust/postgres-ca.pem" "$REFERENCE_CONFIG/session/secrets/database-ca"
     openssl rand 32 > "$REFERENCE_CONFIG/session/secrets/sealing-key"
   )
   ```

   Then create the database and roles exactly as `init-postgres.sh` does on a
   new volume: the migration role owns the database and the runtime role may
   only connect. The container reads each password from its file and stops
   before psql if either is missing or empty. Failed statements are not
   logged.

   ```bash
   printf '%s\n' 'SET log_min_error_statement = panic;' \
     '\getenv session_migration_password SESSION_MIGRATION_DB_PASSWORD' \
     '\getenv session_runtime_password SESSION_RUNTIME_DB_PASSWORD' \
     "CREATE ROLE session_migration LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'session_migration_password';" \
     "CREATE ROLE session_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'session_runtime_password';" \
     'CREATE DATABASE session OWNER session_migration;' \
     'REVOKE CONNECT ON DATABASE session FROM PUBLIC;' \
     'GRANT CONNECT ON DATABASE session TO session_runtime;' |
     "${compose[@]}" exec -T --user postgres postgres sh -ec '
       SESSION_MIGRATION_DB_PASSWORD=$(cat /run/postgres/session-migration-password)
       SESSION_RUNTIME_DB_PASSWORD=$(cat /run/postgres/session-runtime-password)
       test -n "$SESSION_MIGRATION_DB_PASSWORD"
       test -n "$SESSION_RUNTIME_DB_PASSWORD"
       export SESSION_MIGRATION_DB_PASSWORD SESSION_RUNTIME_DB_PASSWORD
       exec psql --username postgres --dbname postgres --set ON_ERROR_STOP=1'
   ```

   If this block stops before psql runs, run the staging block again, then
   this one. If psql reports an error, part of the setup may exist: restore
   the backup from step 2 and start the upgrade again. Session creates its
   tables and grants `session_runtime` their privileges itself when it
   starts. Keep the staged files afterwards, and keep them in every backup: a
   regenerated sealing key signs everyone out. Sign-ins held in the old
   release's memory end with this upgrade.
5. Build the successor package, as the operator and not as root. `PREVIEW` is
   the copy that you exported the preview from. The block needs a schema-test
   database that no test used and tokens that still live, so it drops the used
   one and writes new tokens. With old ones, `bregctl test` answers
   `the fixture credential failed token verification`. It writes the package to
   `breg/admin/successor`, which must not exist yet. `breg/admin/package` stays
   as it is, because `bregctl` compares it with the active package. To repeat
   the block, set `rehearsal` again.

   ```bash
   rehearsal=$(mktemp -d)
   ```

   BReg requires `listener.tlsTermination` in its runtime file from v0.63.0 on,
   and v0.62.0 refuses it. Add the line to the disposable copy's two BReg
   runtime files. You can repeat this block. A file that has the line keeps
   its value. The backup from step 2 holds the files of the old release.

   <!-- upgrade: base-listener -->
   ```bash
   for name in admin rehearsal; do
     node "$RECIPE/state-tls-termination.mjs" "$PREVIEW/node_modules/yaml/dist/index.js" \
       "$REFERENCE_CONFIG/breg/$name/runtime.yaml" "$REFERENCE_CONFIG/breg/$name/runtime.yaml"
   done
   ```

   Then build the package:

   <!-- upgrade: base-package -->
   ```bash
   (
     set -euo pipefail
     successor="$REFERENCE_CONFIG/breg/admin/successor"
     if [[ -e "$successor" ]]; then
       printf 'Stopped: %s already exists.\n' "$successor" >&2
       exit 1
     fi
     "${compose[@]}" exec -T --user postgres postgres psql --username postgres \
       --command 'DROP DATABASE IF EXISTS business_schema_test'
     node "$RECIPE/schema-test-credentials.mjs" "$REFERENCE_CONFIG/breg/rehearsal" \
       "$PREVIEW/node_modules/yaml/dist/index.js" "$PREVIEW/project"
     rehearse=("${compose[@]}" run -T --rm --volume "$REFERENCE_CONFIG/breg/rehearsal:/run/breg:ro"
       --volume "$REFERENCE_CONFIG/breg/admin/package:/run/active:ro"
       --volume "$rehearsal:/run/rehearsal" --volume "$PREVIEW/project:/run/project:ro" breg-admin)
     "${rehearse[@]}" provision /run/project --posture production --runtime-config /run/breg/runtime.yaml \
       --admin-url-file /run/breg/secrets/admin-database-url
     "${rehearse[@]}" test /run/project --posture production --runtime-config /run/breg/runtime.yaml \
       --credentials /run/breg/credentials.yaml --baseline-package /run/active --output /run/rehearsal/receipt.json
     "${rehearse[@]}" package /run/project --posture production --test-receipt /run/rehearsal/receipt.json \
       --baseline-package /run/active --output /run/rehearsal/build --format json >"$rehearsal/package.json"
     cp -R "$rehearsal/build/package" "$successor"
   )
   ```

   Set `NEW_DIGEST` as for the first package:
   `NEW_DIGEST=$(jq -er '.packageDigest | select(test("^sha256:[a-f0-9]{64}$"))' "$rehearsal/package.json")`.
   Activate it, without `--initial`:
   `"${compose[@]}" run -T --rm breg-admin apply --posture production --runtime-config /run/breg/runtime.yaml --package /run/breg/successor --expected-digest "$NEW_DIGEST"`.
   Then move the old `breg/admin/package` aside and rename
   `breg/admin/successor` to `breg/admin/package`.
6. Move the old serving copy aside, stage the new one with
   `bash "$RECIPE/stage-runtime.sh" "$REFERENCE_CONFIG" breg cursor-key`, and
   start with `"${compose[@]}" up --detach --wait --build`.
7. Sign in, read a Record written before the upgrade, and register one. If the
   upgrade fails, use the previous recipe and restore the whole backup,
   including the original bundle, executables, environment and overlay.

### Check the text sorting after a new PostgreSQL image

If the new recipe names another digest for the `postgres` image, run this before
a product uses the database. A new image can sort text differently, and indexes
built with the old rules then miss rows. The image digest decides, not the
version: the same version can have two digests.

<!-- online-backup: sorting -->
```bash
"${compose[@]}" up --detach --wait postgres
for database in $("${compose[@]}" exec -T --user postgres postgres psql --username postgres --tuples-only --no-align \
  --command 'SELECT datname FROM pg_database WHERE datallowconn ORDER BY datname'); do
  "${compose[@]}" exec -T --user postgres postgres psql --username postgres --dbname "$database" --tuples-only --no-align \
    --set ON_ERROR_STOP=1 <<'SQL'
SELECT current_database(), 'database default', datcollversion, pg_database_collation_actual_version(oid)
FROM pg_database WHERE datname = current_database()
  AND datcollversion IS DISTINCT FROM pg_database_collation_actual_version(oid)
UNION ALL
SELECT current_database(), collname, collversion, pg_collation_actual_version(oid)
FROM pg_collation WHERE collversion IS NOT NULL
  AND collversion IS DISTINCT FROM pg_collation_actual_version(oid);
SQL
done
```

No rows: go on. If there are rows, the simple answer is the old image
digest. To keep the new image instead, connect to each listed database and
run `REINDEX DATABASE`, which rebuilds every index on text. If it fails
because a unique index finds doubles, stop and go back to the old digest.
Only after the rebuild, run
[`ALTER DATABASE ... REFRESH COLLATION VERSION`](https://www.postgresql.org/docs/17/sql-alterdatabase.html)
for a `database default` row and
[`ALTER COLLATION ... REFRESH VERSION`](https://www.postgresql.org/docs/17/sql-altercollation.html)
for each other row. Both only remove the row. They do not check the indexes.

## Remove the instance

Stop the containers and remove the project's volumes, networks and the
locally built application image. Then remove the bundle digest image.

```bash
"${compose[@]}" --profile setup down --volumes --remove-orphans --rmi local
docker image rm "$bundle_host"
```

The containers write into the private bind directories: audit JSONL files
under `breg/audit/` and `session/audit/`, relay sockets under `relay/`,
`products-relay/`, `functions/` and `doors/`, the
checked `gateway-checked/envoy.json`, and the staged `postgres/schema/` files.
Keep the audit files if you need them, then delete `REFERENCE_CONFIG` with root,
because some files belong to UIDs 999 and 10001. Also delete `REFERENCE_CA`,
`REGISTRY_FUNCTIONS_BUNDLE` and the identity work directory.

To replay the BReg or Casework proof with an attested candidate,
follow the [candidate reference-host replay](../../../release/OPERATIONS.md#replay-the-candidate-reference-host-locally).

## Check browser route parity

The preview CI check probes the declared development gateway routes. It compares
them with the browser API contract mounted through the checked Session and Envoy
configuration. Session and Envoy supply the modules, prefixes and rewrites.
The test's upstream fixtures supply methods, path templates and parameter names.
After Session authorises the caller, Envoy forwards requests that match each
module's prefix. The function module uses the declared registration path as
its prefix. The host accepts POST on the exact relayed path.

Run the check from the repository root:

```bash
npm --prefix clients/typescript ci
cargo build --locked -p registry-session
node --test clients/typescript/preview/tests/route-parity.mjs
```

The check uses `target/debug/registry-session` by default. Set
`REGISTRY_SESSION_BIN` to an absolute path to use a matching binary from another
build directory.

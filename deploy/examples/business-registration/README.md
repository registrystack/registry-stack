# Business registration on the Compose reference host

Run the business-registration preview's compiled function and static page with
Registry Session, Envoy, ThunderID, BReg and PostgreSQL. The application opens
at `https://127.0.0.1:8443/apply/`. Use a disposable project and synthetic
registrars. The example uses production posture and verified TLS with loopback
host bindings.

The browser receives an opaque Session cookie. Envoy checks it and supplies
the registrar's access token on the private function and registry routes.
The function uses that token for the existing BReg Action. BReg applies its
own access profile, issuer, scope and row rules. The Node host has read-only
bundle files and no database or issuer credentials.

## Prepare the deployment inputs

Use Docker Compose v2 on Linux amd64. Set `RECIPE` to the absolute path of this
directory and prepare a fresh private directory for `REFERENCE_CONFIG`. Stage
`breg`, `bregctl` and `registry-session` in `REFERENCE_ARTIFACTS`. Verify the
matching BReg release binaries against their manifest. Use a matching native
Session binary verified against the local candidate's artifact receipt until
Session is available in a numbered release.

Set these inputs in your shell and in a Compose environment file. Use absolute
paths. Set `REFERENCE_UID` and `REFERENCE_GID` if the nonroot owner of these
inputs differs from 1000. Both Envoy relays use this same UID. Each Compose
project needs its own input, audit, checked-config and socket directories.

| Variable | Value |
| --- | --- |
| `REFERENCE_CONFIG` | Private directory with the layout below |
| `REFERENCE_ARTIFACTS` | Directory with the verified executables |
| `BUSINESS_BUNDLE` | Build output of the business-registration preview |
| `BUSINESS_BUNDLE_SHA256` | Runtime file digest of the reviewed preview build |

Generate the preview bundle with the matching preview builder. The recipe uses
its `manifest.json`, `functions/register-business.mjs`, and the three files in
the manifest's `staticOutput` directory, `index.html`, `app.js` and
`service.css`. The page loads its assets by relative URL, so the same page
runs at `/` under `rstack dev` and at `/apply/` here. The digest covers each of
these five files and its relative path. Derive it once from the reviewed build, then
include that value in the instance's input file.

```bash
bundle_host=$(docker build --quiet "$RECIPE")
docker run --rm --network none \
  --mount "type=bind,source=$BUSINESS_BUNDLE,target=/run/bundle,readonly" \
  "$bundle_host" --digest /run/bundle
```

Name the sealed BReg package from that preview project in both BReg inputs.
Follow the [BReg test and package steps](../../../docs/site/src/content/docs/operate/breg.mdx)
with a separate schema-test database. Use the same package and recorded digest
for activation and serving. Set `BREG_PACKAGE_DIGEST` in your shell from the
package receipt.

| Path under `REFERENCE_CONFIG` | Contents |
| --- | --- |
| `app-tls/app.crt`, `app-tls/app.key` | TLS pair with an IP SAN of `127.0.0.1` |
| `issuer-tls/issuer.crt`, `issuer-tls/issuer.key` | TLS pair for `identity.reference.test` |
| `trust/https-ca.pem`, `trust/postgres-ca.pem` | Trust roots for the HTTPS and PostgreSQL certificates |
| `postgres/server.crt`, `postgres/server.key`, `postgres/bootstrap-password`, `postgres/thunderid-password` | TLS pair for DNS name `postgres`, database admin password and ThunderID database password |
| `postgres/schema/` | Four schema files from the pinned ThunderID image, staged below |
| `session/secrets/` | Owner-only `registrar-client` and `audit-key` |
| `breg/runtime/` | [Runtime configuration](breg-runtime.yaml) as `runtime.yaml`, sealed `package/`, and owner-only `secrets/` with the serving database URL, database CA, cursor key and audit key |
| `breg/admin/` | Same runtime file and package, separately staged for the explicit BReg admin commands. Also provide `admin-database-url` and the migration database URL in `secrets/`. |
| `thunderid/bootstrap.yaml` | A copy of [thunderid.yaml](thunderid.yaml), used once with writable backing stores |
| `thunderid/deployment.yaml` | The same ThunderID base plus the generated store settings, used by the issuer after setup |
| `thunderid/bootstrap-secrets/` | `DB_CONFIG_PASSWORD` and `ADMIN_PASSWORD` for the one-shot setup |
| `thunderid/secrets/` | `DB_CONFIG_PASSWORD`, `REGISTRAR_CLIENT_SECRET`, `REGISTRAR_PASSWORD`, and `SECOND_REGISTRAR_PASSWORD` for serving |
| `thunderid/resources/`, `thunderid/front-gateway/`, `thunderid/identity-receipt.json` | Output of identity generation |
| `gateway/envoy.json` | Reviewed complete Envoy configuration from the matching Session CLI |
| `gateway-checked/`, `relay/`, `breg/audit/`, `session/audit/` | Empty private directories owned by the instance UID |

The Session client secret equals `REGISTRAR_CLIENT_SECRET`. Both ThunderID
`DB_CONFIG_PASSWORD` files carry the value in `postgres/thunderid-password`.
The PostgreSQL files must be readable by the image's UID 999 and the
ThunderID secrets by UID 10001. Give private keys and secret files mode 0600.
Use distinct random values for admin, both registrar passwords, database and
audit credentials.
BReg URLs target `postgres:5432`; runtime and migration use different roles and
passwords and point at the same registry database. BReg's CA file carries
`postgres-ca.pem`. Configure the local browser to resolve
`identity.reference.test` to `127.0.0.1` and trust the HTTPS CA.

Generate the issuer inputs with the matching `rstack identity generate thunderid`
command and [identity-deployment.yaml](identity-deployment.yaml). Use the
preview's BReg project and a host-side copy of the BReg runtime file whose
package and secret-provider roots exist and are readable. The private resource
files carry references to the secret names above. Stage the generated
`resources/`, `front-gateway/` and `identity-receipt.json` at the paths in the
table. Merge the generated ThunderID store settings into the serving deployment
file, retaining the supplied `server`, `jwt`, `crypto` and `database` blocks.
The generated issuer, application registration, subject claims and registrar
scope must agree with the BReg and Session files.

Use a matching Session CLI that supports standalone TLS assembly and checked
route export. Generate the complete Envoy file from [session.yaml](session.yaml).
The gateway itself terminates app TLS at `127.0.0.1:8443`. Use
`/run/tls/app.crt` and `/run/tls/app.key` as its TLS paths and these three
distinct private first hops.

| Session route | Upstream | Rewrite |
| --- | --- | --- |
| `/registry/businesses/` | `registry=127.0.0.1:8100` | `/` |
| `/api/functions/` | `functions=127.0.0.1:8300` | `/functions/` |
| `/apply/` | `pages=127.0.0.1:8200` | `/` |

```bash
session=("$REFERENCE_ARTIFACTS/registry-session" --runtime-config "$RECIPE/session.yaml")
"${session[@]}" gateway envoy --posture production \
  --standalone-out "$REFERENCE_CONFIG/gateway/envoy.json" --listen 127.0.0.1:8443 \
  --upstream registry=127.0.0.1:8100 --upstream pages=127.0.0.1:8200 \
  --upstream functions=127.0.0.1:8300 \
  --tls-certificate /run/tls/app.crt --tls-key /run/tls/app.key
"${session[@]}" gateway envoy --posture production \
  --verify-assembled "$REFERENCE_CONFIG/gateway/envoy.json" \
  --route-inventory-out "$REFERENCE_CONFIG/gateway/route-inventory.json" --checked-route businesses
```

Only the `businesses` module supplies the browser's product-client route
inventory. At startup, Compose runs the strict export for `businesses` against
a staged copy of the supplied Envoy file. It installs those exact bytes after
the export succeeds. The startup inventory is temporary. The application and
BReg share the upstream namespace. Session's check listener is in the
separate gateway namespace. The two Envoy relays connect these namespaces over
three private owner-only Unix sockets. The host app port passes TLS through to
the Session-checked gateway.

## Start with empty state

Set `REFERENCE_ENV` to the absolute path of the Compose environment file.
Choose a unique project name. Extract the database scripts before starting
PostgreSQL. The initialization script creates only ThunderID's four databases
and applies the matching schemas as the ThunderID role.

```bash
compose=(docker compose --project-name business-reference \
  --env-file "$REFERENCE_ENV" --file "$RECIPE/compose.yaml")

mkdir -p "$REFERENCE_CONFIG/postgres/schema"
for schema in config:configdb entity:entitydb runtime_transient:runtime_transient runtime_persistent:runtime_persistent; do
  "${compose[@]}" run -T --rm --no-deps --entrypoint cat thunderid-setup \
    "dbscripts/${schema#*:}/postgres.sql" > "$REFERENCE_CONFIG/postgres/schema/${schema%%:*}.sql"
done

"${compose[@]}" up --detach --wait postgres
"${compose[@]}" run -T --rm thunderid-setup

"${compose[@]}" run -T --rm breg-admin provision --posture production \
  --runtime-config /run/breg/runtime.yaml --admin-url-file /run/breg/secrets/admin-database-url
"${compose[@]}" run -T --rm breg-admin apply --posture production --initial \
  --runtime-config /run/breg/runtime.yaml --package /run/breg/package \
  --expected-digest "$BREG_PACKAGE_DIGEST"

"${compose[@]}" up --wait --wait-timeout 60 --build
"${compose[@]}" ps
```

The ThunderID setup job creates the built-in password flow first. The serving
issuer then loads the registrar app and two synthetic users from the generated
resources.
Before BReg starts, a one-shot checks the issuer's HTTPS discovery document and
signing keys from BReg's network namespace.
The setup containers are for fresh state. PostgreSQL data and ThunderID signing
and encryption material live in project-owned volumes. `docker compose stop`
preserves those volumes. Session state is in memory and a Session restart
requires signing in again.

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
Set `REFERENCE_TEST_PASSWORD_DIR` to a private directory containing owner-only
copies of the two synthetic registrar password files. The check pins the
fixture certificates and resolves the issuer to loopback inside Chromium.

```bash
node "$RECIPE/tests/browser.mjs" \
  "$PLAYWRIGHT_MODULE" "$REFERENCE_CONFIG" "$REFERENCE_TEST_PASSWORD_DIR" "$BUSINESS_BUNDLE"
```

The test signs in two distinct registrars for the central office in separate
browser contexts with one BReg audience. Each uses the frozen page to register
a business and reads back its exact BReg Record. The test signs out the first
registrar through a top-level form and verifies that the old session cookie
is refused, the protected page asks for sign-in again, and the second registrar
can still read its Record. It checks application requests for browser-sent
Authorization headers throughout.

Release-candidate smoke wiring, published Session and Coordinator images,
and the `rstack dev` route-parity gate are v0.52 work.

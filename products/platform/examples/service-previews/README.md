# Local service previews

These four synthetic services run independently. Each uses a real BReg and a
managed development PostgreSQL database. The permit-review service also runs
a real Casework and Coordinator. A fifth example,
[Publish birth statistics to DHIS2](dhis2-publisher/README.md), is opt-in and
is not started by the commands below: its README describes how to run it.

Install `rstack`, `breg`, and `bregctl` from the same Registry Stack release.
Run `rstack install session` to add the session service.
The permit-review service also needs `casework`, `caseworkctl`, `coordinator`
and `coordinatorctl` from that release.
Use Node 24 and a local Docker engine. Each starter has an exact npm lock.
Place the matching release's `@registrystack/client` tarball beside that
starter's lockfile as `registry-preview-client.tgz`, then install:

```sh
npm ci --prefix ./medical-renewal
npm ci --prefix ./business-registration
npm ci --prefix ./permit-review
npm ci --prefix ./delegate-invitation
```

The lock matches the tarball by version and SHA-512. The client package supplies
the preview helper and build tools for every example.

From a directory containing clean copies of the examples, start any preview.

```sh
rstack dev start ./medical-renewal
rstack dev start ./business-registration
rstack dev start ./permit-review
rstack dev start ./delegate-invitation
```

Open the URL marked `Application` and choose a test person on the sign-in page.
Use a private window or a separate browser profile to sign in as another person at the same address.
Use the run ID to check or stop the preview.

```sh
rstack dev status RUN_ID
rstack dev stop RUN_ID --clean
```

A clean stop removes the run's managed data. After editing a function or page,
start the example again to build from the updated source.

Every service declares `ui.project: web` and `ui.output: dist`. Preview start
bundles `web/src/page.ts` into `app.js` and copies `web/public` into the run's
owned output. It generates `generated/service.ts`, `generated/routes.ts` and
the server binding inside the run's copy. The page imports the generated
browser client and same-origin function paths. The session service holds each
signed-in person's credentials on the server, sealed in the run's managed
database, so a sign-in outlives a restart of the preview. A clean stop removes
them with the rest of the run's data. The gateway checks the request
against that person's declared routes. Use a trusted workstation
or an isolated runner, trusted project code, and synthetic data.
The numeric loopback listeners are local to the host and reachable by
other processes and OS users there. Gateway headers enforce browser origin
policy and provide no authentication of local processes. The private
function listener also requires an internal gateway handoff and returns 401
to an anonymous function request.

The [browser acceptance driver](../../scripts/test-service-previews.mjs) takes
absolute paths to the installed candidate `rstack`, Playwright's `index.mjs`,
and the matching `@registrystack/client` npm tarball. Install matching Chromium
first. For a source build, run `npm ci` and `npm run build` in
`clients/typescript/`, then use `npm pack` there to produce the tarball.
The source driver pins that local archive in scratch copies before installing.

To assemble delivered examples, run `node prepare-service-preview-locks.mjs
/absolute/client.tgz /absolute/service-previews` from the scripts directory
against clean copies of the starters. It updates the archive version and
integrity, keeps the locked dependency versions, and places the tarball beside
each lock. For candidate smoke, set `RSTACK_PREVIEW_EXAMPLES_DIR` to that
absolute examples directory. Set `RSTACK_PREVIEW_INSTALL_ROOT` and
`RSTACK_PREVIEW_BIN_DIR` to the managed candidate installation's absolute
roots. The driver uses those roots and checks that `npm ci` preserves the
delivered files. Both modes check the browser reads and mutations and managed
database cleanup. For permit-review, the driver signs the applicant and officer
in at one address in separate browser contexts. It also checks that:

- Casework refuses the applicant's decision with 403.
- the Coordinator refuses a completion Casework did not sign with 401.
- the neighbour's origin cannot read the applicant's run.
- the officer's approval finishes the run with the decision recorded in BReg.
- a start the browser rewrites to name the neighbour's application reviews and
  decides only that stored application. It leaves the applicant's own
  application submitted.

The driver takes the Casework and Coordinator binaries from `RSTACK_CASEWORK_BIN`,
`RSTACK_CASEWORKCTL_BIN`, `RSTACK_COORDINATOR_BIN` and `RSTACK_COORDINATORCTL_BIN`,
or from the managed installation. A managed candidate whose release ships no
Coordinator sets `RSTACK_PREVIEW_SKIP_PERMIT_REVIEW=no-coordinator-in-release`.
The driver then reports permit-review as skipped. Any other run fails when
those components are missing.

- [Renew a medical licence](medical-renewal/README.md)
- [Register a business](business-registration/README.md)
- [Apply for a reviewed permit](permit-review/README.md)
- [Invite a delegate](delegate-invitation/README.md)

## Add an example

A new example directory needs:

- its deployed Session route inventory in
  [`route-parity-fixtures.mjs`](../../../../clients/typescript/preview/tests/route-parity-fixtures.mjs).
  The route parity test lists every example directory and fails when one has
  no inventory there.
- an exact npm lock pinned to the client tarball, written by
  [`prepare-service-preview-locks.mjs`](../../scripts/prepare-service-preview-locks.mjs)
  as described above.

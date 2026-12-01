# Local service previews

These two synthetic services run independently. Each uses a real BReg and a
managed development PostgreSQL database.

Install `rstack`, `breg`, and `bregctl` from the same Registry Stack release.
Use Node 24 and a local Docker engine. Install the matching
`@registrystack/client` in each copy you plan to start. In the commands
below, replace `VERSION` with the installed Registry Stack version.

```sh
npm install --prefix ./medical-renewal --save-exact @registrystack/client@VERSION
npm install --prefix ./business-registration --save-exact @registrystack/client@VERSION
```

This creates a lockfile per project. Keep the lockfile with your project and
use `npm ci` for subsequent installs. The package supplies the preview helper
and build tools for both examples.

From a directory containing clean copies of the examples, start either preview.

```sh
rstack dev start ./medical-renewal
rstack dev start ./business-registration
```

Open the URL each command prints. Use its run ID to check or stop the preview.

```sh
rstack dev status RUN_ID
rstack dev stop RUN_ID --clean
```

A clean stop removes the run's managed data. After editing a function or page,
start the example again to build from the updated source.

Both services declare `ui.project: web` and `ui.output: dist`. Preview start
bundles `web/src/page.ts` into `app.js` and copies `web/public` into the run's
owned output. It generates `generated/service.ts`, `generated/routes.ts` and
the server binding inside the run's copy. The page imports the generated
browser client and same-origin function paths. The gateway authorizes browser-origin requests for one synthetic actor.
It keeps that actor's credential on the server. Use a trusted workstation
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
The driver installs that tarball in clean copies of both examples, starts each
preview and checks the browser reads and mutations, managed database cleanup
and authored files.

- [Renew a medical licence](medical-renewal/README.md)
- [Register a business](business-registration/README.md)

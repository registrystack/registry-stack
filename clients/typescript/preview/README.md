# Function generation handover

The initial preview build supplies generation 1 and starts the private
function host and its gateways. The runner keeps the listeners, caller
authorization, pass minting, credential files, and per-call admission
limits. Each function runs in its own Node child and handles calls over IPC.
The child starts with an empty environment and receives
its own bundle and runtime options, including the values of its declared
secrets, the settings for its declared connections, and the internal pass
listener address. A declared PostgreSQL connection can read its CA
certificate. Scoped call passes travel with individual calls. The parent
keeps the run host key and actor credentials out of the child configuration.

## Supervisor interface

- Build the initial preview with `registry-preview build PLAN ARTIFACT_DIRECTORY`.
- For a reload, build into a fresh `generation-<n>` directory directly
  under the run directory. Use `registry-preview build-generation PLAN DIRECTORY`
  for built pages and any function modules, or `registry-preview build-functions PLAN DIRECTORY`
  while the development UI server supplies the pages. The generation carries the ordinary
  `manifest.json` and any bundled `functions/<id>.mjs` files.
  The page gateway also observes a built generation in a preview with no functions.
  The plan supplies the new declaration digest and function limits and keeps
  the identities and wiring that the active run provisioned.
- Write every declared development secret to `secret-<name>` inside the new
  generation directory. Use an owner-only regular file containing the
  secret value as UTF-8. The reader strips one final line ending. The
  manifest carries secret names.
- After the modules, manifest, and secrets are complete, atomically rename
  an owner-only temporary file in the run directory to
  `functions-generation.json`. Its success payload is `{"generation":2}`.
  An absent pointer leaves generation 1 active. Each publication uses a
  strictly increasing integer, including failures.
- A build failure can publish
  `{"generation":3,"error":{"file":"functions/draft/index.ts","line":7,"message":"TS1005"}}`.
  Supply a relative path, a one-based line number, and a diagnostic safe to
  print. The runner keeps serving the active generation and logs the
  diagnostic at publication and on subsequent calls until a generation
  starts successfully.
- The runner checks the pointer every 500 ms. A generation becomes active
  only after every child has initialized. A rejected generation number is
  consumed. Publish a higher number to retry. Keep published directories
  immutable. The private function host must already be configured to
  accept a pointer. A reload cannot provision the first listener or new
  machine caller bindings.

Calls already admitted keep their generation and its declaration digest.
New calls use the live generation. Retired workers remain alive through
their last dispatched call's deadline, allowing response streaming and
work registered with `afterResponse` to finish.

On Linux, the runner uses the Bubblewrap sandbox when it can start with the
required namespaces. Otherwise an ordinary start runs the same Node IPC child
without a sandbox. The unsandboxed child runs as your user and can read this
run's local credentials. `rstack dev start` and `rstack dev status RUN_ID`
each show that notice once per output.

`rstack dev start --strict` serves the built UI and requires a working
sandbox for functions. If the sandbox is unavailable, strict mode reports
what is missing and refuses to start the functions. Page-only runs need no
Bubblewrap. Function reload and last-good behaviour are the same in both modes.

The builder records project-local source inputs used by the bundled function
outputs in `function-inputs.json`. The supervisor watches these paths along
with `service.yaml`, `dev.yaml`, the function tree, and the declared secret
fixtures. The runner atomically writes `functions-active.json` after a
successful activation or a startup refusal. It records `generation`,
`attempted`, `lastReload` (Unix seconds, or null), and `startupFailed`.
The supervisor reports the acknowledged generation. With
`rstack dev start --no-watch` it sets `RSTACK_PREVIEW_NO_WATCH=1` for the
runner and skips publication.

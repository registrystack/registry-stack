# Compare four Rust services in one process and separately

Use this harness to check and measure BReg, Casework, Notifications and Evidence running together.
The [`registry-compact` host](../../crates/registry-compact/src/main.rs) runs the selected products in one process.
Each product has its own thread and its own Tokio runtime.
Each keeps its own listener, authentication, authorisation, audit and storage.
Calls between products still use HTTP.
The existing standalone servers remain available.
The entry point is the service's existing `service.yaml`.
The harness prepares temporary projects, a declaration and runtime files for the selected workload.

The host runs in production posture unless you pass `--development`.
This harness prepares synthetic data and passes `--development`, except in the [production checks](#check-the-products-in-production-posture).
**Give the harness only disposable test data and keys.**

Sharing a process trades isolation for fewer processes.
Every product in a process can potentially access that process's memory and credentials, including Evidence signing authority.
A crash of the process ends all of them.
When one product cannot start or fails later, the host starts that product again while the others serve.
It keeps trying without an attempt limit and waits longer after each failure, up to 60 seconds.
A refused file, setting or package stops the whole host before any product starts.
On SIGTERM or Ctrl-C each product drains within its own limit.
Repeating the signal does not shorten the drain.
Startup is concurrent and can have effects before the last service is ready.
The harness waits for every service before sending the workload.
It cannot detect every hang, fence duplicate owners or make a cutover atomic.

| Layout       | Rust processes per copy | What it measures                                                                   |
| ------------ | ----------------------: | ---------------------------------------------------------------------------------- |
| `standalone` |                       4 | Today's separate server executables                                                |
| `split`      |                       4 | One copy of the combined executable per product, including shared executable pages |
| `compact`    |                       1 | All four products in one process, each on its own runtime                          |
| `isolated`   |                       2 | Three products together and a separate process for Evidence                         |

All processes run under one test account.
The last layout measures the cost of a separate process.
A real signing boundary also needs separate identities, mounts, credentials and network permissions.

## What decides which products run?

The host reads the [service compiler's plan](../../crates/registry-platform-config/src/service_compiler.rs) without development settings.
It starts every supported product declared under `products`, including Evidence when present.
An unsupported product refuses startup unless you explicitly select a supported subset.
For an example of the syntax, see the [permit service](../../products/platform/examples/service-previews/permit-review/service.yaml).
The benchmark [assembles its own declaration](inventory.py) against the actual test projects.

For a prepared service in production posture, the shortest invocation is

```bash
"$bins/registry-compact" /path/to/service.yaml
```

Add `--development` before the path when the runtime files use development-only settings.
In production posture the host refuses such a setting and names the product.
The project directories need their native project files and an already prepared `runtime.yaml` each.
The command does not build packages, apply migrations, create identities or start a database.
The following options let the same declaration support several process layouts.

- Repeat `--only breg`, `--only casework` and so on to narrow the selection for one process.
  Start the other products separately if the service needs them.
  Keep existing service addresses and stop the previous owner before switching.
- Use `--runtime breg /absolute/path/runtime.yaml` to point to an operator-prepared file for a selected product.
  This cannot add a product.
  Multiple BReg or Evidence instances in one selection are unsupported.
- Use `--workspace-root /absolute/path` for projects outside the service directory but inside a shared workspace.
- If the service declares functions, run the separate Functions host and acknowledge it with `--external-functions`.
  This flag does not check its reachability or start it for you.

Keep the prepared inputs fixed while the service runs.
Use `--inspect` before the path, and before `--development` if you pass it, to check the project inputs against each native package and print a JSON inventory without opening the listeners.
The report gives the posture and `stopSeconds`, the longest time the host needs to stop.
It is `null` when a product named in `stopsWithoutLimit` runs, because Evidence finishes an answer however long that takes.
Give the container or service manager at least that long before it kills the process.
The inspector compares the packaged inputs for BReg and Casework, the declared Notifications templates and providers, and the compiled Evidence definitions.
The host requires distinct loopback addresses and separate writable audit files.
At most one product per process can audit to standard output, the others need a file.
The products still check credentials, database state and policy at startup.
For plan review, local ownership checks and the Docker test image, see the [development launcher](DEVELOPMENT.md).

For existing development projects that declare `products` in `dev.yaml`, move that mapping intact to the sibling `service.yaml` and remove the old mapping in the same change.
Keep the existing names and relative paths.
The development runner accepts either location and refuses duplicates.
The compact host never starts a product on the authority of `dev.yaml`.
Keep local test people, issuer settings, mock sources and scripted journeys in `dev.yaml`.
Production credentials, listener addresses and database settings remain deployment inputs.
After a declaration changes, regenerate and review any artifacts pinned to its digest.

## Build and check the example

Use a clean checkout on Linux or macOS, the workspace Rust toolchain, uv with Python 3.13, and PostgreSQL server and client tools on your path.
Run as an unprivileged user.
Set `TMPDIR` to a short, private absolute path without symbolic links or group-writable ancestors.
The scripts create a fresh loopback PostgreSQL cluster, separate databases and runtime roles for the three PostgreSQL clients, a local Evidence source and synthetic identities.
They remove their temporary fixtures on normal exit.
Keep any files left by an interrupted run private.

From the repository root, build all variants together with the same optimisation settings.
These flags shorten the build and differ from the release profile.
Omit them to measure what a release would use.

```bash
export CARGO_PROFILE_RELEASE_OPT_LEVEL=2 CARGO_PROFILE_RELEASE_LTO=false
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
. scripts/cargo-runtime-library-path.sh
registry_cargo_build "$PWD" --locked --release \
  -p registry-breg -p registry-bregctl -p registry-casework -p registry-caseworkctl \
  -p registry-evidence -p registry-evidencectl \
  -p registry-notifications -p registry-notificationsctl -p registry-compact \
  --features registry-breg/runtime --bins
bins="${CARGO_TARGET_DIR:-target}/release"
lab=prototypes/compact
uv run --frozen --project "$lab" python "$lab/qualify.py" --binaries "$bins"
uv run --frozen --project "$lab" python "$lab/qualify_installation.py" --binaries "$bins"
uv run --frozen --project "$lab" python "$lab/qualify_installation.py" --binaries "$bins" --native
```

The launcher tests compare all placements against the same durable work, refuse changed inputs and an occupied listener, and check each native server without a service declaration.
They also stop and restart Evidence under its own supervisor in every layout that keeps it separate.
The three peers must continue answering authenticated requests while the issuer is offline.

Qualification starts BReg from a service file alone, then deliberately kills its own four-product child while a review is open.
It checks excluded listeners, an undeclared product in `dev.yaml`, conflicting binds, wrong callers, a scoped BReg read, replay, a Notifications receipt and signed Evidence.
Staff finish the original task after restart and the standalone server must return the same decision.
Endpoints stay fixed across changes of placement.
The harness never runs two owners against a store at once.

## Check the products in production posture

[production_compact.py](production_compact.py) runs all four products in one `registry-compact` process without a posture flag.
PostgreSQL uses verified TLS, Evidence reads a synthetic HTTPS register and a test Transit service signs its answers.
Run the check in a container on an internal Docker network, because the register listens on the container's private address.
The container needs PostgreSQL 17 tools, Python 3.13 with the lab dependencies and the release binaries.
Use a short, private `TMPDIR`.

```bash
python "$lab/production_compact.py" --bin-dir "$bins" --work-root "$TMPDIR" \
  --isolated-source-ip "$private_ip"
```

The check requires

- a refusal that names the product for a development-only setting in each of the three PostgreSQL runtime files and for an Evidence package with local assurance
- a signed answer that the native verifier accepts, with its access and release records
- HTTP 401 from every product for a call without a token, and no sibling routes on the Evidence listener
- a scoped BReg read, a Casework task and a Notifications receipt
- one audit journal per product without tokens or source values.

The compact check starts the host without the signing service.
The other three must become ready and work, the log must say that Evidence cannot sign, and Evidence must sign in the same process once the service is there.
It then stops the signing service.
Evidence must answer 503 without content while the other three stay ready and keep working in the same process.
After the signing service returns, Evidence must sign again without a restart.
Append `--layout standalone` to run the same checks against the four native servers.

The issuer, register and signing service are test fixtures on one machine.
This does not test the operator's network policy, signer permissions, sustained load or recovery from a database failure.

## Check the separate production processes

The [serving executable](../../release/SERVICE-RUNTIME.md) starts one product
per process in production posture. These checks use disposable inputs and
the existing native tools. Keep the same build flags and tools as above,
use PostgreSQL 17 with TLS support, and unset `REGISTRY_STACK_POSTURE`.

```bash
registry_cargo_build "$PWD" --locked --release -p registry-service-runtime --bin registry-service-runtime
uv run --frozen --project "$lab" python "$lab/production_breg.py" --bin-dir "$bins" --work-root "$TMPDIR"
uv run --frozen --project "$lab" python "$lab/production_probe.py" --bin-dir "$bins" --work-root "$TMPDIR"
```

The first check writes a record through the serving executable, stops it,
starts native BReg on the same database and verifies the revision and
jurisdiction checks. The second checks Evidence discovery, denials,
audit and shutdown. To check a signed answer, run the second command in an
isolated test container and append `--isolated-source-ip "$private_ip"`.
Set `private_ip` to that container's own private IPv4 address. The test
starts a synthetic HTTPS source there and uses a test signing service on a
private socket. Do not expose that network or use institutional keys.

### Check the serving image with a signed answer

Use the local Docker image ID from the [serving image verification](../../release/SERVICE-RUNTIME.md).
Use a Docker engine with volume subpaths and set `fixture_image` and
`python_root` as in the [fixture requirements](DEVELOPMENT.md#verify-image-behavior-and-storage).
Set `bins` to matching Linux builds of `evidence` and `evidencectl`.
Use the same architecture for all of these inputs. Both images must already
be local, with full `sha256:` IDs. Set `image` to the serving image ID.

```bash
uv run --frozen --project "$lab" python "$lab/production_image.py" \
  --image "$image" --fixture-image "$fixture_image" \
  --binaries "$bins" --python-root "$python_root"
```

The check creates an internal Docker network without published ports.
If the engine has no automatic pool available, add `--subnet` with an
unused private IPv4 subnet. The fixture hosts the issuer, HTTPS register
and test Transit proxy. It moves the private keys outside the shared
directory before starting the serving container. Only the audit directory
is mounted for writing. The check verifies the signed answer, refusals,
shutdown and matching access and release records. The two containers share
a network namespace for this test. Verify the operator's network policies
and signer permissions separately.

### Check a synthetic permit review

Append `--permit-review` to the image command to exercise the Evidence
question with a synthetic approval and rejection.


The runner tests the [permit fixtures](permit-review.yaml), packages a
temporary Evidence project and keeps the signed adult check. The ordinary
caller must get HTTP 403 for the permit question before any source read.
With the permit grant, Evidence must sign one Boolean per application,
true for the synthetic approval and false for the synthetic rejection.
The verifier checks the signer, audience, request nonce, revision and
independently calculated subject binding. The runner checks each release
against the assertion ID, signing key, concept and corresponding access
operation. It checks that source outcomes, application IDs and private
test notes stay out of answers, refusal bodies and audit records. The
signing service and identity provider are disposable test fixtures.

## Measure a fixed arrival rate

```bash
uv run --frozen --project "$lab" python "$lab/bench.py" --binaries "$bins" \
  --pairs 8 --budget 10 --clients 8 --cycles 140 --rate 100 --warmup 20 --idle 1 \
  > "$TMPDIR/compact-results.jsonl"
uv run --frozen --project "$lab" python "$lab/summary.py" < "$TMPDIR/compact-results.jsonl"
```

This runs in development posture.
[production_bench.py](production_bench.py) takes the same options and measures production posture, with verified TLS to PostgreSQL, an HTTPS register and the test Transit service.
Run it in the container of the [production check](#check-the-products-in-production-posture) and add `--isolated-source-ip`.

Each block runs every selected layout once, rotating and reversing order.
By default each trial seeds fresh stores with the selected layout and then restarts the servers.
One cycle reads a record, an open task and a receipt and requests a new signed Evidence answer.
The client checks the reply shape, nonce and disclosure on every Evidence call and uses the independent verifier before and after load.
Each operation opens a fresh loopback connection.
The latency clock includes delays in scheduling a request.
Each measured operation covers just one part of an application journey.

- Compare `compact` with `split` to isolate the effect of sharing a process.
  Compare `split` with `standalone` to see what changes just by sharing the executable.
- `--budget 10` divides ten Tokio workers per copy across its processes.
  Omit it for automatic sizing, or use `--threads 2` for two per process.
  OS thread counts include other workers.
- Omit `--rate` to let clients issue the next request as soon as one finishes.
  Add `--evidence-clients 4` to a fixed-rate run to keep four extra signing clients busy.
  Compare peer latency alongside completed extra calls per second.
- Use `--copies 10` for ten independent installations with ten database clusters.
  `--reuse` keeps those seeded stores across trials to reduce setup time.
  It permits state to accumulate, so keep that result separate from fresh trials.
- Use `--products breg --layouts standalone compact` to measure one register alone.
- Without either worker option, a native server starts one Tokio worker per CPU and `registry-compact` starts two per product.
  Set `TMPDIR` to a disk, not a memory file system, when you measure.

The summary gives medians and the minimum, median and maximum percentage changes within paired blocks.
A negative change means a lower value in `compact`.
The first line of the summary gives the range of the machine's load average.
Compare platforms separately.
The harness sums proportional set size on Linux and physical footprint on macOS.
On Linux it also sums private memory, the pages no other process maps.
It samples about every 100 ms during load, so a brief peak can be missed.
The Linux database subtotal includes the postmaster and its backends at the settled reading.
Client and mock processes, containers, the gateway and Kubernetes overhead are outside these totals.
If any trial fails or samples are missing, fix the reported prerequisite or increase the trial length and rerun the comparison into a new file.

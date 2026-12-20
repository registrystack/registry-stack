# Run a prepared service in development

Use one local image ID to run a separate container for each selected product.
Each invocation takes the same `service.yaml` and one `--only` argument.
The [host](../../../crates/registry-compact-bench/host.rs) supports BReg, Casework,
Coordinator, Messaging and Evidence. The standalone product images remain available.
This experiment has no release image or production posture. Use disposable inputs only.
For one production process per product, see the separate
[serving image and deployment procedure](../../helm/registry-stack/README.md#one-serving-image-with-separate-processes).

## Review one service before starting it

Use [deployment.py](deployment.py) with Python 3.11 or later on a Unix development host.
It starts prepared runtimes. Keep the project checkout, binaries and operator inputs trusted and read-only throughout review and execution.
Prepare the native packages, apply migrations and activate the products first.
A service with no Functions needs no Node installation.

Start from the [build and qualification instructions](../../../prototypes/compact/README.md#build-and-check-the-example).
The build produces the individual programs, the common executable and a read-only inspector in that executable.
Even the `standalone` layout needs the inspector when using this launcher.
You can still run the individual servers directly without it.

For the shortest repeatable test, run the following from the repository root with `bins` set to your native build output.
It creates a private service, prepares all five runtimes and a temporary PostgreSQL cluster, exercises placement changes and removes its fixtures.

```bash
lab=prototypes/compact
uv run --frozen --project "$lab" python "$lab/qualify_installation.py" --binaries "$bins"
```

For a prepared service, set `service` to the path of your `service.yaml`.
Set `runtime_dir` to the absolute private directory with one `PRODUCT/runtime.yaml` per declared product.
Keep secret files out of the source tree.
Set `bins` to the build output directory.

```bash
installer=deploy/examples/service-runtime/deployment.py
python3 "$installer" plan --development "$service" --binaries "$bins" \
  --runtimes "$runtime_dir" --layout split
```

The inspector reads the service inventory without `dev.yaml`.
It checks the native projects and prepared packages, Coordinator workflow bindings, loopback listeners and file audit destinations.
The service may reference multiple workflows served by one Coordinator runtime.
Use a single instance of each other product.
For other directory layouts, replace `--runtimes` with repeated `--runtime PRODUCT /absolute/runtime.yaml` arguments.

Review the project names, addresses, executable and package digests, placement and optional Functions host.
Set `approved` to the top-level `digest` you accepted.
If anything changes, inspect the new plan before accepting it.

```bash
python3 "$installer" run --development "$service" --binaries "$bins" \
  --runtimes "$runtime_dir" --layout split --approved "$approved"
```

A successful start prints `Ready on loopback` when each selected product answers `/ready`.
Check an authenticated request before admitting callers.
Stop the supervisor with Ctrl-C before replacing a layout.
Re-run the previously reviewed command to return to that layout, using the same endpoints and durable state.
A changed input or failed ownership check requires investigation before starting another copy.

| Layout                 | Running Rust processes for a five-product service                  |
| ---------------------- | ------------------------------------------------------------------ |
| `standalone` (default) | Five separate product executables                                  |
| `split`                | Five independent invocations of the common executable              |
| `isolated`             | BReg, Casework, Coordinator and Messaging together, Evidence alone |
| `compact`              | One experiment with all five and disposable signing keys only      |

Run one supervisor per unit when processes need independent restarts.
Use the same approved command with `--unit` followed by a name from `units`.
With no selection the supervisor stops its group if a child exits.
A cooperating supervisor locks each runtime file before launching.
It passes each product process only the file descriptors for its own group.
These advisory locks cover the same files on one host.
A copied runtime, direct product startup or another machine can bypass them.
They provide no database fencing.
The socket check releases its sockets before the servers bind, so a bind race can still abort startup after other workers have started.

### Include a Registry Function

The supported test case is the [permit digest](../../../products/platform/examples/service-previews/permit-review/functions/digest-application).
It allows only Coordinator calls and grants no product access to the handler.
Follow the [Node 24 setup](../../../prototypes/compact/README.md#run-a-registry-function-alongside-the-five).
Declare the function in `service.yaml` and prepare Coordinator's `digester` connection with a fixed loopback URL and a private `hostKeyRef`.
The planner includes the checked bundle and host hashes.
It refuses unrecognised handlers and grants.
Run `--unit functions` separately for independent restarts.
Pass the same disposable development key through a private stdin pipe and close the pipe without a trailing newline.
Use no command-line argument or environment variable for the key.

```bash
uv run --frozen --project "$lab" python "$lab/qualify_installation.py" --binaries "$bins" --functions
```

This test exercises the direct development connection.
Production calls still require the existing gateway and Session controls in the [reference deployment](../business-registration/README.md).
The digest lets a local operator detect a changed plan.
It gives no signature, secret-version guarantee or isolation between processes sharing a user account.
Keep production signing authority outside this experiment.

## Build and test the image offline

Start with the [Linux example build](../../../prototypes/compact/README.md#build-and-check-the-example)
for your Docker engine's architecture. Use a local Docker engine with the Debian
trixie digest pinned in [build.sh](build.sh) already cached. Run these commands
from the repository root with `bins` set to the Linux release output directory.

```bash
example=deploy/examples/service-runtime
host="$(realpath "$bins/examples/compact")"
bash "$example/test-image.sh" "$host"
```

The test builds the image and prints its local ID. It checks the non-root
entrypoint and runs each check without network access on a read-only root.
The [permit preview](../../../products/platform/examples/service-previews/permit-review/service.yaml)
has no prepared runtime files. BReg and Casework must each stop at their own
missing file. The host must also refuse an undeclared product and a missing
`--development` flag. These checks cover packaging and selection. They do not
exercise a live database, product endpoints or a credential boundary.

To build alone, run `image="$(bash "$example/build.sh" "$host")"`.
The helper mounts just the executable and Dockerfile into a disposable container.
It sends those files, the glibc loader, libc, libm and libgcc_s to Docker as a tar
stream. The resulting image starts from scratch and runs as `65532:65532`.
It has no shell, system CA bundle, project files or credentials. Supply any
required trust roots through the product's runtime configuration.

### Verify image behavior and storage

The [live image test](../../../prototypes/compact/image_trial.py) needs a Docker engine with volume subpath support, a local PostgreSQL 17 image and Linux binaries for the engine architecture.
Set `fixture_image` to the full local image ID of a Debian-based PostgreSQL 17 image with UID and GID 999.
Set `python_root` to an offline Linux Python distribution with one `*/bin/python3.13` interpreter, its standard library under that installation and the lab dependencies under `lib/` at the root.
Use disposable inputs only.

```bash
image="$(bash "$example/build.sh" "$host")"
uv run --frozen --project "$lab" python "$lab/image_trial.py" \
  --image "$image" --fixture-image "$fixture_image" \
  --binaries "$bins" --python-root "$python_root" \
  --layout split isolated compact
uv run --frozen --project "$lab" python "$lab/image_size.py" --binaries "$bins"
```

The test runs on a private loopback network with no published ports.
It checks authenticated replies from all five products, an incorrect caller, a Coordinator read through BReg and a signed Evidence answer across placements.
The fixture alone mounts PostgreSQL data.
Each candidate uses the fixture account and shares the synthetic service tree, including test credentials.
This verifies the entrypoint and service behavior. Qualify credential isolation separately.

The [size comparison](../../../prototypes/compact/image_size.py) builds local untagged images of the same binaries using the same scratch recipe.
It sums the layers listed by Docker's saved manifests, counting identical layers once.
This excludes metadata and measures neither a registry download nor build time.
The Docker engine retains the local images after both tests.

## Choose the process

The entrypoint passes arguments straight to the host. For example, these are
the arguments after the image ID for two independent invocations.

```text
--development /service/service.yaml --only breg --runtime breg /run/breg/runtime.yaml
--development /service/service.yaml --only casework --runtime casework /run/casework/runtime.yaml
```

Mount the declaration and referenced project sources read-only at `/service`.
Keep private runtime files outside that tree. Give each container only its own
runtime file, packages, credentials, writable audit storage and required network
access. Use distinct database roles and stop the previous owner before switching.
If the declaration includes functions, run the separate Functions host and add
`--external-functions` to each invocation. Omitting `--only` requests all declared
products in one process and shares access to every mounted credential.

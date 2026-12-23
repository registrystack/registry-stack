# Run the compact launcher with disposable data

Compare [process layouts](README.md) using the same `service.yaml` and prepared runtimes.
The [`registry-compact` host](../../crates/registry-compact/src/main.rs) runs in
production posture by default. This launcher is a test tool and always passes
`--development`. Give it only disposable credentials, signing keys and data.
For one production process per product, follow the
[serving image and deployment procedure](../../deploy/helm/registry-stack/README.md#one-serving-image-with-separate-processes).

## Review one service before starting it

Follow the [build and qualification instructions](README.md#build-and-check-the-example) to set `lab` and `bins` and try each layout on a temporary PostgreSQL cluster.
The [launcher](deployment.py) needs Python 3.11 or later on Unix and the compact inspector, whichever layout you choose.
The default `compact` layout runs all the declared products, including Evidence, in one process.
Name `--layout isolated` to keep Evidence in a process of its own, so that code in another product cannot reach its signing access.
You can also run the individual servers directly. Only Functions need Node.
A version manager's Node shim on your path works, and the plan records the digest of the Node executable behind it.

For your own test service, prepare the native packages, apply migrations and activate the products first.
Keep the checkout, binaries and inputs trusted and read-only throughout review and execution.
Set `service` to the path of your `service.yaml`.
Set `runtime_dir` to the absolute private directory with one `PRODUCT/runtime.yaml` per declared product.
Keep secret files out of the source tree.

```bash
python3 "$lab/deployment.py" plan --development "$service" --binaries "$bins" \
  --runtimes "$runtime_dir" --layout split
```

The [inspector](README.md#what-decides-which-products-run) checks the inventory, packages, workflow bindings, listeners and audit destinations without `dev.yaml`.
For other directory layouts, replace `--runtimes` with repeated `--runtime PRODUCT /absolute/runtime.yaml` arguments.

Review the project names, addresses, executable and package digests, placement and optional Functions host.
Set `approved` to the top-level `digest` you accepted.
If anything changes, inspect the new plan before accepting it.

```bash
python3 "$lab/deployment.py" run --development "$service" --binaries "$bins" \
  --runtimes "$runtime_dir" --layout split --approved "$approved"
```

A successful start prints `Ready on loopback` when each selected product answers `/ready`.
Check an authenticated request before admitting callers.
Stop the supervisor with Ctrl-C before replacing a layout.
It gives its processes up to six minutes to drain, which covers the longest shutdown grace a BReg runtime can configure, then kills any that remain and reports an unclean shutdown.
Press Ctrl-C again to end the drain early. The launcher passes the request on and allows ten more seconds.
Re-run the previously reviewed command to return to that layout, using the same endpoints and durable state.
A changed input or failed ownership check requires investigation before starting another copy.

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

The supported test case is the [permit digest](../../products/platform/examples/service-previews/permit-review/functions/digest-application).
It allows only Coordinator calls and grants no product access to the handler.
Follow the [Node 24 setup](README.md#run-a-registry-function-alongside-the-five).
Declare the function in `service.yaml` and prepare Coordinator's `digester` connection with a fixed loopback URL and a private `hostKeyRef`.
The planner includes the checked bundle and host hashes.
It refuses unrecognised handlers and grants.
Run `--unit functions` separately for independent restarts.
Pass the same disposable development key through a private stdin pipe and close the pipe without a trailing newline.
Use no command-line argument or environment variable for the key.

The Functions test uses a direct development connection.
Production calls still require the existing gateway and Session controls in the [reference deployment](../../deploy/examples/business-registration/README.md).
The digest lets a local operator detect a changed plan.
It gives no signature, secret-version guarantee or isolation between processes sharing a user account.
Keep production signing authority out of this launcher.

## Build and test a minimal image offline

This image only serves these tests. The
[serving image](../../release/docker/Dockerfile.registry-compact) has its own
build. Start with the [Linux build](README.md#build-and-check-the-example)
for your Docker engine's architecture. Use a local Docker engine with the Debian
trixie digest pinned in [build.sh](build.sh) already cached. Run these commands
from the repository root with `bins` set to the Linux release output directory.

```bash
lab=prototypes/compact
host="$(realpath "$bins/registry-compact")"
bash "$lab/test-image.sh" "$host"
```

The test builds the image and prints its local ID. It checks the non-root
entrypoint and runs each check without network access on a read-only root.
The [permit preview](../../products/platform/examples/service-previews/permit-review/service.yaml)
has no prepared runtime files. BReg and Casework must each stop at their own
missing file. The host must also refuse an undeclared product and a missing
declaration. These checks cover packaging and selection. They do not
exercise a live database, product endpoints or a credential boundary.

The helper mounts just the executable and Dockerfile into a disposable container.
It sends those files, the glibc loader, libc, libm and libgcc_s to Docker as a tar
stream. The resulting image starts from scratch and runs as `65532:65532`.
It has no shell, system CA bundle, project files or credentials. Supply any
required trust roots through the product's runtime configuration.

### Verify image behavior and storage

The [live image test](image_trial.py) needs a Docker engine with volume subpath support, a local PostgreSQL 17 image and Linux binaries for the engine architecture.
Set `fixture_image` to the full local image ID of a Debian-based PostgreSQL 17 image with UID and GID 999.
Set `python_root` to an offline Linux Python distribution with one `*/bin/python3.13` interpreter, its standard library under that installation and the lab dependencies under `lib/` at the root.
Use disposable inputs only.

```bash
image="$(bash "$lab/build.sh" "$host")"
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

The [size comparison](image_size.py) builds local untagged images of the same binaries using the same scratch recipe.
It sums the layers listed by Docker's saved manifests, counting identical layers once.
This excludes metadata and measures neither a registry download nor build time.
The Docker engine retains the local images after both tests.

## Choose the process

The entrypoint passes arguments straight to the host. For example, these are
the arguments after the image ID for two independent invocations. Leave out
`--development` to run in production posture.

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

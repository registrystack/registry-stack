# Registry Flow from source

Registry Flow checks process files and decision tables, packages the reviewed
sources, and runs a checked package against installed products. This preview
uses a local development host. It does not include production deployment or
release artifacts.

## Check a project offline

With the installed CLI, start at [Configure a service offline](authoring.md).
The [report schema](generated/authoring/report.v1alpha2.schema.json) includes
[starter output](examples/ctl-report/init-v1alpha2.json) and
[repair diagnostics](examples/ctl-report/approval-source-v1alpha2.json).
The [target schema](generated/authoring/target.schema.json) describes the
operator snapshot for an offline comparison.

From the repository root, use the pinned Rust toolchain and Cargo lockfiles.
Choose an installation directory that you own. The installer links the commands
to this checkout's build output.

```sh
export FLOW_BIN="$HOME/.local/registry-flow/bin"
scripts/install-local.sh --only flow-checker --profile dev --install-dir "$FLOW_BIN"
export PATH="$FLOW_BIN:$PATH"
flow check products/flow/examples/quote --deny-warnings
flow test products/flow/examples/permit --format json
```

After installation you can copy the `flow` executable and a project directory
to a separate machine with a compatible system runtime. The checker uses the
provider exports in that directory. The permit examples simulate issuance,
refusal, a missing input and an unlisted value. They create no permit.

See the [checker guide](../../crates/registry-flow-core/README.md) for a
blank project, package verification and comparing changes.
To try a callable and a 14-day wait, follow
[Review and reuse a procedure](procedures.md).

## Configure a service

Follow [Configure a question for an office](owner-exports.md) to start with
native register and office definitions, change the policy version, review
the exported operations and run the exact package through a local host.
The [installed activity guide](activities.md) describes the checked inputs,
owner checks, results, replay rules and examples for each operation.

## Run a local permit decision

Install the [integration prerequisites](integration/README.md), including
PostgreSQL 17 with PostGIS. Run as a regular user. Set `FLOW_PG_BIN` to the
directory containing the PostgreSQL 17 server tools. With that toolchain's
`pg_config` on your path, run these commands from the repository root.
On macOS, install the Xcode command line tools and Python 3. Keep the
`.flow-fips-*` links and Cargo build directories alongside this local build.
The installer and integration build prepare the executables for the system
loader. Re-run both commands if you rebuild directly with Cargo.

```sh
export FLOW_PG_BIN="$(pg_config --bindir)"
export FLOW_BIN="$HOME/.local/registry-flow/bin"
scripts/install-local.sh --only flow --profile dev --install-dir "$FLOW_BIN"
products/flow/integration/build.sh
python3 -u products/flow/integration/hosted.py permits --flow-bin-dir "$FLOW_BIN" --bin-dir "${CARGO_TARGET_DIR:-$PWD/target}/debug"
```

The launcher creates disposable databases and local identities. A clerk
submits each application to Base Registry. A service reads the submitted
revision. A separate Casework officer claims and decides the task. A worker
uses that decision to request conditional issuance. The launcher checks the
original decision identifiers and reads back the two permits through an
inspector profile. The other four submissions must produce no permits.
The services stop when the command finishes.

Use the [hosted journeys](integration/README.md#hosted-journeys) to try
signed redelivery, address notifications, certificates and timed permits.
The certificate exercise starts Casework, Render, Document Store and
Messaging without a register. Its local HTTP verifier and SMS gateway are
test endpoints. The timed exercise checks the deadline returned by Casework.
An elapsed local timer alone cannot establish expiry.

## Operate a development host

`flow-runtime` serves standalone decisions. Use `flow-host` when a checked
project needs product operations or a signed event source. Keep credentials
and service endpoints in a trusted installation outside the project.
Start with the [runtime guide](../../crates/registry-flow/README.md),
the [installation schema](generated/installation/installation.v1alpha1.schema.json)
and the [disposable host example](integration/hosted.py).

Before replacing an earlier preview, [check for breaking changes](CHANGELOG.md#unreleased).
If the new host cannot load the prior package or reproduce its bindings,
pause new admissions, finish open runs and reconcile outstanding deliveries
on the active version. Keep its workers running until that work is complete.
Verify the rebuilt package and the updated installation separately, then
follow the [upgrade procedure](../../crates/registry-flow/README.md#upgrading-an-installation).
Stop all writers and prevent restarts before running migrations.

Use absolute configuration paths. Run `migrate`, inspect `plan`, then provide
the independently approved plan digest and the operator identifier to
`apply`. Start `serve` with the same configuration and identity. Check the
binding revision, package digest, database identity, retention periods and
active predecessor after every configuration change.

Give `plan`, `apply` and `serve` the same `--prior` runtime path for each
earlier deployment needed by a run in `inventory.open`. This includes
cancelled runs with reason `delivery-unknown`. Keep the original runtime
until those deliveries are reconciled. The host checks these runtimes
against the proposed installation and current grants. If the original
bindings cannot be reproduced, finish open runs and reconcile unknown
deliveries on the active version before changing the installation. Inspect
a fresh plan before retrying.

The runtime has its own Cargo workspace and lockfile. To check both dependency
graphs and the installed host, run

```sh
python3 products/flow/scripts/check_dependency_direction.py
cargo test --locked -p registry-flow-core -p registry-flowctl --all-features
cargo test --locked --manifest-path crates/registry-flow/Cargo.toml --workspace \
  --features registry-flow/schema,registry-flow-host/schema
```

Some database tests need a separate disposable PostgreSQL instance. See
the runtime guide for the test variables and the integration guide for
checks that launch their own services.

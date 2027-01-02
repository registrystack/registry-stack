# Registry Booking

Registry Booking gives a registry a coordinated booking surface: published openings, exact-time
offerings over interchangeable resource pools, published arrival windows with channel subquotas,
holds, and accountable bookings, over PostgreSQL 17 or newer.

The runtime is `crates/registry-booking`. The source-neutral model and evaluators live in
`crates/registry-booking-core`. Adopter tooling is `crates/registry-bookingctl`
(`bookingctl`), and the bounded Rust client is `crates/registry-booking-client`.

Concepts, configuration, operation, and the security model are on the documentation site:

- [Registry Booking overview](https://docs.registrystack.org/start/booking/)
- [Author a Booking policy](https://docs.registrystack.org/configure/booking/)
- [Deploy and operate Registry Booking](https://docs.registrystack.org/operate/booking/)
- [Registry Booking configuration reference](https://docs.registrystack.org/reference/booking-configuration/)
- [Registry Booking task grants](https://docs.registrystack.org/reference/booking-task-grants/)
- [Registry Booking API](https://docs.registrystack.org/reference/apis/registry-booking/)

Use a fresh installation for v0.63.0 and for v0.64.0. Keep holds and appointments on their original installation.
To reuse an authored Scheduling project,
follow the [Booking source and client changes](CHANGELOG.md#unreleased).

## Start a development run

Install the product with `rstack install` or set the binary overrides for a source build.
See [Build from source](https://docs.registrystack.org/configure/run-a-project-with-rstack-dev/#build-from-source) for the override names. Start Docker before running the example.

```sh
bookingctl init ./counter --template standalone-exact-time
rstack dev start ./counter
```

Copy the run ID and loopback URL from the report. Ask for the starter reader’s token
and use the header file the command prints.
Set `RUN` and `ORIGIN` to those reported values before running the commands.
Set `HEADERS` to the header file path before calling curl.

```sh
rstack dev token "$RUN" --as reader
curl --fail --header @"$HEADERS" "$ORIGIN/v1/booking"
curl --fail --header @"$HEADERS" "$ORIGIN/v1/offerings"
rstack dev stop "$RUN"
```

## Deploy with a PostgreSQL server you operate

Create a starter, inspect its effective configuration, and replay its fixtures:

```sh
bookingctl init ./booking --template standalone-exact-time
bookingctl check ./booking
bookingctl test ./booking
bookingctl explain ./booking
```

`bookingctl init` writes `runtime.example.yaml` and `records.yaml` beside the policy. Copy the
runtime example to `./booking/runtime.yaml`. Set `package.root` to the absolute path of the new
`./package` directory. Set the remaining paths and secret references for the provisioned database.
Create the package, activate it, apply the live environment records and start the service.

```sh
bookingctl package ./booking --output ./package
bookingctl plan --runtime-config "$PWD/booking/runtime.yaml"
bookingctl apply --runtime-config "$PWD/booking/runtime.yaml" --operator-reference CHG-1234
bookingctl records apply --runtime-config "$PWD/booking/runtime.yaml" "$PWD/booking/records.yaml"
booking --runtime-config "$PWD/booking/runtime.yaml" serve
```

[Deploy and operate Registry Booking](https://docs.registrystack.org/operate/booking/)
describes each command, the activation ledger, and the refusals `serve` reports.

## Local development

`products/booking/demo/run.sh` provisions a disposable TLS-enabled PostgreSQL database, a
throwaway signing key and JWKS, activates the package, applies example environment records, and
serves the runtime on loopback. See `products/booking/demo/README.md`.

## Directory

- `contracts/`: the security invariant matrix, its test traceability, and recorded decisions.
- `examples/`: `standalone-exact-time`, `standalone-arrival-window`, and `resource-reservations`
  are snapshots of `bookingctl init --template <name>` as of 2026-10-01. Their five fixtures
  replay against their declared clocks. Run `init` for live supply dated from the day you create
  a project. `formats/` holds a sample `bookingctl` report, and `resource-reservations` also
  keeps a README.
- `generated/`: the OpenAPI description and the JSON Schemas derived from the Rust types. Do not
  edit them by hand.
- `demo/`: the acceptance demo.
- `integrations/`: maintained adopter recipes, each with its own README.
- `scripts/`: the product's checkpoint and contract checks.

## Integrations

- `integrations/finite-series`: a Python recipe that reserves a bounded weekly series through the
  public client and keeps a durable per-occurrence journal.
- `integrations/calendar-export`: an on-demand iCalendar export over the Rust client.
- `integrations/calendar-busy`: a calendar snapshot importer for source-owned busy intervals.
- `integrations/operational-reporting`: operational reporting over the bounded appointment reads.

## Build and test

The database-free checkpoint runs the contract checks, the dependency-direction gate, and the whole
offline authoring journey:

```bash
cargo build --locked -p registry-bookingctl
products/booking/scripts/check-checkpoint.sh
```

The checkpoint checks and replays all three committed examples and freshly initialized projects.
The CLI unit test verifies that initialization on the reference date reproduces the example files
byte for byte.

For PostgreSQL execution, the destructive test suites require a separate disposable database and
the `postgres-test` feature:

```bash
BOOKING_TEST_DATABASE_URL=postgres://user:password@host/database \
  cargo test --locked -p registry-booking --features postgres-test \
  --test postgres_commitments
```

`BOOKING_TEST_DATABASE_URL` names that disposable database for both PostgreSQL suites,
`registry-booking`'s commitment suite and `registry-bookingctl`'s records-apply suite. Both
reset the `public` schema, so never point either at retained operator data, and never point both at
one database. A test binary that skips because its database URL is absent is not database
verification.

## Dependency boundary

No booking crate, directly or through any shared dependency, may reach a Base Registry Engine,
Casework, Document Store, Evidence, or Notifications crate, and none of those products may reach a
booking crate. The unified client reaches Booking through the public client.
The source-neutral core sits at the bottom of the product depending on no other
booking crate, and the client shares the core without ever linking the runtime or adopter
tooling.

# Local integration tests

Run as a regular user with Rust from the workspace toolchain, PostgreSQL 17
with PostGIS, OpenSSL, Python 3.12 with PyYAML, PyJWT with its cryptography extra, psycopg 3, and pdftotext.
Point FLOW_PG_BIN to the directory containing initdb and pg_ctl. The Registry
runtime must be able to verify ownership of all parent directories.

```sh
cd products/flow/integration
./build.sh
python3 -m unittest -v test_projects test_fixtures test_receiver test_admission test_permits test_submission test_postgres test_hosted test_permit_runs
python3 smoke.py move
python3 smoke.py submission
python3 smoke.py certificate
python3 smoke.py permits
python3 smoke.py documents
python3 smoke.py documents --reviews --delivery
```

Each smoke run starts its own TLS database and local rstack dev services,
uses explicit synthetic people, probes actual HTTP endpoints, and stops its
run. The move check starts BReg. The certificate check exercises the pinned Casework review policy on its own.
The documents check starts Casework, Render,
Documents and Messaging with the development SMS gateway. To exercise the
certificate and notification owner APIs directly, add `--delivery` to the
documents command. Add `--reviews` to exercise Casework approval and refusal using separate
reviewer and producer credentials. Use `--bin-dir DIR` to point to a matching set of built
product executables.

These checks establish service readiness and owner behavior. They do not
establish admission, orchestration or execution by a Flow worker. All data,
test credentials and receivers are local to the test. No production service
URL or existing database is needed.

The move and submission checks require the native residents and
conditional-documents projects, including their committed URL hooks. The
loopback listener checks Standard Webhooks signatures and drops the first
reply to provoke a real retry. It prints only the synthetic event contract.
Use the same checkout for the product projects and the binaries.

## Hosted journeys

Use binaries from one candidate with the same service projects. The host uses
its own temporary TLS database. Each invocation builds the local package,
checks the installation, rejects a changed export and a wrong plan digest,
migrates, activates, serves on loopback, runs the exercise and shuts down.
All provider exports in these tests are synthetic fixtures. The permit
exercise requires the pinned untimed example and both exact provider files.
To require an additional package pin pass `--expected-digest sha256:...`.
Use `--flow-bin-dir DIR` for separate Flow binaries.

```sh
python3 hosted.py move
python3 hosted.py submission
python3 hosted.py move --replay
python3 hosted.py submission --replay
python3 hosted.py permits
```

The default path configures the native URL hook to call Flow directly.
For a record event, the test reads only the event ID, pseudonymous subject
reference and revision from the disposable BReg outbox in a read-only TLS
transaction. It looks up that exact reference as a Flow operator. For a
proposal it uses the proposal link. Both paths compare HTTP and CLI receipts.
The move exercise loses the recipient response after commit and checks one
row and the exact acknowledgement through the recipient API.

The replay variant captures real signed deliveries instead. It refuses a
modified body, resends the original and redelivered bytes, and checks one
admission receipt. The terminal receipt is separate.

The untimed permit exercise uses distinct submission, inspection, review and
issue credentials. It checks both fee bands, missing and unlisted levels,
and public refusal reasons at 129 ASCII characters and 500 four-byte scalars.
It reads each decision back as the producer and compares the register with
the original approval IDs and the authorised Flow output. The status-only
credential must not see the output.

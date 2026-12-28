# Local integration tests

Run as a regular user with Rust from the workspace toolchain, PostgreSQL 17
with PostGIS, OpenSSL, Python 3.12 with PyYAML and psycopg 3, and pdftotext.
Point FLOW_PG_BIN to the directory containing initdb and pg_ctl. The Registry
runtime must be able to verify ownership of all parent directories.

```sh
cd products/flow/integration
./build.sh
python3 -m unittest -v test_projects test_fixtures test_receiver test_admission test_permits test_submission test_postgres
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

An installed Flow host can be checked in the same test process. Launch the
owner fixture with `services.launch`, bind the host to its source, hook key
and reviewed schema, then run `move.exercise` or `submission.exercise`.
Call `admission.check_admission(service, origin, operator_headers, object_type)`
while the deliveries are fresh. Use a dedicated local read-all operator and
the installed object type. This sends a damaged request, the original signed
request and the actual redelivery. It requires a single matching run on the
operator lookup and the same admission receipt for each replay.

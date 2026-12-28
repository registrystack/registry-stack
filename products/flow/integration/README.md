# Local integration tests

Run as a regular user with Rust from the workspace toolchain, PostgreSQL 17
with PostGIS, OpenSSL, Python 3.12 with PyYAML and psycopg 3, and pdftotext.
Point FLOW_PG_BIN to the directory containing initdb and pg_ctl. The Registry
runtime must be able to verify ownership of all parent directories.

```sh
cd products/flow/integration
./build.sh
python3 -m unittest -v test_projects test_fixtures test_receiver test_postgres
python3 smoke.py move
python3 smoke.py documents
```

Each smoke run starts its own TLS database and local rstack dev services,
uses explicit synthetic people, probes actual HTTP endpoints, and stops its
run. The move check starts BReg. The documents check starts Casework, Render,
Documents and Messaging with the development SMS gateway. To exercise the
certificate and notification owner APIs directly, add `--delivery` to the
documents command. Use `--bin-dir DIR` to point to a matching set of built
product executables.

These checks establish service readiness and owner behavior. They do not
establish admission, orchestration or execution by a Flow worker. All data,
test credentials and receivers are local to the test. No production service
URL or existing database is needed.

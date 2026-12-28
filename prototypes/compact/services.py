# SPDX-License-Identifier: Apache-2.0
"""Prepare real packages, migrations, data and caller checks for BReg."""

from contextlib import closing
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
from urllib.parse import urlsplit
import yaml

from common import Issuer, free_port, write_private
from peer import CLIENT, PURPOSE, SCOPE

PRODUCTS = Path(__file__).resolve().parents[2] / "products"
DIRECTORY = PRODUCTS / "breg/examples/minimal"


def write(path, data):
    if isinstance(data, dict):
        data = yaml.safe_dump(data, sort_keys=False)
    return write_private(path, data)


def tool(program, *args):
    result = subprocess.run(
        [program, "--format", "json", *args], capture_output=True, timeout=120,
        check=False,
    )
    if result.returncode:
        # Only the closed code is safe to display.
        try:
            output = json.loads(result.stdout)
            code = output.get("code", "refused")
        except (ValueError, AttributeError):
            code = "unavailable"
        raise RuntimeError(
            f"{program.name} {args[0]} failed ({result.returncode}, {code})"
        )
    return json.loads(result.stdout)


def sql(database_url, statement, *, ca=None):
    parts = urlsplit(database_url)
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    if ca is not None:
        env.update(PGSSLMODE="verify-full", PGSSLROOTCERT=str(ca))
    return subprocess.run(
        [
            "psql",
            "-At",
            "-X",
            "-q",
            "-v",
            "ON_ERROR_STOP=1",
            "-h",
            parts.hostname,
            "-p",
            str(parts.port),
            "-U",
            parts.username,
            "-d",
            parts.path[1:],
        ],
        env={**env, "PGPASSWORD": parts.password},
        input=statement,
        text=True,
        timeout=20,
        capture_output=True,
        check=True,
    ).stdout.strip()


def role(database_url, name, *, ca=None):
    password = secrets.token_hex(24)
    database = urlsplit(database_url).path[1:]
    sql(
        database_url,
        f"CREATE ROLE {name} LOGIN NOINHERIT PASSWORD '{password}'; "
        f"REVOKE CONNECT ON DATABASE {database} FROM PUBLIC; "
        f"GRANT CONNECT ON DATABASE {database} TO {name};",
        ca=ca,
    )
    return f"postgresql://{name}:{password}@" + database_url.split("@")[1]


class Client:
    def __init__(self, config, bind, token):
        self.config = config
        self.url = f"http://{bind}"
        self.ready = self.url + "/ready"
        self.bind = bind
        self.token = token

    def call(self, path, body=None, token=None, status=200, *, key="compact-seed"):
        headers = {"Authorization": "Bearer " + (token or self.token)}
        if body is not None:
            headers.update({"Content-Type": "application/json", "Idempotency-Key": key})
        with closing(HTTPConnection(self.bind, timeout=8)) as connection:
            connection.request(
                "GET" if body is None else "POST",
                path,
                json.dumps(body) if body is not None else None,
                headers,
            )
            response = connection.getresponse()
            data = response.read()
            if response.status != status:
                raise RuntimeError(
                    f"{type(self).__name__} expected HTTP {status}, received {response.status}"
                )
            return json.loads(data)


class Register(Client):
    path = "/v1/records/contacts"

    def __init__(self, config, bind, token, foreign):
        super().__init__(config, bind, token)
        self.foreign = foreign
        self.record_id = None
        self.revision_id = None

    def verify(self):
        if self.record_id is None:
            seed = {
                "data": {
                    "name": "Example contact",
                    "email": "contact@example.test",
                    "jurisdiction": "zone-a",
                }
            }
            row = self.call(self.path, seed, status=201)["data"]
            self.record_id = row["recordId"]
            self.revision_id = row["revisionId"]
        self.request()
        self.call(f"{self.path}/{self.record_id}", token=self.foreign, status=404)
        row = self.call(f"{self.path}/{self.record_id}", token=self.issue_reader())["data"]
        if (row["recordId"], row["revisionId"], row["domainData"]) != (
            self.record_id, self.revision_id, {"name": "Example contact"}
        ):
            raise RuntimeError("The directory reader must see only the original contact name")

    def request(self):
        row = self.call(f"{self.path}/{self.record_id}")["data"]
        if (
            row.get("recordId") != self.record_id
            or row["domainData"]["name"] != "Example contact"
        ):
            raise RuntimeError("Unexpected register record")


def _directory_project(root):
    """Add a single scoped GET to a private copy of the governed example."""
    project = root / "directory"
    (project / "tests").mkdir(parents=True)
    registry = yaml.safe_load((DIRECTORY / "registry.yaml").read_text())
    registry["accessProfiles"][CLIENT] = {
        "principalClaim": "registry_principal",
        "actorKind": "service",
        "requesterClients": [CLIENT],
        "requiredScopes": [SCOPE],
        "requiredPurposes": [PURPOSE],
        "permissions": {
            "records": [
                {
                    "recordType": "contact",
                    "operations": ["get"],
                    "readableFields": ["name"],
                    "rowBoundaries": [
                        {
                            "field": "jurisdiction",
                            "claim": "jurisdiction",
                            "operator": "equals",
                        }
                    ],
                }
            ]
        },
    }
    write(project / "registry.yaml", registry)
    write(
        project / "tests/journeys.yaml",
        (DIRECTORY / "tests/journeys.yaml").read_bytes(),
    )
    return project


def breg_fixture(root, binaries, database_url, *, ca=None):
    ctl = binaries / "bregctl"
    keys = root / "secrets"
    keys.mkdir(mode=0o700)
    issuer = Issuer("https://identity.directory.example.test")
    config = yaml.safe_load((DIRECTORY / "runtime.example.yaml").read_text())
    port = free_port()
    bind = f"127.0.0.1:{port}"
    config["listener"]["bind"] = bind
    config["secretProviders"]["file"]["root"] = str(keys)
    if ca is None:
        config["database"]["transport"] = "loopback-plaintext"
    else:
        config["database"].update(
            transport="verified-tls", caBundleRef="secret:file/database-ca"
        )
        write(keys / "database-ca", ca.read_bytes())
    config["audit"]["path"] = str(root / "audit.jsonl")
    config["package"]["root"] = str(root / "build/package")
    primary = config["authentication"]["oidc"]["issuers"]["primary"]
    primary.update(
        issuer=issuer.issuer,
        allowedAlgorithm="RS256",
        jwksSource={"type": "static", "documentRef": "secret:file/jwks"},
    )
    primary["allowedClients"].append(CLIENT)
    project = _directory_project(root)
    write(keys / "jwks", json.dumps(issuer.jwks))
    for key in ("audit-key", "cursor-key"):
        write(keys / key, secrets.token_hex(32))
    tokens = {}
    for actor, person, zone in (
        ("editor", "synthetic-directory-editor", "zone-a"),
        ("foreign-editor", "synthetic-foreign-editor", "zone-b"),
    ):
        tokens[actor] = issuer.token(
            primary["audience"],
            person,
            client_id="directory-client",
            registry_actor_kind="human",
            scope="registry:directory:write",
            registry_principal=person,
            registry_purpose="directory-administration",
            jurisdiction=zone,
        )
    file = activate_breg(root, ctl, database_url, project, config, tokens, ca=ca)
    register = Register(file, bind, tokens["editor"], tokens["foreign-editor"])

    def issue_reader():
        return issuer.token(
            primary["audience"],
            CLIENT,
            registry_actor_kind="service",
            scope=SCOPE,
            registry_principal=CLIENT,
            registry_purpose=PURPOSE,
            jurisdiction="zone-a",
            exp=int(time.time()) + 300,
        )

    register.issue_reader = issue_reader
    return register


def activate_breg(root, ctl, database_url, project, config, tokens, *, ca=None):
    """Rehearse and activate a synthetic BReg project in two disposable databases."""
    keys = root / "secrets"
    posture = "production" if ca is not None else "development"
    query = "?sslmode=verify-full" if ca is not None else ""
    for user in ("runtime", "migration"):
        write(
            keys / f"{user}-database-url",
            role(database_url, f"breg_{user}", ca=ca) + query,
        )
    sql(database_url, "CREATE DATABASE breg_test;", ca=ca)
    sql(
        database_url,
        "REVOKE CONNECT ON DATABASE breg_test FROM PUBLIC; GRANT CONNECT ON DATABASE breg_test TO breg_migration,breg_runtime;",
        ca=ca,
    )
    prepare = "CREATE EXTENSION btree_gist; " + " ".join(
        f"CREATE SCHEMA registry_{s} AUTHORIZATION breg_migration;"
        for s in ("internal", "data", "source", "derived", "context")
    )
    sql(database_url, prepare, ca=ca)
    sql(database_url.rsplit("/", 1)[0] + "/breg_test", prepare, ca=ca)
    for user in ("runtime", "migration"):
        write(
            keys / f"test-{user}",
            (keys / f"{user}-database-url").read_text().rsplit("/", 1)[0]
            + "/breg_test"
            + query,
        )
    for actor, token in tokens.items():
        write(keys / actor, token)
    file = write(root / "runtime.yaml", config)
    journeys = yaml.safe_load((project / "tests/journeys.yaml").read_text())["journeys"]
    credentials = write(
        root / "credentials.yaml",
        {
            "apiVersion": "id.registrystack.org/formats/breg/schema-test-credentials/v1",
            "kind": "BRegSchemaTestCredentials",
            "bindings": [
                {
                    "journeyId": j["id"],
                    "stepId": s["id"],
                    "credential": {
                        "type": "bearer",
                        "tokenRef": "secret:file/" + s["actor"],
                    },
                }
                for j in journeys
                for s in j["steps"]
            ],
        },
    )
    receipt = root / "receipt.json"
    (root / "empty").mkdir()
    rehearsal = write(
        root / "rehearsal.yaml",
        {
            **config,
            "package": {"root": str(root / "empty")},
            "database": {
                **config["database"],
                "migrationUrlRef": "secret:file/test-migration",
                "runtimeUrlRef": "secret:file/test-runtime",
            },
        },
    )
    runtime = ["--posture", posture, "--runtime-config", file]
    maintenance = database_url.rsplit("/", 1)[0] + "/postgres"
    admin = write(keys / "admin-database-url", maintenance + query)
    provision = ["--posture", posture, "--admin-url-file", admin, "--runtime-config"]
    tool(ctl, "provision", project, *provision, rehearsal)
    report = tool(
        ctl,
        "test",
        project,
        "--posture",
        posture,
        "--runtime-config",
        rehearsal,
        "--credentials",
        credentials,
        "--output",
        receipt,
    )
    tool(
        ctl,
        "package",
        project,
        "--schema-fingerprint",
        report["schemaFingerprint"],
        "--test-receipt",
        receipt,
        "--output",
        root / "build",
    )
    tool(ctl, "provision", "--package", root / "build/package", *provision, file)
    tool(
        ctl,
        "apply",
        *runtime,
        "--package",
        root / "build/package",
        "--initial",
        "--expected-database-id",
        config["identity"]["databaseId"],
    )
    for name in (
        "admin-database-url",
        "migration-database-url",
        *tokens,
        "test-migration",
        "test-runtime",
    ):
        (keys / name).unlink()
    return file

# SPDX-License-Identifier: Apache-2.0
"""Prepare real packages, migrations, data and caller checks for two servers."""

from contextlib import closing
from copy import deepcopy
from datetime import datetime, UTC, timedelta
import hashlib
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
from peer import CLIENT, KEY_ID, PURPOSE, SCOPE, token_service

PRODUCTS = Path(__file__).resolve().parents[2] / "products"
DIRECTORY = PRODUCTS / "breg/examples/minimal"
PERMIT = PRODUCTS / "platform/examples/service-previews/permit-review/coordinator"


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
    register.resource = primary["audience"]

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


class Workflow(Client):
    run_id = None
    register = None
    _last_read = None
    _last_digest = None
    _application = None

    def verify(self):
        if self.run_id is None:
            contract = self.call("/v1/workflows/pending-review")
            body = {
                "workflow": "pending-review",
                "workflowRevision": contract["workflowRevision"],
                "input": {"due": (datetime.now(UTC) + timedelta(hours=2)).isoformat()},
            }
            self.run_id = self.call("/v1/runs", body)["runId"]
        self.request()

    def request(self):
        run = self.call(f"/v1/runs/{self.run_id}")
        if run.get("runId") != self.run_id or run.get("state") not in (
            "waiting",
            "running",
        ):
            raise RuntimeError("The original workflow is no longer active")

    def handoff(self):
        """Check one real Coordinator read and replay, outside the timed workload."""
        register = self.register
        if not (
            register and register.record_id and register.revision_id and self.run_id
        ):
            raise RuntimeError("Verify the linked register and timer first")
        self._last_read = self._complete(
            "read-contact",
            {"recordId": register.record_id},
            "found",
            {"recordId": register.record_id, "revisionId": register.revision_id},
            self._last_read,
        )

    def digest(self):
        """Verify the permit function's actual result, independent of the mock reply."""
        if not self.run_id or self._application is None:
            raise RuntimeError(
                "Configure the digest function and verify the timer first"
            )
        data = self._application["data"]
        domain = data["domainData"]
        # Match the JSON array order and UTF-8 encoding in digest.ts.
        values = [
            data["recordId"],
            data["revisionId"],
            domain["activity"],
            domain["site"],
        ]
        encoded = json.dumps(values, separators=(",", ":"), ensure_ascii=False).encode()
        self._last_digest = self._complete(
            "digest-application",
            self._application,
            "digested",
            {"digest": "sha256:" + hashlib.sha256(encoded).hexdigest()},
            self._last_digest,
        )

    def _complete(self, workflow, inputs, outcome, expected, previous):
        revision = self.call(f"/v1/workflows/{workflow}")["workflowRevision"]
        body = {
            "workflow": workflow,
            "workflowRevision": revision,
            "input": inputs,
        }
        key = secrets.token_hex(16)
        run_id = self.call("/v1/runs", body, key=key)["runId"]
        if not run_id or run_id in (self.run_id, previous):
            raise RuntimeError(f"Coordinator did not start a fresh {workflow} run")
        deadline = time.monotonic() + 15
        while True:
            run = self.call(f"/v1/runs/{run_id}")
            if run.get("state") != "running":
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"Coordinator {workflow} did not finish")
            time.sleep(0.05)
        if not (
            run.get("runId") == run_id
            and run.get("workflow") == workflow
            and run.get("workflowRevision") == revision
            and run.get("state") == "finished"
            and run.get("outcome") == outcome
            and run.get("failureCode") is None
            and run.get("uncertain") is False
            and run.get("output") == expected
        ):
            raise RuntimeError(
                f"Coordinator did not confirm the expected {workflow} result"
            )
        if self.call("/v1/runs", body, key=key) != run:
            raise RuntimeError("Coordinator replay changed the finished run")
        self.request()
        return run_id


def _contact_package(root, ctl):
    project = root / "read-contact"
    project.mkdir()
    package = root / "read-package"
    definition = {
        "apiVersion": "id.registrystack.org/formats/coordinator/project/v1",
        "kind": "CoordinatorProject",
        "project": {"id": "read-contact", "version": "1"},
        "types": {
            "start": {
                "type": "object",
                "additionalProperties": False,
                "required": ["recordId"],
                "properties": {"recordId": {"type": "string", "format": "uuid"}},
            }
        },
        "operations": {
            "contact": {"uses": "breg.read-record/v2", "connection": "register"}
        },
        "workflow": {
            "input": {"typeRef": "start"},
            "deadlineSeconds": 300,
            "start": "read",
            "steps": {
                "read": {
                    "type": "call",
                    "operation": "contact",
                    "next": "done",
                    "input": {
                        "type": "fields",
                        "fields": {
                            "collection": {"type": "literal", "value": "contacts"},
                            "recordId": {"type": "input", "path": "/recordId"},
                        },
                    },
                },
                "done": {
                    "type": "finish",
                    "outcome": "found",
                    "output": {
                        "type": "fields",
                        "fields": {
                            name: {
                                "type": "step",
                                "step": "read",
                                "path": "/provenance/" + name,
                            }
                            for name in ("recordId", "revisionId")
                        },
                    },
                },
            },
            "outcomes": {
                "found": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["recordId", "revisionId"],
                    "properties": {
                        "recordId": {"type": "string"},
                        "revisionId": {"type": "string"},
                    },
                }
            },
        },
    }
    write(project / "workflow.yaml", definition)
    report = tool(ctl, "package", project, "--output", package)
    return {"root": str(package), "expectedDigest": report["packageDigest"]}


def _digest_package(root, ctl):
    """Use the permit preview's two digest transforms with a fixed record as input."""
    project = root / "digest-application"
    project.mkdir()
    source = yaml.safe_load((PERMIT / "workflow.yaml").read_text())
    types = {
        name: source["types"][name]
        for name in ("digest", "digest-outcome", "function-response")
    }
    types["application"] = {
        "type": "object",
        "additionalProperties": False,
        "required": ["data"],
        "properties": {"data": {"type": "object"}},
    }
    transforms = {
        name: source["transforms"][name]
        for name in ("digest-request", "digest-outcome")
    }
    transforms["digest-request"]["inputs"]["record"] = {"typeRef": "application"}
    step = source["workflow"]["steps"]["digest"]
    step["input"]["inputs"]["record"] = {"type": "input"}
    step["next"] = "done"
    definition = {
        "apiVersion": source["apiVersion"],
        "kind": source["kind"],
        "project": {"id": "digest-application", "version": "1"},
        "types": types,
        "transforms": transforms,
        "operations": {
            "digest-application": source["operations"]["digest-application"]
        },
        "workflow": {
            "input": {"typeRef": "application"},
            "deadlineSeconds": 300,
            "start": "digest",
            "steps": {
                "digest": step,
                "done": {
                    "type": "finish",
                    "outcome": "digested",
                    "output": {"type": "step", "step": "digest"},
                },
            },
            "outcomes": {"digested": {"typeRef": "digest"}},
        },
    }
    write(project / "workflow.yaml", definition)
    write(project / "functions.rhai", (PERMIT / "functions.rhai").read_bytes())
    package = root / "digest-package"
    report = tool(ctl, "package", project, "--output", package)
    return {"root": str(package), "expectedDigest": report["packageDigest"]}


def client_key(path):
    from cryptography.hazmat.primitives.asymmetric import ec
    from common import _encode

    private = ec.generate_private_key(ec.SECP256R1()).private_numbers()
    point = private.public_numbers
    write(
        path,
        json.dumps(
            {
                "kty": "EC",
                "crv": "P-256",
                "alg": "ES256",
                "kid": KEY_ID,
                "d": _encode(private.private_value.to_bytes(32)),
                "x": _encode(point.x.to_bytes(32)),
                "y": _encode(point.y.to_bytes(32)),
            }
        ),
    )
    return point.public_key()


def coordinator_fixture(
    root,
    binaries,
    database_url,
    *,
    stack=None,
    register=None,
    function=None,
    ca=None,
):
    if register is not None and stack is None:
        raise ValueError("The reader's token service needs a fixture stack")
    if function is not None:
        origin, host_key = function
        port = urlsplit(origin).port
        if not port or origin.removesuffix("/") != f"http://127.0.0.1:{port}":
            raise ValueError("The function host needs a loopback HTTP origin")
    keys = root / "secrets"
    keys.mkdir(mode=0o700)
    issuer = Issuer("https://issuer.example.test")
    write(keys / "jwks", json.dumps(issuer.jwks))
    for key in ("audit-key", "state-key", "admission-key"):
        write(keys / key, b"\0" + os.urandom(31))
    query = "?sslmode=verify-full" if ca is not None else ""
    write(keys / "runtime", role(database_url, "coordinator_runtime", ca=ca) + query)
    write(keys / "migration", database_url + query)
    project = root / "workflow"
    project.mkdir()
    write(
        project / "workflow.yaml",
        {
            "apiVersion": "id.registrystack.org/formats/coordinator/project/v1",
            "kind": "CoordinatorProject",
            "project": {"id": "pending-review", "version": "1"},
            "types": {
                "start": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["due"],
                    "properties": {"due": {"type": "string", "format": "date-time"}},
                }
            },
            "workflow": {
                "input": {"typeRef": "start"},
                "deadlineSeconds": 86400,
                "start": "hold",
                "steps": {
                    "hold": {
                        "type": "wait-until",
                        "waitUntil": {"type": "input", "path": "/due"},
                        "next": "done",
                    },
                    "done": {"type": "finish", "outcome": "elapsed"},
                },
                "outcomes": {"elapsed": {"type": "null"}},
            },
        },
    )
    ctl = binaries / "coordinatorctl"
    package = root / "package"
    report = tool(ctl, "package", project, "--output", package)
    bind = f"127.0.0.1:{free_port()}"
    cfg = yaml.safe_load(
        (PRODUCTS / "coordinator/examples/record-lookup/runtime.yaml").read_text()
    )
    cfg.update(
        secretProviders={"file": {"root": str(keys)}},
        database={
            "runtimeUrlRef": "secret:file/runtime",
            "migrationUrlRef": "secret:file/migration",
            "transport": "loopback-plaintext",
        },
    )
    if ca is not None:
        cfg["database"].update(
            transport="verified-tls", caBundleRef="secret:file/database-ca"
        )
        write(keys / "database-ca", ca.read_bytes())
    # The read workflow alone uses this connection.
    public_key = client_key(keys / "client-key")
    d = cfg["deployment"]
    workflow = d["workflows"].pop("record-lookup")
    workflow["package"] = {
        "root": str(package),
        "expectedDigest": report["packageDigest"],
    }
    d["workflows"]["pending-review"] = workflow
    if register is not None:
        endpoint = stack.enter_context(
            token_service(public_key, register.resource, register.issue_reader)
        )
        connection = cfg["connections"]["register"]
        connection.update(baseUrl=register.url, profile=CLIENT)
        connection["authorization"].update(
            clientId=CLIENT,
            resource=register.resource,
            scopes=[SCOPE],
            tokenEndpoint=endpoint + "/token",
            clientAssertionAudience=endpoint,
        )
        # Each workflow owns its profile lists. Runtime YAML rejects aliases.
        d["workflows"]["read-contact"] = {
            **deepcopy(workflow),
            "package": _contact_package(root, ctl),
        }
    if function is not None:
        binding = yaml.safe_load((PERMIT / "runtime.yaml").read_text())["connections"][
            "digester"
        ]
        binding["baseUrl"] = origin.rstrip("/") + "/"
        cfg["connections"]["digester"] = binding
        write(keys / "function-host-key", host_key)
        d["workflows"]["digest-application"] = {
            **deepcopy(workflow),
            "package": _digest_package(root, ctl),
        }
    d.update(
        runtimeRole="coordinator_runtime",
        auditFile=str(root / "audit.jsonl"),
        listener={
            "bind": bind,
            "tlsTermination": "loopback-plaintext"
            if ca is None
            else "operator-controlled-upstream",
        },
        stateKeys={"1": {"keyRef": "secret:file/state-key"}},
    )
    audience = "urn:example:coordinator"
    d["authentication"]["issuers"] = {
        "main": {
            "issuer": issuer.issuer,
            "audience": audience,
            "scopeClaim": "scope",
            "jwksSource": {"type": "static", "documentRef": "secret:file/jwks"},
            "allowedClients": "from-access-profiles",
        }
    }
    file = write(root / "runtime.yaml", cfg)
    posture = "development" if ca is None else "production"
    tool(ctl, "--runtime-config", file, "apply", "--posture", posture)
    (keys / "migration").unlink()
    token = issuer.token(
        audience,
        "institution-producer-service-account",
        client_id="institution-producer",
        scope="coordinator:start",
    )
    flow = Workflow(file, bind, token)
    flow.register = register
    if function is not None:
        fixture = yaml.safe_load(
            (PERMIT / "fixtures/approved-assessed-and-recorded.yaml").read_text()
        )
        data = fixture["replies"]["read-application"][0]["value"]["data"]
        flow._application = {
            "data": {
                "recordId": data["recordId"],
                "revisionId": data["revisionId"],
                "domainData": {k: data["domainData"][k] for k in ("activity", "site")},
            }
        }
    return flow

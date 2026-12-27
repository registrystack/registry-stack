# SPDX-License-Identifier: Apache-2.0
"""Read and complete one durable task from the standalone Casework example."""

import json
import secrets
import subprocess
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

from common import Issuer, free_port, write_private

PROJECT = (
    Path(__file__).resolve().parents[2]
    / "products/casework/examples/standalone-decision"
)


class Casework:
    def __init__(self, config, bind, tokens):
        self.config = config
        self.url = f"http://{bind}"
        self.ready = f"{self.url}/ready"
        self._bind = bind
        self._tokens = tokens
        self._accepted = None
        self._task = None
        self._result = None
        journey = yaml.safe_load((PROJECT / "dev-journeys.yaml").read_text())[
            "journeys"
        ][0]
        steps = {step["id"]: step for step in journey["steps"]}
        self._bootstrap = steps["staff-the-queue"]
        self._submit = steps["request-a-decision"]
        self._inbox = steps["find-the-task"]
        self._claim = steps["claim-the-task"]
        self._confirm = steps["confirm"]
        self._read = steps["read-the-result"]

    def _call(self, step, *, revision=None):
        path = step["path"]
        headers = {
            "Authorization": "Bearer " + self._tokens[step["as"]],
            **step.get("headers", {}),
        }
        if revision is not None:
            path = path.replace("{{task}}", self._task["taskId"])
            headers["If-Match"] = f'"{revision}"'
        elif step is self._read:
            path = path.replace("{{request}}", self._accepted["requestId"])
        body = None
        if "body" in step:
            headers["Content-Type"] = "application/json"
            body = json.dumps(step["body"]).encode()
        with closing(HTTPConnection(self._bind, timeout=10)) as conn:
            conn.request(step["method"], path, headers=headers, body=body)
            response = conn.getresponse()
            if response.status != step["expect"]["status"]:
                raise RuntimeError(
                    f"Casework {step['id']} returned HTTP {response.status}"
                )
            return None if response.status == 204 else json.loads(response.read())

    def verify(self):
        """Seed once per database, then verify the same work survives each restart."""
        if self._accepted is None:
            self._call(self._bootstrap)
            accepted = self._call(self._submit)
            request_id = accepted.get("requestId")
            if not isinstance(request_id, str) or not request_id:
                raise RuntimeError("Casework submission omitted the request ID")
            self._accepted = accepted
        self.request()

    def request(self):
        items = self._call(self._inbox).get("items")
        if not (
            isinstance(items, list)
            and len(items) == 1
            and items[0].get("taskId")
            and items[0].get("state") == "open"
            and items[0].get("requestId") == self._accepted["requestId"]
            and (self._task is None or items[0]["taskId"] == self._task["taskId"])
        ):
            raise RuntimeError("Casework did not list the expected open task")
        if self._task is None:
            self._task = items[0]

    def finish(self):
        """Claim and answer as staff, then capture the requester's immutable result."""
        claimed = self._call(self._claim, revision=self._task["revision"])
        if claimed.get("taskId") != self._task["taskId"]:
            raise RuntimeError("Casework claimed a different task")
        self._call(self._confirm, revision=claimed["revision"])
        result = self._call(self._read)
        if not (
            result.get("resultId")
            and result.get("status") == "answered"
            and result.get("outcome") == self._confirm["body"]["decision"]["outcome"]
            and all(result.get(key) == value for key, value in self._accepted.items())
        ):
            raise RuntimeError("Casework result did not match the submitted review")
        self._result = result

    def verify_finished(self):
        """Re-read the same decision without replaying either staff mutation."""
        if self._result is None or self._call(self._read) != self._result:
            raise RuntimeError("Casework result changed after restart")


@contextmanager
def casework_fixture(
    root: Path, binaries: Path, database_url: str, runtime_url: str, *, ca=None
):
    """Activate a fresh disposable loopback database. The caller owns the server."""
    posture = "development" if ca is None else "production"
    root = root.resolve()
    dev = yaml.safe_load((PROJECT / "dev.yaml").read_text())
    issuer = Issuer(dev["issuer"])
    audience = dev["audiences"]["casework"]
    tokens = {
        "administrator": issuer.token(
            audience,
            "administrator",
            scope="casework:admin",
            registry_actor_kind="human",
        ),
        "requester": issuer.token(audience, "requester", scope="casework:request"),
        "staff": issuer.token(
            audience, "staff", scope="casework:staff", registry_actor_kind="human"
        ),
    }
    config = root / "runtime.yaml"
    package = root / "package"
    bind = f"127.0.0.1:{free_port()}"
    with TemporaryDirectory(dir=root) as directory:
        private = Path(directory)
        write_private(private / "database", runtime_url)
        write_private(private / "migration", database_url)
        write_private(private / "audit-key", secrets.token_hex(32))
        write_private(private / "jwks", json.dumps(issuer.jwks))
        main = {
            "issuer": dev["issuer"],
            "audience": audience,
            "allowedClients": list(tokens),
            "jwksSource": {"type": "static", "documentRef": "secret:file/jwks"},
        }
        runtime = {
            "apiVersion": "id.registrystack.org/formats/casework/runtime/v1",
            "kind": "CaseworkRuntimeConfig",
            "identity": {"databaseId": "compact-casework"},
            "package": {"root": str(package)},
            "listener": {"bind": bind, "tlsTermination": "loopback-plaintext"},
            "secretProviders": {"file": {"root": directory}},
            "database": {
                "runtimeUrlRef": "secret:file/database",
                "migrationUrlRef": "secret:file/migration",
                "transport": "loopback-plaintext",
            },
            "audit": {
                "hashKeyRef": "secret:file/audit-key",
                "path": str(root / "audit.ndjson"),
                "retentionDays": 90,
            },
            "authentication": {"oidc": {"issuers": {"main": main}}},
        }
        if ca is not None:
            runtime["listener"]["tlsTermination"] = "operator-controlled-upstream"
            runtime["database"].update(
                transport="verified-tls", caBundleRef="secret:file/database-ca"
            )
            write_private(private / "database-ca", ca.read_bytes())
        write_private(config, yaml.safe_dump(runtime))
        for action, *args in (
            ("package", PROJECT, "--output", package),
            ("apply", "--runtime-config", config),
        ):
            result = subprocess.run(
                [binaries / "caseworkctl", action, "--posture", posture, *args],
                capture_output=True,
                timeout=60,
                check=False,
            )
            if result.returncode:
                raise RuntimeError(
                    f"caseworkctl {action} failed (exit {result.returncode})"
                )
        (private / "migration").unlink()
        yield Casework(config, bind, tokens)

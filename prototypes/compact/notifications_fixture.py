# SPDX-License-Identifier: Apache-2.0
"""Local Notifications workload. Send once outside timing, then observe that receipt."""

import json
import secrets
import subprocess
import time
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from uuid import UUID, uuid4

import yaml

from common import Issuer, free_port, write_private


STARTER = Path(__file__).resolve().parents[2] / "products/notifications/examples/starter"
SUBMISSION = json.dumps(
    {
        "senderProfile": "reminders-sms",
        "to": {"phone": "+15555550100"},
        "template": {"id": "appointment-reminder-sms", "version": "1"},
        "locale": "en",
        "data": {"name": "Ada", "day": "2026-10-01", "office": "North"},
    }
).encode()


class _Sink(BaseHTTPRequestHandler):
    """Accept only the starter gateway's synthetic SMS. Never forward it."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if (
            self.path != "/v1/messages"
            or payload.get("channel") != "sms"
            or payload.get("to") != "+15555550100"
            or "Ada" not in payload.get("text", "")
            or not self.headers.get("x-request-id")
        ):
            self.send_error(400)
            return
        self.server.submissions.append(self.headers["x-request-id"])
        body = b'{"id":"synthetic-sms"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Notifications:
    def __init__(self, config, port, token, submissions):
        self.config = config
        self.url = f"http://127.0.0.1:{port}"
        self.ready = self.url + "/ready"
        self._port = port
        self._headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Idempotency-Key": str(uuid4()),
        }
        self._submissions = submissions
        self._receipt = None

    def _http(self, method, route, status):
        with closing(HTTPConnection("127.0.0.1", self._port, timeout=10)) as client:
            body = SUBMISSION if method == "POST" else None
            client.request(method, route, body, self._headers)
            response = client.getresponse()
            if response.status != status:
                raise RuntimeError(
                    f"Notifications expected HTTP {status}, got {response.status}"
                )
            return json.loads(response.read())

    def verify(self):
        """Prepare one real dispatch per fixture and recheck it after each restart."""
        if self._receipt is None:
            receipt = self._http("POST", "/v1/messages", 202)
            message_id = str(UUID(receipt["id"]))
            path = f"/v1/messages/{message_id}"
            if receipt != {
                "id": message_id,
                "status": "queued",
                "links": {"self": path, "cancel": path + "/cancel"},
            }:
                raise RuntimeError("Unexpected Notifications acceptance receipt")
            self._receipt = receipt
        deadline = time.monotonic() + 15
        while True:
            view = self._http("GET", self._receipt["links"]["self"], 200)
            if view["id"] == self._receipt["id"] and view["status"] == "submitted":
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("Notifications did not reach submitted")
            time.sleep(0.1)
        if self._submissions != [self._receipt["id"]]:
            raise RuntimeError("Notifications sink expected exactly one matching SMS")
        self.request()

    def request(self):
        if self._receipt is None:
            raise RuntimeError("Verify Notifications before timing receipt reads")
        if self._http("POST", "/v1/messages/receipt", 200) != self._receipt:
            raise RuntimeError("Notifications returned a different receipt")


def _configure(root, files, database_url, runtime_url, port, sink_port, ca):
    config = root / "runtime.yaml"
    runtime = yaml.safe_load((STARTER / "runtime.example.yaml").read_text())
    runtime["identity"]["databaseId"] = "compact-notifications"
    runtime["package"]["root"] = str(root / "package")
    runtime["listener"]["bind"] = f"127.0.0.1:{port}"
    runtime.pop("metricsListener")
    runtime["secretProviders"]["file"]["root"] = str(files)
    if ca is None:
        runtime["database"]["transport"] = "loopback-plaintext"
    else:
        runtime["database"].update(
            transport="verified-tls", caBundleRef="secret:file/database-ca"
        )
        write_private(files / "database-ca", ca.read_bytes())
    runtime["audit"]["path"] = str(root / "audit.ndjson")
    runtime["providers"].pop("mail-relay")
    gateway = runtime["providers"]["sms-gateway"]
    gateway["baseUrl"] = f"http://127.0.0.1:{sink_port}/v1/"
    gateway["authentication"] = {"type": "none"}
    entry = runtime["authentication"]["oidc"]["issuers"]["main"]
    entry["jwksSource"] = {"type": "static", "documentRef": "secret:file/jwks.json"}
    issuer = Issuer(entry["issuer"])
    token = issuer.token(
        entry["audience"],
        "case-system",
        scope="notifications:send",
        registry_actor_kind="service",
    )
    write_private(files / "jwks.json", json.dumps(issuer.jwks))
    write_private(files / "notifications-audit-key", secrets.token_hex(32))
    write_private(files / "sms-gateway-callback-key", secrets.token_hex(32))
    write_private(files / "migration-database-url", database_url)
    write_private(files / "runtime-database-url", runtime_url)
    write_private(config, yaml.safe_dump(runtime))
    return config, token


@contextmanager
def notifications_fixture(
    root: Path, binaries: Path, database_url: str, runtime_url: str, *, ca=None
):
    """Activate the maintained starter on a dedicated, disposable local database."""
    posture = "development" if ca is None else "production"
    root = root.resolve()
    with (
        TemporaryDirectory(dir=root) as files,
        HTTPServer(("127.0.0.1", 0), _Sink) as sink,
    ):
        sink.submissions = []
        port = free_port()
        config, token = _configure(
            root, Path(files), database_url, runtime_url, port, sink.server_port, ca
        )
        for args in [
            ["package", STARTER, "--output", root / "package"],
            ["apply", "--posture", posture, "--runtime-config", config],
        ]:
            subprocess.run(
                [binaries / "notificationsctl", *args],
                capture_output=True,
                check=True,
                timeout=60,
            )
        (Path(files) / "migration-database-url").unlink()
        worker = Thread(target=sink.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            yield _Notifications(config, port, token, sink.submissions)
        finally:
            sink.shutdown()
            worker.join()

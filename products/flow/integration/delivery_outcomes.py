# SPDX-License-Identifier: Apache-2.0
"""Drive terminal and uncertain states through a real disposable Notifications worker."""
import hmac
import json
import os
import secrets
import socket
import threading
import time
import uuid
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from delivery import download, message
from projects import read, write
from receiver import wait_for
from services import exchange

CASES = ("failed", "cancelled", "delivery-expired", "unknown", "late-revoked")
SIGNATURE = "x-local-report"


class Gateway(BaseHTTPRequestHandler):
    """The regression gateway confirms acceptance separately from the delivery report."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        token = self.headers.get("Authorization", "")
        if self.path != "/v1/messages" or not hmac.compare_digest(token, "Bearer " + self.server.token):
            self.send_error(403)
            return
        length = self.headers.get("Content-Length", "")
        if not length.isdecimal() or not 1 <= int(length) <= 8192:
            self.send_error(400)
            return
        request_id = str(uuid.UUID(self.headers["X-Request-Id"]))
        data = json.loads(self.rfile.read(int(length)))
        if data.get("channel") != "sms" or not self.headers.get("Idempotency-Key"):
            self.send_error(422)
            return
        self.server.requests.append((request_id, data["text"]))
        if self.server.scenario in ("cancelled", "delivery-expired"):
            # Rejected before acceptance. The owner queues a future attempt.
            status, reply = 503, {}
        elif self.server.scenario == "unknown":
            status, reply = 500, {}
        else:
            status, reply = 200, dict(id=self.server.reference, status="queued")
        encoded = json.dumps(reply).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


@contextmanager
def gateway(scenario):
    with ThreadingHTTPServer(("127.0.0.1", 0), Gateway) as server:
        server.requests = []
        server.scenario = scenario
        server.reference = "local-" + secrets.token_hex(16)
        server.token = secrets.token_hex(32)
        server.key = secrets.token_hex(32)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=5)


@contextmanager
def provision(service, root, scenario):
    """Use a separate verified database on the temporary cluster and a local signed gateway."""
    from hosted import run, serving

    state = Path(service.env["RSTACK_DEV_STATE_DIR"]) / service.run
    runtime = read(state / "notifications-runtime.yaml")
    runtime.pop("metricsListener", None)
    admin = service.env["RSTACK_DEV_DATABASE_URL"]
    db = urlsplit(admin)
    assert db.hostname == "127.0.0.1" and db.port
    suffix = secrets.token_hex(5)
    runtime["identity"]["databaseId"] = "messages-" + suffix
    runtime["secretProviders"]["environment"] = {}
    runtime["audit"]["path"] = str(root / "messages-audit.jsonl")
    runtime["audit"]["hashKeyRef"] = "secret:env/MSG_AUDIT"
    runtime["database"] = dict(migrationUrlRef="secret:env/MIGRATION", runtimeUrlRef="secret:env/RUNTIME",
                               transport="verified-tls", caBundleRef="secret:env/DB_CA")
    env = {name: os.environ[name] for name in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
           if name in os.environ}
    env.update(DB_CA=Path(service.env["RSTACK_DEV_DATABASE_CA"]).read_text(),
               MSG_AUDIT=secrets.token_hex(32))
    for role in ("runtime", "migration"):
        env[role.upper()] = (f"postgresql://msg_{role}_{suffix}:{secrets.token_hex(32)}"
                             f"@127.0.0.1:{db.port}/msg_{suffix}")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        runtime["listener"]["bind"] = f"127.0.0.1:{sock.getsockname()[1]}"
    origin = "http://" + runtime["listener"]["bind"]
    with gateway(scenario) as server:
        endpoint = runtime["providers"]["sms-gateway"]
        endpoint["baseUrl"] = f"http://127.0.0.1:{server.server_port}/v1/"
        endpoint["authentication"]["tokenRef"] = "secret:env/TEST_GATEWAY"
        endpoint["callbackVerifier"].update(header=SIGNATURE, secretRef="secret:env/TEST_REPORT")
        env.update(TEST_GATEWAY=server.token, TEST_REPORT=server.key)
        path = root / "notifications-checked.yaml"
        write(path, runtime)
        options = ["--runtime-config", path, "--posture", "development"]
        ctl = [service.bin_dir / "notificationsctl", "--format", "json"]
        report = run(ctl + ["provision", *options, "--admin-url-env", "TEST_ADMIN"],
                     {**env, "TEST_ADMIN": admin}, timeout=180)
        assert report["status"] == "complete"
        assert run(ctl + ["apply", *options], env, timeout=180)["ok"]
        original = service.origins["notifications"]
        with serving([service.bin_dir / "notifications", *options], env, origin, probe="/ready"):
            service.origins["notifications"] = origin
            try:
                yield server
            finally:
                service.origins["notifications"] = original


def callback(service, server, status):
    payload = json.dumps(dict(id=server.reference, status=status)).encode()
    signature = hmac.digest(server.key.encode(), payload, "sha256").hex()
    exchange(service.origins["notifications"], "/v1/provider-callbacks/sms-gateway",
             {"Content-Type": "application/json", SIGNATURE: signature},
             method="POST", body=payload, expected=(200, 202, 204))


def verify(service, host, admission, server, *, licence=False):
    scenario = server.scenario
    [(msg, content)] = wait_for(lambda: server.requests, 60)

    def state():
        return message(service, msg)["status"]

    if scenario == "unknown":
        wait_for(lambda: state() == "unknown", 30)
        time.sleep(4)
        assert host.status(admission)["state"] in ("running", "waiting", "blocked")
    elif scenario == "late-revoked":
        wait_for(lambda: state() == "submitted", 30)
        prefix = "Licence ready " if licence else "Reminder "
        assert content.startswith(prefix)
        doc = content.removeprefix(prefix).split()[0]
        path = "/v1/documents/" + doc + "/grants"
        [grant] = service.request("documents", path, "documents-reader")[1]["items"]
        assert grant["state"] == "active"
        revoked = service.request("documents", "/v1/document-grants/" + grant["id"],
                                  "documents-reader", method="DELETE")[1]
        assert revoked["state"] == "revoked"
        # Deliver the authentic late report twice. It cannot revive a grant.
        callback(service, server, "delivered")
        callback(service, server, "delivered")
        wait_for(lambda: state() == "delivered", 30)
        if not licence:
            host.completed(admission, "completed", None)
        [current] = service.request("documents", path, "documents-reader")[1]["items"]
        assert current["state"] == "revoked"
        for reader in ("documents-staff", "other-reader"):
            download(service, doc, grant["versionId"], reader, expected=(404,))
    else:
        if scenario == "failed":
            wait_for(lambda: state() == "submitted", 30)
            callback(service, server, "failed")
        elif scenario == "cancelled":
            wait_for(lambda: state() == "queued", 30)
            answer = service.request("notifications", f"/v1/messages/{msg}/cancel",
                                     "notifications-case-system", method="POST")[1]
            assert answer["status"] == "cancelled"
        expected = "expired" if scenario == "delivery-expired" else scenario
        wait_for(lambda: state() == expected, 90)
        host.completed(admission, "notify_" + scenario.replace("-", "_"), None)
    assert len(server.requests) == 1
    print("Observed", scenario, "with one gateway attempt", flush=True)

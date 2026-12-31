# SPDX-License-Identifier: Apache-2.0
"""Provision a disposable Documents instance with active HTTP content verification."""

import hashlib
import hmac
import json
import os
import secrets
import socket
import threading
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

from delivery import check_pdf, NAME
from projects import read, write

REJECT = "Rejected fixture"


class CheckCertificate(BaseHTTPRequestHandler):
    """Accept only the checked test certificate. Never retain content or authorisation."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        authorization = self.headers.get_all("Authorization", [])
        if len(authorization) != 1 or not hmac.compare_digest(
                authorization[0].encode(), b"Bearer " + self.server.key.encode()):
            self.send_error(401)
            return
        size = self.headers.get("Content-Length", "")
        if (self.path != "/verify" or self.headers.get_content_type() != "application/pdf"
                or not size.isdigit() or not 0 < int(size) <= 16_777_216):
            self.send_error(400)
            return
        data = self.rfile.read(int(size))
        sha = hashlib.sha256(data).hexdigest()
        if self.headers.get_all("X-Content-Sha256") != [sha]:
            self.send_error(400)
            return
        # The fixture explicitly inspects the render before either verdict.
        # A parser error is not the expected rejection.
        try:
            check_pdf(data, self.server.expected, NAME)
            verdict = "approved"
        except AssertionError:
            try:
                check_pdf(data, self.server.expected, REJECT)
            except AssertionError:
                self.send_error(422)
                return
            verdict = "rejected"
        self.server.results.append(("sha256:" + sha, verdict))
        body = json.dumps({"verdict": verdict}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def verifier(root, expected="Certificate for"):
    if root.stat().st_mode & 0o077:
        raise ValueError("expected private test directory")
    with ThreadingHTTPServer(("127.0.0.1", 0), CheckCertificate) as server:
        server.origin = f"http://127.0.0.1:{server.server_port}"
        server.results = []
        server.expected = expected
        server.key = secrets.token_hex(32)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=5)


@contextmanager
def verified_store(service, root, *, expected="Certificate for", issuers=None, session=None):
    from hosted import run, serving

    # rstack dev normally disables content verification. Keep the same package,
    # issuer and service grants but provision separate roles and a fresh database
    # on the disposable cluster. Never modify a live runtime configuration.
    # `issuers` changes the sign-in services of this instance alone.
    state = Path(service.env["RSTACK_DEV_STATE_DIR"]) / service.run
    config = read(state / "documents-runtime.yaml")
    admin = service.env["RSTACK_DEV_DATABASE_URL"]
    database = urlsplit(admin)
    assert database.hostname == "127.0.0.1" and database.port
    suffix = secrets.token_hex(6)
    config["identity"]["databaseId"] = "certificate-" + suffix
    config["secretProviders"]["environment"] = {}
    config["audit"]["path"] = str(root / "documents-audit.jsonl")
    config["audit"]["hashKeyRef"] = "secret:env/DOCUMENT_AUDIT"
    config["database"] = dict(migrationUrlRef="secret:env/MIGRATION", runtimeUrlRef="secret:env/RUNTIME",
                              transport="verified-tls", caBundleRef="secret:env/DB_CA")
    env = {name: os.environ[name] for name in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
           if name in os.environ}
    env.update(DB_CA=Path(service.env["RSTACK_DEV_DATABASE_CA"]).read_text(),
               DOCUMENT_AUDIT=secrets.token_hex(32))
    for role in ("runtime", "migration"):
        env[role.upper()] = (f"postgresql://doc_{role}_{suffix}:{secrets.token_hex(32)}"
                             f"@127.0.0.1:{database.port}/doc_{suffix}")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        config["listener"]["bind"] = f"127.0.0.1:{sock.getsockname()[1]}"
    if issuers:
        issuers(config["authentication"]["oidc"]["issuers"], env)
    if session:
        mounted = Path(config["secretProviders"]["file"]["root"]) / f"session-keys-{suffix}"
        mounted.write_text(session.keys())
        mounted.chmod(0o600)
        config["authentication"]["callContext"] = dict(
            trustDomain=session.public, jwksSource=dict(type="static", documentRef=f"secret:file/{mounted.name}"))
    origin = "http://" + config["listener"]["bind"]
    with verifier(root, expected) as check:
        config["contentVerification"] = dict(type="http", url=check.origin + "/verify",
                                             authorizationRef="secret:env/VERIFY_TOKEN",
                                             policyId="test-certificate")
        env["VERIFY_TOKEN"] = check.key
        path = root / "documents-checked.yaml"
        write(path, config)
        options = ["--runtime-config", path, "--posture", "development"]
        ctl = [service.bin_dir / "documentsctl", "--format", "json"]
        report = run(ctl + ["provision", *options, "--admin-url-env", "TEST_ADMIN"],
                     {**env, "TEST_ADMIN": admin}, timeout=180)
        assert report["status"] == "complete" and report["roleMode"] == "split"
        assert run(ctl + ["apply", *options], env, timeout=180)["ok"]
        original = service.origins["documents"]
        with ExitStack() as running:
            def restart():
                running.close()
                running.enter_context(serving([service.bin_dir / "documents", *options], env, origin,
                                              probe="/ready"))

            restart()
            service.origins["documents"] = origin
            # For a test that restarts the store or reads its tables.
            service.documents = SimpleNamespace(origin=origin, database=f"doc_{suffix}", restart=restart)
            try:
                yield check.results
            finally:
                service.origins["documents"] = original

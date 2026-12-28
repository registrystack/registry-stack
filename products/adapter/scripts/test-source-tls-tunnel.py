#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the documented fixed-target tunnel with a released adapterctl."""

import argparse
import base64
import contextlib
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

LOOPBACK = "127.0.0.1"
PEER = "source.example.invalid"
TARGET = "/api/cases/case?includeClosed=false&pageSize=1"
USER = "probe-user"
PASSWORD = "probe-pass"
AUTH = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
FIXTURE = (
    Path(__file__).resolve().parents[3]
    / "crates/registry-adapterctl/tests/fixtures/verify-live"
)


class Source(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        valid = self.path == TARGET and self.headers.get("Authorization") == AUTH
        self.server.requests.append(valid)
        self.send_response(200 if valid else 400)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"instances":[]}')

    def log_message(self, *_):
        # The assertions below check the observed requests without logging headers.
        return


def make_certificates(root):
    def openssl(*args):
        result = subprocess.run(
            ["openssl", *args], cwd=root, capture_output=True, timeout=15, check=False
        )
        if result.returncode:
            raise RuntimeError(result.stderr.decode())

    openssl(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-noenc",
        "-days",
        "1",
        "-subj",
        "/CN=Disposable source CA",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
    )
    openssl(
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-noenc",
        "-subj",
        f"/CN={PEER}",
        "-keyout",
        "server.key",
        "-out",
        "server.csr",
    )
    (root / "server.ext").write_text(
        f"subjectAltName=DNS:{PEER}\nextendedKeyUsage=serverAuth\n"
    )
    openssl(
        "x509",
        "-req",
        "-in",
        "server.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        "server.ext",
        "-out",
        "server.pem",
    )


@contextlib.contextmanager
def tunnel(stunnel, root, port, settings):
    config = root / f"tunnel-{port}.conf"
    config.write_text(
        f"foreground = yes\ndebug = 7\npid =\n\n[source]\naccept = {LOOPBACK}:{port}\n{settings}"
    )
    log = config.with_suffix(".log")
    with (
        log.open("wb") as stream,
        subprocess.Popen(
            [stunnel, str(config)], stdout=stream, stderr=subprocess.STDOUT
        ) as process,
    ):
        try:
            # Check the process's bind log without opening a probe connection.
            deadline = time.monotonic() + 20
            while "bound to" not in log.read_text():
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(log.read_text())
                time.sleep(0.05)
            yield log
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


@contextlib.contextmanager
def reserved_port():
    """Keep a port for a tunnel that listens on it by number.

    The socket never listens. On Linux the tunnel may still listen because
    both sides set SO_REUSEADDR. Other systems refuse that second bind.
    """
    with socket.socket() as reservation:
        reservation.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        reservation.bind((LOOPBACK, 0))
        port = reservation.getsockname()[1]
        if sys.platform != "linux":
            reservation.close()
        yield port


def verify(adapterctl, project, base_url):
    runtime = project / "runtime.yaml"
    runtime.write_text(f"""\
apiVersion: id.registrystack.org/formats/adapter/runtime/v1alpha1
kind: AdapterRuntimeConfig
id: verify-demo
endpoints:
  - endpoint: verify-source
    baseUrl: {base_url}
    credential:
      type: basic
      usernameRef: secret:env/VERIFY_LIVE_USER
      passwordRef: secret:env/VERIFY_LIVE_PASS
allowedPrivateCidrs: [10.0.0.0/8]
listener:
  bind: 127.0.0.1:8080
  tlsTermination: loopback-plaintext
database:
  runtimeUrlRef: secret:env/VERIFY_LIVE_DB_RUNTIME
  migrationUrlRef: secret:env/VERIFY_LIVE_DB_MIGRATION
oidc:
  issuers:
    primary:
      issuer: https://issuer.example.invalid
      audience: verify-demo
      allowedClients: [verify-client]
audit:
  hashKeyRef: secret:env/AUDIT_KEY
  destination: stdout
""")
    result = subprocess.run(
        [
            adapterctl,
            "--format=json",
            "verify",
            "--live",
            str(project / "project.yaml"),
            "--runtime-config",
            str(runtime),
        ],
        env={**os.environ, "VERIFY_LIVE_USER": USER, "VERIFY_LIVE_PASS": PASSWORD},
        capture_output=True,
        timeout=15,
        check=False,
    )
    return result.returncode, json.loads(result.stdout)


def run(adapterctl, adapter, stunnel, root, source):
    make_certificates(root)
    project = root / "project"
    shutil.copytree(FIXTURE, project)
    server = (
        f"connect = {LOOPBACK}:{source.server_port}\n"
        f"cert = {root / 'server.pem'}\nkey = {root / 'server.key'}\n"
    )
    with (
        reserved_port() as server_port,
        reserved_port() as client_port,
        tunnel(stunnel, root, server_port, server),
    ):
        for peer, expected_exit in [(PEER, 0), ("wrong.example.invalid", 3)]:
            client = (
                f"client = yes\nconnect = {LOOPBACK}:{server_port}\n"
                f"CAfile = {root / 'ca.pem'}\nverifyChain = yes\n"
                f"sni = {PEER}\ncheckHost = {peer}\n"
            )
            with tunnel(stunnel, root, client_port, client) as log:
                exit_code, report = verify(
                    adapterctl, project, f"http://{LOOPBACK}:{client_port}"
                )
                assert exit_code == expected_exit, report
                assert source.requests == [True], source.requests
                if expected_exit == 0:
                    assert report["status"] == "complete" and report["drove"] == 1, (
                        report
                    )
                    print("Verified peer: exit 0, one expected source request")
                else:
                    assert any(
                        d["code"] == "adapterctl.verify.transport"
                        for d in report["diagnostics"]
                    ), report
                    assert "Subject checks failed" in log.read_text(), log.read_text()
                    print(
                        "Wrong peer name: exit 3, adapterctl.verify.transport, no source request"
                    )

    exit_code, report = verify(
        adapterctl, project, f"http://10.77.0.2:{source.server_port}"
    )
    assert exit_code == 1, report
    assert any(
        d["code"] == "adapter.runtime.insecure-origin"
        and d["path"] == "/endpoints/0/baseUrl"
        for d in report["diagnostics"]
    ), report
    assert source.requests == [True], source.requests
    print(
        "Direct private HTTP probe: exit 1, adapter.runtime.insecure-origin at /endpoints/0/baseUrl"
    )

    startup = subprocess.run(
        [
            adapter,
            "serve",
            "--project",
            str(project),
            "--runtime-config",
            str(project / "runtime.yaml"),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert startup.returncode != 0, startup.stderr
    assert "adapter.runtime.insecure-origin" in startup.stderr, startup.stderr
    assert "/endpoints/0/baseUrl" in startup.stderr, startup.stderr
    print(
        f"Direct private HTTP startup: exit {startup.returncode}, same code and pointer"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapterctl", required=True, type=Path)
    parser.add_argument("--adapter", required=True, type=Path)
    parser.add_argument("--stunnel", default="stunnel")
    args = parser.parse_args()
    with (
        tempfile.TemporaryDirectory(prefix="adapter-source-tls-") as directory,
        http.server.HTTPServer((LOOPBACK, 0), Source) as source,
    ):
        source.requests = []
        thread = threading.Thread(target=source.serve_forever)
        thread.start()
        try:
            run(
                str(args.adapterctl.resolve()),
                str(args.adapter.resolve()),
                args.stunnel,
                Path(directory),
                source,
            )
        finally:
            source.shutdown()
            thread.join()


if __name__ == "__main__":
    main()

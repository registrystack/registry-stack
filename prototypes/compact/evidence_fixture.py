# SPDX-License-Identifier: Apache-2.0
"""Synthetic adult-status workload for a separately managed Evidence listener."""

import base64
import json
import os
import re
import secrets
import select
import shutil
import subprocess
import tempfile
import threading
import time
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import yaml

from common import Issuer, free_port

_JOSE = "application/jose+json"
_REQUIREMENT = "urn:example:requirement:adult-status:v1"
_AUDIENCE = "urn:example:audience:standalone-app"
_CONCEPT = "urn:example:concept:adult-status:v1"
_POSTURE = ["--posture", "development"]


def _request_body():
    return {
        "purpose": "age-check",
        "requirement": _REQUIREMENT,
        "requestNonce": secrets.token_urlsafe(32),
        "subjects": [
            {
                "role": "subject",
                "selector": {
                    "profile": "record-by-id",
                    "values": {"record-id": "adult"},
                },
            }
        ],
    }


def _decode(encoded):
    return base64.b64decode(
        encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True
    )


def _check_reply(raw, nonce, profile="local"):
    """Check the disclosure shape on every call. Native verification runs separately."""
    try:
        reply = json.loads(raw)
        header = json.loads(_decode(reply["protected"]))
        payload = json.loads(_decode(reply["payload"]))
        binding = payload["subjects"][0]["binding"]
        times = [payload.pop(k) for k in ("issuedAt", "observedAt", "validUntil")]
        valid = (
            set(reply) == {"protected", "payload", "signature"}
            and len(_decode(reply["signature"])) == 64
            and re.fullmatch(r"[A-Za-z0-9_-]{43}", header.pop("kid"))
            and header
            == {
                "alg": "ES256",
                "typ": "evidence+jws",
                "cty": "application/evidence+json",
            }
            and all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", t) for t in times)
            and re.fullmatch(r"urn:ulid:[A-Za-z0-9]{26}", payload.pop("id"))
            and re.fullmatch(
                r"sha256:[a-f0-9]{64}", payload.pop("configurationRevision")
            )
            and re.fullmatch(r"urn:evidence:subject:v1_[A-Za-z0-9_-]{43}", binding)
            and payload
            == {
                "schema": "registry.assertion-evidence/v1",
                "type": "Evidence",
                "assuranceProfile": profile,
                "subjectBinding": "audience-scoped",
                "channel": "source",
                "purpose": "age-check",
                "supportsRequirement": _REQUIREMENT,
                "isConformantTo": "urn:example:evidence-type:adult-status:v1",
                "issuedBy": "urn:example:issuer:standalone-evidence",
                "providedBy": "urn:example:provider:standalone-evidence",
                "requestNonce": nonce,
                "audience": _AUDIENCE,
                "subjects": [{"role": "subject", "binding": binding}],
                "supportedValues": [{"providesValueFor": _CONCEPT, "value": True}],
            }
            and payload["supportedValues"][0]["value"] is True
        )
    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
        valid = False
    if not valid:
        raise RuntimeError(
            "Evidence failed signed response or minimum disclosure checks"
        )


@contextmanager
def _issuer():
    class Keys(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path != "/oauth2/jwks":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(keys)))
            self.end_headers()
            self.wfile.write(keys)

    with HTTPServer(("127.0.0.1", 0), Keys) as server:
        issuer = Issuer(f"http://127.0.0.1:{server.server_port}")
        keys = json.dumps(issuer.jwks).encode()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield issuer
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def _source(project, binaries, token_file):
    address = f"127.0.0.1:{free_port()}"
    with subprocess.Popen(
        [
            binaries / "evidencectl",
            "source",
            "mock",
            "serve",
            "--config",
            "mocks/source.yaml",
            "--http-addr",
            address,
            "--bearer-token-file",
            token_file,
        ],
        cwd=project,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as process:
        try:
            readable, _, _ = select.select([process.stdout], [], [], 20)
            if not readable or not process.stdout.readline().startswith(
                b"Source mock ready:"
            ):
                raise RuntimeError("Evidence source mock failed to start")
            yield f"http://{address}"
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                raise


def _run(cwd, binaries, command, *args):
    # Keep transient fixture material out of diagnostics and pin the delegated CLI.
    completed = subprocess.run(
        [binaries / command, *args],
        cwd=cwd,
        timeout=60,
        env={**os.environ, "EVIDENCE_BIN": str(binaries / "evidence")},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if completed.returncode:
        raise RuntimeError(f"{command} {args[0]} failed (exit {completed.returncode})")


class _Evidence:
    def __init__(self, work, binaries, issuer):
        self._work = work
        self._binaries = binaries
        self._issuer = issuer
        self._address = f"127.0.0.1:{free_port()}"
        self.url = f"http://{self._address}"
        self.ready = self.url + "/ready"
        self.config = work / "candidate/runtime.yaml"
        self._refresh()

    def _refresh(self):
        now = int(time.time())
        token = self._issuer.token(
            "urn:example:resource:standalone-evidence",
            "urn:registrystack:evidence:local:client:example-caller",
            client_id="example-caller",
            registry_actor_kind="service",
            registry_posture="development",
            evidence_tags=["standalone-service"],
            evidence_audience=_AUDIENCE,
            scope="evidence:request",
            exp=now + 290,
        )
        self._authorization = "Bearer " + token
        self._renew_at = now + 250

    def _post(self, body):
        if time.time() >= self._renew_at:
            self._refresh()
        headers = {
            "Content-Type": "application/json",
            "Accept": _JOSE,
            "Authorization": self._authorization,
        }
        with closing(HTTPConnection(self._address, timeout=12)) as client:
            client.request("POST", "/v1/evidence", json.dumps(body), headers)
            response = client.getresponse()
            if response.status != 200 or response.headers.get_content_type() != _JOSE:
                raise RuntimeError(
                    f"Evidence expected a signed response (HTTP {response.status})"
                )
            raw = response.read(262145)
        _check_reply(raw, body["requestNonce"])
        return raw

    def request(self):
        self._post(_request_body())

    def verify(self):
        """Pin the expected signer and subject before asking, then verify offline."""
        self._refresh()
        with tempfile.TemporaryDirectory(dir=self._work) as directory:
            path = Path(directory)
            subjects = {
                "subjects": [
                    {"role": "subject", "field": "record-id", "value": "adult"}
                ]
            }
            header = path / "header"
            selector = path / "subjects.json"
            for file, contents in [
                (header, f"Authorization: {self._authorization}\n"),
                (selector, json.dumps(subjects)),
            ]:
                file.touch(mode=0o600)
                file.write_text(contents)
            _run(
                path,
                self._binaries,
                "evidencectl",
                "request",
                "prepare",
                *_POSTURE,
                "--definition",
                "adult-status",
                "--purpose",
                "age-check",
                "--subjects-file",
                selector,
                "--evidence-url",
                self.url,
                "--header",
                f"@{header}",
                "--runtime-config",
                self.config,
                "--name",
                "check",
            )
            retained = path / ".evidence/requests/check"
            response = path / "response.json"
            response.touch(mode=0o600)
            response.write_bytes(
                self._post(json.loads((retained / "request.json").read_text()))
            )
            _run(
                path,
                self._binaries,
                "evidencectl",
                "verify",
                response,
                "--context",
                retained / "verification.json",
                "--output",
                path / "verified.json",
            )


@contextmanager
def evidence_fixture(root: Path, binaries: Path):
    """Keep the issuer, mock and one immutable package alive across server restarts."""
    binaries = binaries.resolve()
    with (
        tempfile.TemporaryDirectory(dir=root.resolve()) as directory,
        _issuer() as issuer,
    ):
        work = Path(directory)
        project = work / "project"
        _run(work, binaries, "evidencectl", "init", project)
        source_token = project / ".generated/secrets/synthetic-source-token"
        _run(work, binaries, "evidencectl", "keygen", "token", "--output", source_token)
        with _source(project, binaries, source_token) as origin:
            fixture = _Evidence(work, binaries, issuer)
            target = project / "local-target.yaml"
            settings = yaml.safe_load(target.read_text())
            settings["service"]["publicOrigin"] = fixture.url
            settings["listener"]["bind"] = fixture._address
            oidc = settings["authentication"]["oidc"]["issuers"]["primary"]
            oidc["issuer"] = issuer.issuer
            oidc["jwksSource"]["uri"] = issuer.issuer + "/oauth2/jwks"
            settings["connections"]["synthetic-register"]["endpoints"]["register"][
                "origin"
            ] = origin
            # One principal drives the whole benchmark. Keep the limiter active
            # but provision enough capacity for sequential bursts before packaging.
            settings["rateLimits"].update(
                requestsPerPrincipalPerMinute=60000, burstPerPrincipal=5000
            )
            target.write_text(yaml.safe_dump(settings, sort_keys=False))
            candidate = fixture.config.parent
            _run(
                work,
                binaries,
                "evidencectl",
                "package",
                project,
                "--target",
                target,
                *_POSTURE,
                "--output",
                candidate,
            )
            shutil.copytree(candidate / "bundle", project / ".generated/package")
            _run(
                work,
                binaries,
                "evidence",
                "authority",
                "activate",
                *_POSTURE,
                "--runtime-config",
                fixture.config,
                "--document",
                candidate / "compiled-authority.yaml",
            )
            yield fixture

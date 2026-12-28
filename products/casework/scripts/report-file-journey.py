#!/usr/bin/env python3
"""Drive a laboratory report from upload to opening through both real services.

`casework serve` and `documents serve` run as separate processes with the
maintained laboratory-report example, a disposable PostgreSQL and S3-compatible
object storage. This script owns the services it starts and removes them.
Set CASEWORK_JOURNEY_POSTGRES_BIN to a PostgreSQL bin directory to use a
fresh loopback cluster in the temporary workspace instead of a container.
The script plays the
identity provider, whose tokens it signs, and the content verifier, which
Registry Stack does not ship.

Name built programs with CASEWORK_BIN, CASEWORKCTL_BIN, DOCUMENTS_BIN and
DOCUMENTSCTL_BIN, or let the script build them.
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import http.client
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EXAMPLE = ROOT / "products/casework/examples/laboratory-report"
POSTGRES = "docker.io/library/postgres:17.11@sha256:67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675"
OBJECT_STORE = "chrislusf/seaweedfs@sha256:ce9e796f1fe6f06968f4c04bdaf8f678dad9c8acdfef3d244133d71bfa6bf882"
CASEWORK_AUDIENCE = "urn:example:casework"
DOCUMENTS_AUDIENCE = "urn:example:documents"
SERVICE = "laboratory-casework"
CUSTODY_BYTES = 10485760
REPORT = b"%PDF-1.7\n" + b"synthetic seed test report \x00\xff\n" * 9000
CORRECTED = b"%PDF-1.7\n" + b"synthetic corrected report\n" * 40
REFUSED = b"%PDF-1.7\nsynthetic report the verifier refuses\n"
PEOPLE = {
    "analyst": ("casework:staff", "human"),
    "colleague": ("casework:staff", "human"),
    "officer": ("casework:certify", "human"),
    "lead": ("casework:supervisor", "human"),
    "administrator": ("casework:admin", "human"),
    "requester": ("casework:request", "service"),
}


def step(message: str) -> None:
    print(f"report file journey: {message}", file=sys.stderr, flush=True)


def sha256(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def run(*command: object, **options) -> str:
    done = subprocess.run([str(part) for part in command], capture_output=True, text=True, **options, check=False)
    if done.returncode:
        raise SystemExit(f"{command[0]} failed ({done.returncode}): {done.stdout[-2000:]}{done.stderr[-2000:]}")
    return done.stdout


def eventually(what: str, check, seconds: int = 60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.25)
    raise SystemExit(f"{what} did not happen within {seconds} seconds")


def private_file(path: Path, content: str) -> None:
    """Create a file that only this user can read, from its first byte on."""
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
        file.write(content)


class Key:
    """One ES256 key, signed with through openssl so the script needs no package."""

    def __init__(self, path: Path, kid: str) -> None:
        self.path, self.kid = path, kid
        private_file(path, run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout"))
        der = subprocess.run(
            ["openssl", "ec", "-in", path, "-outform", "DER"], check=True, capture_output=True
        ).stdout
        # An RFC 5915 key holds the 32-byte scalar after a fixed 7-byte head
        # and ends with the uncompressed point.
        self.public = {
            "alg": "ES256", "crv": "P-256", "kid": kid, "kty": "EC", "use": "sig",
            "x": b64(der[-64:-32]), "y": b64(der[-32:]),
        }
        self.private = {**self.public, "d": b64(der[7:39])}

    def sign(self, claims: dict) -> str:
        head = {"alg": "ES256", "kid": self.kid, "typ": "at+jwt"}
        signing_input = f"{b64(json.dumps(head).encode())}.{b64(json.dumps(claims).encode())}"
        der = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", self.path],
            input=signing_input.encode(), check=True, capture_output=True,
        ).stdout
        first = der[3]
        r, s = der[4 : 4 + first], der[6 + first :]
        fixed = b"".join(int.from_bytes(part, "big").to_bytes(32, "big") for part in (r, s))
        return f"{signing_input}.{b64(fixed)}"


class Outside(http.server.BaseHTTPRequestHandler):
    """The token endpoint and the content verifier: what an office provides."""

    key: Key
    issuer = ""
    client_public: dict = {}

    def do_POST(self) -> None:  # noqa: N802
        body = self.rfile.read(int(self.headers["content-length"]))
        if self.path == "/token":
            form = urllib.parse.parse_qs(body.decode())
            assertion = form["client_assertion"][0].split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(assertion + "=" * (-len(assertion) % 4)))
            if claims["sub"] != SERVICE or form["resource"] != [DOCUMENTS_AUDIENCE]:
                return self.answer(400, {"error": "invalid_client"})
            token = mint(self.key, self.issuer, SERVICE, DOCUMENTS_AUDIENCE, "documents:custody", "service")
            return self.answer(200, {"access_token": token, "token_type": "Bearer", "expires_in": 300})
        assert self.path == "/verify", self.path
        assert self.headers["authorization"] == "Bearer synthetic-verifier"
        assert self.headers["x-content-sha256"] == hashlib.sha256(body).hexdigest()
        return self.answer(200, {"verdict": "rejected" if body == REFUSED else "approved"})

    def answer(self, status: int, value: dict) -> None:
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        pass


def mint(key: Key, issuer: str, subject: str, audience: str, scope: str, kind: str) -> str:
    now = int(time.time())
    return key.sign({
        "iss": issuer, "aud": audience, "sub": subject, "client_id": subject, "azp": subject,
        "scope": scope, "registry_actor_kind": kind, "iat": now, "exp": now + 300, "jti": str(uuid.uuid4()),
    })


class Answer:
    def __init__(self, status: int, headers, body: bytes) -> None:
        self.status, self.headers, self.body = status, headers, body

    def json(self) -> dict:
        return json.loads(self.body)

    def expect(self, status: int, code: str | None = None) -> "Answer":
        found = self.json().get("code") if code else None
        if self.status != status or found != code:
            raise SystemExit(f"expected {status} {code or ''}, got {self.status}: {self.body[:800]!r}")
        return self


def call(url: str, token: str, method: str = "GET", body: bytes | None = None, headers: dict | None = None) -> Answer:
    request = urllib.request.Request(url, data=body, method=method, headers={
        "authorization": f"Bearer {token}", **(headers or {}),
    })
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return Answer(response.status, response.headers, response.read())
    except urllib.error.HTTPError as error:
        return Answer(error.code, error.headers, error.read())


class Service:
    """One real program, stopped the hard way: a crash is the case to survive."""

    def __init__(self, name: str, command: list, origin: str, log: Path) -> None:
        self.name, self.command, self.origin, self.log = name, [str(part) for part in command], origin, log
        self.process: subprocess.Popen | None = None

    def start(self, *, env=None) -> None:
        with self.log.open("ab") as log:
            self.process = subprocess.Popen(self.command, stdout=log, stderr=log, env=env)

        def ready() -> bool:
            if self.process.poll() is not None:
                raise SystemExit(f"{self.name} stopped: {self.log.read_text()[-3000:]}")
            try:
                with urllib.request.urlopen(f"{self.origin}/ready", timeout=2) as response:
                    return response.status == 200
            except OSError:
                return False

        eventually(f"{self.name} readiness", ready)

    def kill(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGKILL)
            self.process.wait()


def programs() -> dict[str, Path]:
    names = {"casework": "CASEWORK_BIN", "caseworkctl": "CASEWORKCTL_BIN",
             "documents": "DOCUMENTS_BIN", "documentsctl": "DOCUMENTSCTL_BIN"}
    if not all(os.environ.get(variable) for variable in names.values()):
        step("building the four programs")
        subprocess.run(
            ["cargo", "build", "--locked", "--bins"]
            + [part for name in names for part in ("-p", f"registry-{name}")],
            cwd=ROOT, check=True,
        )
    metadata = json.loads(run("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1", cwd=ROOT))
    built = Path(metadata["target_directory"]) / "debug"
    found = {name: Path(os.environ.get(variable) or built / name) for name, variable in names.items()}
    for name, path in found.items():
        if not os.access(path, os.X_OK):
            raise SystemExit(f"{name} is not an executable program: {path}")
    return found


def reserved_port() -> tuple[socket.socket, int]:
    """A loopback port and the socket that keeps it for a program that listens later.

    On Linux that program may listen beside the bound socket, because its
    listener sets SO_REUSEADDR too. Elsewhere only the number is kept.
    """
    held = socket.socket()
    held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    held.bind(("127.0.0.1", 0))
    port = held.getsockname()[1]
    if sys.platform != "linux":
        held.close()
    return held, port


def replaced(text: str, changes: dict[str, str]) -> str:
    """Bind an example to this run, and fail when the example moved away."""
    for before, after in changes.items():
        if text.count(before) != 1:
            raise SystemExit(f"the example changed shape at {before!r}")
        text = text.replace(before, after)
    return text


class Journey:
    def __init__(self, work: Path) -> None:
        self.work = work
        self.containers: list[str] = []
        self.services: list[Service] = []
        self.native = os.environ.get("CASEWORK_JOURNEY_POSTGRES_BIN")
        self.cluster = self.work / "postgres-data"

    def container(self, name: str, *arguments: object) -> str:
        identity = f"casework-report-file-journey-{name}-{secrets.token_hex(4)}"
        self.containers.append(identity)
        run("docker", "run", "--detach", "--name", identity, *arguments)
        return identity

    def port(self, container: str, inside: int) -> str:
        return run("docker", "port", container, f"{inside}/tcp").splitlines()[0]

    def close(self) -> None:
        for service in self.services:
            service.kill()
        if self.native and (self.cluster / "postmaster.pid").exists():
            run(Path(self.native) / "pg_ctl", "-D", self.cluster, "-m", "fast", "stop")
        for container in self.containers:
            subprocess.run(["docker", "rm", "--force", "--volumes", container], capture_output=True, check=False)

    def secret(self, product: str, name: str, value: str) -> None:
        directory = self.work / product / "secrets"
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        private_file(directory / name, value)

    def infrastructure(self, *, postgres_env=None) -> None:
        self.admin_password = secrets.token_hex(16)
        environment = self.work / "postgres.env"
        private_file(environment, f"POSTGRES_PASSWORD={self.admin_password}\n")
        if self.native:
            secret = self.work / "initial-password"
            private_file(secret, self.admin_password + "\n")
            run(Path(self.native) / "initdb", "-D", self.cluster, "--username=postgres", "--no-locale",
                "--encoding=UTF8", "--auth-local=peer", "--auth-host=scram-sha-256", f"--pwfile={secret}")
            secret.unlink()
            held, self.port_number = reserved_port()
            with held:
                run(Path(self.native) / "pg_ctl", "-D", self.cluster, "-l", self.work / "postgres.log",
                    "-o", f"-p {self.port_number} -h 127.0.0.1 -k ''", "-w", "start", env=postgres_env)
        else:
            self.postgres = self.container("postgres", "--publish", "127.0.0.1::5432",
                                           "--env-file", environment, POSTGRES)
        access, secret = "journey-access", secrets.token_hex(16)
        self.secret("documents", "s3-access-key-id", access)
        self.secret("documents", "s3-secret-access-key", secret)
        # The image reads its credentials as its own user, so this one file is
        # readable to all. The work directory around it is this user's alone.
        config = self.work / "object-store"
        config.mkdir()
        config.chmod(0o755)
        private_file(config / "s3.json", json.dumps({"identities": [{
            "name": "journey", "credentials": [{"accessKey": access, "secretKey": secret}],
            "actions": ["Admin", "Read", "Write", "List", "Tagging"],
        }]}))
        (config / "s3.json").chmod(0o644)
        store = self.container("objects", "--publish", "127.0.0.1::8333", "--volume", f"{config}:/config:ro",
                               OBJECT_STORE, "server", "-s3", "-s3.config=/config/s3.json", "-dir=/data")
        self.objects = f"http://{self.port(store, 8333)}"

        def postgres_ready() -> bool:
            return subprocess.run(["docker", "exec", self.postgres, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"],
                                  capture_output=True, check=False).returncode == 0

        def objects_ready() -> bool:
            try:
                return urllib.request.urlopen(f"{self.objects}/healthz", timeout=2).status == 200
            except OSError:
                return False

        if not self.native:
            eventually("PostgreSQL readiness", postgres_ready)
        eventually("object storage readiness", objects_ready)
        curl = self.work / "curl.config"
        private_file(curl, f'user = "{access}:{secret}"\n')
        run("curl", "--fail", "--silent", "--show-error", "--config", curl,
            "--aws-sigv4", "aws:amz:us-east-1:s3", "-X", "PUT", f"{self.objects}/reports")

    def database(self, product: str) -> None:
        host = f"127.0.0.1:{self.port_number}" if self.native else self.port(self.postgres, 5432)
        for role in ("runtime", "migration"):
            password = secrets.token_hex(16)
            self.secret(product, f"{role}-database-url",
                        f"postgresql://{product}_{role}:{password}@{host}/{product}")
        self.secret(product, "admin-url", f"postgresql://postgres:{self.admin_password}@{host}/postgres")

    def configure(self) -> None:
        self.key = Key(self.work / "issuer.pem", "journey-issuer")
        client = Key(self.work / "client.pem", "journey-casework")
        self.outside = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Outside)
        self.outside.daemon_threads = True
        origin = f"http://127.0.0.1:{self.outside.server_port}"
        self.issuer = "https://identity.laboratory.example.test"
        Outside.key, Outside.issuer = self.key, self.issuer
        threading.Thread(target=self.outside.serve_forever, daemon=True).start()
        jwks = json.dumps({"keys": [self.key.public]})
        # Kept until the script ends, so the ports stay theirs across restarts.
        self.reserved = {name: reserved_port() for name in ("casework", "documents", "metrics")}
        ports = {name: port for name, (_, port) in self.reserved.items()}
        self.casework_origin = f"http://127.0.0.1:{ports['casework']}"
        self.documents_origin = f"http://127.0.0.1:{ports['documents']}"
        self.metrics = f"http://127.0.0.1:{ports['metrics']}/metrics"
        for product in ("casework", "documents"):
            self.database(product)
            self.secret(product, "jwks", jwks)
            self.secret(product, f"{product}-audit-key", secrets.token_hex(32))
            (self.work / product / "audit").mkdir(mode=0o700)
        self.secret("casework", "document-store-client-id", SERVICE)
        self.secret("casework", "document-store-client-key", json.dumps(client.private))
        self.secret("documents", "content-verifier-authorization", "synthetic-verifier")

        project = self.work / "casework/project"
        shutil.copytree(EXAMPLE, project)
        self.casework_audit = self.work / "casework/audit/audit.ndjson"
        self.casework_config = self.work / "casework/runtime.yaml"
        self.casework_config.write_text(replaced((EXAMPLE / "runtime.example.yaml").read_text(), {
            "root: /srv/registry-casework/package": f"root: {self.work}/casework/package",
            "bind: 127.0.0.1:8100": f"bind: 127.0.0.1:{ports['casework']}",
            "root: /run/secrets/registry-casework": f"root: {self.work}/casework/secrets",
            "  migrationUrlRef: secret:file/migration-database-url\n":
                "  migrationUrlRef: secret:file/migration-database-url\n  transport: loopback-plaintext\n",
            "allowedClients: [casework-client, certification-office]":
                f"allowedClients: [{', '.join(PEOPLE)}]\n"
                "        jwksSource: {type: static, documentRef: secret:file/jwks}",
            "path: /var/lib/registry-casework/audit.ndjson": f"path: {self.casework_audit}",
            "baseUrl: https://documents.laboratory.example.test": f"baseUrl: {self.documents_origin}",
            "tokenEndpoint: https://identity.laboratory.example.test/oauth2/token": f"tokenEndpoint: {origin}/token",
        }) + f"metricsListener:\n  bind: 127.0.0.1:{ports['metrics']}\n")

        package = self.work / "documents/package"
        self.documents_config = self.work / "documents/runtime.yaml"
        self.documents_config.write_text(f"""\
apiVersion: id.registrystack.org/formats/documents/runtime/v1alpha1
kind: DocumentsRuntimeConfig
identity: {{databaseId: laboratory-documents}}
package: {{root: {package}}}
listener:
  bind: 127.0.0.1:{ports['documents']}
  tlsTermination: loopback-plaintext
  networkExposure: private-address
secretProviders:
  file: {{root: {self.work}/documents/secrets}}
database:
  runtimeUrlRef: secret:file/runtime-database-url
  migrationUrlRef: secret:file/migration-database-url
  transport: loopback-plaintext
authentication:
  oidc:
    issuers:
      main:
        issuer: {self.issuer}
        audience: {DOCUMENTS_AUDIENCE}
        allowedClients: from-package
        jwksSource: {{type: static, documentRef: secret:file/jwks}}
audit:
  destination: file
  path: {self.work}/documents/audit/audit.ndjson
  retentionDays: 90
  hashKeyRef: secret:file/documents-audit-key
storage:
  type: s3
  url: {self.objects}
  bucket: reports
  region: us-east-1
  pathStyle: true
  accessKeyIdRef: secret:file/s3-access-key-id
  secretAccessKeyRef: secret:file/s3-secret-access-key
contentVerification:
  type: http
  url: {origin}/verify
  authorizationRef: secret:file/content-verifier-authorization
  policyId: journey
cleanup: {{erasure: active}}
""")

    def install(self, binaries: dict[str, Path]) -> None:
        run(binaries["caseworkctl"], "package", self.work / "casework/project",
            "--output", self.work / "casework/package")
        # The least the policy may allow: a file, its replacement and the reports,
        # but no third announced upload.
        custody = self.work / "documents/project"
        shutil.copytree(EXAMPLE / "document-store", custody)
        policy = custody / "documents.yaml"
        policy.write_text(replaced(policy.read_text(), {
            "maximumCustodianBytes: 107374182400": f"maximumCustodianBytes: {CUSTODY_BYTES}"}))
        run(binaries["documentsctl"], "package", custody,
            "--output", self.work / "documents/package")
        for product, config in (("casework", self.casework_config), ("documents", self.documents_config)):
            ctl = binaries[f"{product}ctl"]
            run(ctl, "provision", "--runtime-config", config,
                "--admin-url-file", self.work / product / "secrets/admin-url")
            run(ctl, "apply", "--runtime-config", config)
            (self.work / product / "secrets/admin-url").unlink()
        self.casework = Service("casework", [binaries["casework"], "--runtime-config", self.casework_config, "serve"],
                                self.casework_origin, self.work / "casework.log")
        self.documents = Service("documents",
                                 [binaries["documents"], "--runtime-config", self.documents_config, "serve"],
                                 self.documents_origin, self.work / "documents.log")
        self.services = [self.casework, self.documents]
        # Casework starts and serves while its Document Store is not there yet.
        self.casework.start()
        self.documents.start()

    # Calls, each under the caller's own Casework token.
    def as_(self, who: str, method: str, path: str, body: object = None, revision: int | None = None,
            headers: dict | None = None) -> Answer:
        scope, kind = PEOPLE[who]
        sent = {"idempotency-key": str(uuid.uuid4()), **(headers or {})}
        if revision is not None:
            sent["if-match"] = f'"{revision}"'
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode()
            sent["content-type"] = "application/json"
        if method == "GET":
            sent.pop("idempotency-key")
        token = mint(self.key, self.issuer, who, CASEWORK_AUDIENCE, scope, kind)
        return call(self.casework_origin + path, token, method, body, sent)

    def staff(self) -> None:
        people = lambda *names: [{"issuer": self.issuer, "subject": name} for name in names]  # noqa: E731
        for revision, (queue, staff) in enumerate((
            ("laboratory", people("analyst", "colleague")), ("certification", people("officer")),
        )):
            self.as_("administrator", "POST", "/v1/directory/bootstrap", {
                "teamId": f"{queue}-team", "queueId": queue, "staff": staff, "supervisors": people("lead"),
            }, revision=revision).expect(200)

    def held_case(self, reference: str, shown: dict | None = None) -> tuple[str, str]:
        """A test the analyst holds or, with a file to show, a lot the officer holds."""
        policy, queue, who, snapshot = ("seed-tests", "laboratory", "analyst", {"samplingVisit": "visit-7"})
        if shown:
            policy, queue, who, snapshot = ("certify-seed-lots", "certification", "officer", {"report": shown})
        request = self.as_("requester", "POST", "/v1/review-requests", {
            "policy": {"id": policy},
            "subject": {"source": "seed-certification", "type": "seed-lot", "id": reference,
                        "version": "1", "digest": sha256(reference.encode())},
            "requesterReference": reference,
            "context": {"mode": "submitted", "snapshot": {"lot": reference, **snapshot}},
        }).expect(201).json()["requestId"]
        tasks = self.as_(who, "GET", f"/v1/review-tasks?queue={queue}&limit=100").expect(200).json()["items"]
        task = next(item for item in tasks if item["requestId"] == request)
        self.as_(who, "POST", f"/v1/review-tasks/{task['taskId']}/claim",
                 revision=task["revision"]).expect(200)
        return request, task["taskId"]

    def attach(self, task: str, content: bytes, who: str = "analyst") -> Answer:
        return self.as_(who, "PUT", f"/v1/review-tasks/{task}/file", content, headers={
            "content-type": "application/pdf", "registry-content-digest": sha256(content),
        })

    def announce(self, task: str, digest: str, length: int) -> None:
        """Start an upload, send none of its content, and hang up once the case lists it."""
        scope, kind = PEOPLE["analyst"]

        def listed() -> bool:
            caller = http.client.HTTPConnection(self.casework_origin.removeprefix("http://"), timeout=10)
            try:
                caller.putrequest("PUT", f"/v1/review-tasks/{task}/file")
                for name, value in {
                    "authorization": "Bearer " + mint(self.key, self.issuer, "analyst", CASEWORK_AUDIENCE, scope, kind),
                    "content-type": "application/pdf", "content-length": str(length),
                    "registry-content-digest": digest, "idempotency-key": str(uuid.uuid4()),
                }.items():
                    caller.putheader(name, value)
                caller.endheaders()
                for _ in range(10):
                    current = self.as_("analyst", "GET", f"/v1/review-tasks/{task}/file")
                    if current.status == 200 and current.json()["file"]["digest"] == digest:
                        return True
                    time.sleep(0.1)
                return False
            finally:
                caller.close()
        eventually("room for the next upload", listed)

    def file_when(self, task: str, status: str) -> dict:
        def check() -> dict | None:
            value = self.as_("analyst", "GET", f"/v1/review-tasks/{task}/file").expect(200).json()
            return value["file"] if value["status"] == status else None
        return eventually(f"the file reading as {status}", check)

    def settle(self, task: str, report: dict) -> Answer:
        revision = self.as_("analyst", "GET", f"/v1/review-tasks/{task}").expect(200).json()["revision"]
        return self.as_("analyst", "POST", f"/v1/review-tasks/{task}/decisions", {"decision": {
            "type": "answer", "outcome": "tested", "result": {
                "cleaning": "passed", "germination": "failed", "moisturePercent": 11.4,
                "testedOn": "2026-12-21", "reportNumber": "LAB-2026-118", "report": report,
            },
        }}, revision=revision)

    def waiting_removals(self) -> int:
        with urllib.request.urlopen(self.metrics, timeout=5) as response:
            lines = response.read().decode().splitlines()
        return int(float(next(line for line in lines if line.startswith("casework_pending_file_deletions ")).split()[1]))

    def walk(self) -> None:
        step("the laboratory attaches a report, settles, and the requester opens that version")
        request, task = self.held_case("LOT-1")
        attached = self.attach(task, REPORT).expect(200).json()["file"]
        report = self.file_when(task, "ready")
        assert report == attached and report["digest"] == sha256(REPORT), report
        assert self.as_("analyst", "GET", f"/v1/review-tasks/{task}/file/content").expect(200).body == REPORT
        self.settle(task, report).expect(204)
        result = self.as_("requester", "GET", f"/v1/review-requests/{request}/result").expect(200).json()
        assert result["result"]["report"] == report, result
        opened = self.as_("requester", "GET", f"/v1/review-requests/{request}/result/file").expect(200)
        assert opened.body == REPORT and opened.headers["content-type"] == "application/pdf"
        assert opened.headers["content-disposition"] == "attachment", opened.headers

        step("nobody else opens it, in Casework or at the Document Store")
        for who in ("analyst", "colleague"):
            self.as_(who, "GET", f"/v1/review-tasks/{task}/file/content").expect(404, "request.not-found")
        for who in ("analyst", "lead", "administrator"):
            refused = self.as_(who, "GET", f"/v1/review-requests/{request}/result/file")
            assert refused.status == 403, (who, refused.status, refused.body)
        direct = f"{self.documents_origin}/v1/documents/{report['documentId']}/versions/{report['versionId']}/content"
        scope, kind = PEOPLE["requester"]
        for audience in (CASEWORK_AUDIENCE, DOCUMENTS_AUDIENCE):
            answer = call(direct, mint(self.key, self.issuer, "requester", audience, scope, kind))
            assert answer.status in (401, 403), (audience, answer.status)

        step("the requester shows the report to its own officer, who opens it while holding that case")
        _, certifying = self.held_case("LOT-1-CERTIFY", shown=report)
        shown = f"/v1/review-tasks/{certifying}/context/file"
        assert self.as_("officer", "GET", shown).expect(200).body == REPORT
        for who in ("analyst", "lead"):
            self.as_(who, "GET", shown).expect(404, "request.not-found")
        revision = self.as_("officer", "GET", f"/v1/review-tasks/{certifying}").expect(200).json()["revision"]
        self.as_("officer", "POST", f"/v1/review-tasks/{certifying}/release", revision=revision).expect(200)
        self.as_("officer", "GET", shown).expect(404, "request.not-found")

        step("a refused and a replaced file are never named by a result")
        request, task = self.held_case("LOT-2")
        self.attach(task, REFUSED).expect(200)
        rejected = self.file_when(task, "rejected")
        self.settle(task, rejected).expect(409, "review.file-not-ready")
        self.settle(task, report).expect(409, "review.file-not-attached")
        self.attach(task, CORRECTED).expect(200)

        step("Casework is killed between the upload and settling, and the case continues")
        self.casework.kill()
        self.casework.start()
        corrected = self.file_when(task, "ready")
        self.settle(task, rejected).expect(409, "review.file-not-attached")

        step("Document Store is killed, settling waits, and the case continues")
        self.documents.kill()
        self.settle(task, corrected).expect(503, "review.file-store-unavailable")
        self.as_("requester", "GET", f"/v1/review-requests/{request}/result").expect(202)
        self.documents.start()
        self.settle(task, corrected).expect(204)
        assert self.as_("requester", "GET", f"/v1/review-requests/{request}/result/file").expect(200).body == CORRECTED

        step("uploads that never start leave room for the file of another case")
        request, task = self.held_case("LOT-4")
        for number in range(6):
            self.announce(task, sha256(f"never sent {number}".encode()), CUSTODY_BYTES * 2 // 5)
        _, other = self.held_case("LOT-5")
        eventually("room for the file of another case", lambda: self.attach(other, REPORT).status == 200)
        self.file_when(other, "ready")
        for reference, held in (("LOT-4", task), ("LOT-5", other)):
            self.as_("analyst", "DELETE", f"/v1/review-tasks/{held}/file").expect(204)

        step("a cancelled case leaves no file behind")
        request, task = self.held_case("LOT-3")
        abandoned = self.attach(task, REPORT).expect(200).json()["file"]
        subject = {"source": "seed-certification", "type": "seed-lot", "id": "LOT-3",
                   "version": "1", "digest": sha256(b"LOT-3")}
        self.as_("requester", "POST", f"/v1/review-requests/{request}/cancel",
                 {"subject": subject, "reason": "Sent twice"}).expect(200)
        eventually("the removal of every unnamed file", lambda: self.waiting_removals() == 0)
        service = mint(self.key, self.issuer, SERVICE, DOCUMENTS_AUDIENCE, "documents:custody", "service")
        for file, kept in ((abandoned, False), (rejected, False), (report, True), (corrected, True)):
            url = f"{self.documents_origin}/v1/documents/{file['documentId']}/versions/{file['versionId']}/content"
            assert (call(url, service).status == 200) is kept, (file, kept)

        step("both audit journals and logs hold no content, digest or credential")
        records = [json.loads(line) for line in self.casework_audit.read_text().splitlines()]
        # A refused opening closes its record as unfinished and names no document.
        released = [entry for entry in records if entry["record"].get("event") == "casework.review-file-opened"
                    and "documentPseudonym" in entry["record"]]
        assert len(released) == 4, f"four openings were released and {len(released)} are recorded"
        written = self.casework_audit.read_text() + self.casework.log.read_text() + self.documents.log.read_text()
        for private in ("synthetic seed test", sha256(REPORT), report["documentId"], "LAB-2026-118", "eyJ"):
            assert private not in written, f"{private!r} was written"


def main() -> int:
    for command in ("cargo", "curl", "docker", "openssl"):
        if not shutil.which(command):
            raise SystemExit(f"{command} is required")
    os.umask(0o077)
    binaries = programs()
    # Python creates this directory with mode 0700.
    with tempfile.TemporaryDirectory(prefix="casework-report-file-") as directory:
        journey = Journey(Path(directory).resolve())
        try:
            step("starting a disposable PostgreSQL and object storage")
            journey.infrastructure()
            journey.configure()
            journey.install(binaries)
            journey.staff()
            journey.walk()
        finally:
            journey.close()
    step("passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

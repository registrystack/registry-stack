# SPDX-License-Identifier: Apache-2.0
"""Run the production Evidence listener against disposable, local test identities.

By default only definitions discovery and denials run. In an isolated network,
--isolated-source-ip adds a synthetic HTTPS register and a signed assertion.
"""

import argparse
import base64
import hmac
import ipaddress
import json
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
from contextlib import closing, contextmanager, nullcontext
from datetime import UTC, datetime, timedelta
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import UnixStreamServer
from uuid import uuid4

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

import production_permit as permit
from common import free_port
from evidence_fixture import _AUDIENCE as AUDIENCE
from evidence_fixture import _REQUIREMENT as REQUIREMENT
from evidence_fixture import _CONCEPT as CONCEPT
from evidence_fixture import _decode, _issuer, _request_body, _run

PROJECT = Path(__file__).resolve().parents[2] / "products/evidence/examples/standalone"
RESOURCE = "urn:example:resource:standalone-evidence"
DEFINITIONS = "/v1/evidence-definitions"


def check_ready(reply):
    if (
        reply.get("status") != "ready"
        or reply.get("posture") != "production"
        or reply.get("developmentSettings") != []
    ):
        raise RuntimeError("Expected production readiness without development settings")


def check_definitions(reply, requirement=REQUIREMENT):
    if (
        reply.get("assuranceProfile") != "production"
        or reply.get("audience") != AUDIENCE
        or not any(
            item.get("requirement") == requirement
            and re.fullmatch(
                r"sha256:[a-f0-9]{64}", item.get("configurationRevision", "")
            )
            for item in reply.get("definitions", [])
        )
    ):
        raise RuntimeError("Missing production definition or wrong audience")
    return next(
        item["configurationRevision"]
        for item in reply["definitions"]
        if item["requirement"] == requirement
    )


def check_audit(raw, protected, answers=()):
    if any(value in raw for value in protected):
        raise RuntimeError("The authorization audit contains protected values")
    events = [
        event
        for event in map(json.loads, raw.splitlines())
        if event["schema"] != "evidence-activation-audit/v1"
    ]
    denials = 2 if any(a[0] == permit.REQUIREMENT for a in answers) else 1
    if len(events) != denials + 2 * len(answers) or any(
        event["schema"] != "registry.evidence.audit.authorization-refusal/v2"
        or event["record"]["decision"] != "not-authorized"
        or event["record"]["phase"] != "denial"
        or event["record"]["assuranceProfile"] != "production"
        for event in events[:denials]
    ):
        raise RuntimeError("Expected production authorization denials")
    operations = set()
    released = set()
    for i, (requirement, concept, evidence, signing_key) in enumerate(answers):
        start = denials + i * 2
        access, release = events[start : start + 2]
        operation = access["correlation"]
        if (
            not operation
            or operation in operations
            or evidence in released
            or any(
                e["schema"] != "registry.evidence.audit/v3"
                or e["record"]["assuranceProfile"] != "production"
                or e["correlation"] != operation
                or e["record"]["operation"] != operation
                or e["record"]["requirement"] != requirement
                for e in (access, release)
            )
            or access["record"]["phase"] != "access-attempt"
            or access["record"]["decision"] != "authorized"
            or release["record"]["phase"] != "disclosure-release"
            or release["record"]["decision"] != "released"
            or release["record"]["signingKeyId"] != signing_key
            or release["record"]["evidenceId"] != evidence
            or release["record"]["disclosedConcepts"] != [concept]
        ):
            raise RuntimeError("Expected correlated access and signed release")
        operations.add(operation)
        released.add(evidence)


def test_tls(work, ip):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    server_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    ca = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Probe CA")])
    leaf = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test register")])
    cert = (
        x509.CertificateBuilder()
        .issuer_name(ca)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
    )
    root = (
        cert.subject_name(ca)
        .public_key(ca_key.public_key())
        .serial_number(1)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, None, None),
            critical=True,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    server = (
        cert.subject_name(leaf)
        .public_key(server_key.public_key())
        .serial_number(2)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    (work / "ca.pem").write_bytes(root.public_bytes(serialization.Encoding.PEM))
    (work / "ca.pem").chmod(0o400)
    identity = work / "test-identity.pem"
    identity.touch(mode=0o600)
    identity.write_bytes(
        server.public_bytes(serialization.Encoding.PEM)
        + server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(identity)
    return context


@contextmanager
def synthetic_source(work, ip, token, review=None):
    records = {
        "/people/adult": (PROJECT / "mocks/cases/people-adult.json").read_bytes()
    }
    applications = {}
    if review:
        applications = {
            review["applicationId"]: review["outcome"],
            str(uuid4()): permit.REJECTED,
        }
        for application, outcome in applications.items():
            records["/permits/" + application] = json.dumps(
                {
                    "total": 1,
                    "record": {
                        "record_id": application,
                        "outcome": outcome,
                        "notes": permit.PRIVATE,
                    },
                }
            ).encode()

    class Register(BaseHTTPRequestHandler):
        timeout = 3

        def log_message(self, *_):
            pass

        def do_GET(self):
            self.server.requests.append(self.path)
            if self.headers.get("Authorization") != "Bearer " + token:
                self.send_error(401)
                return
            if self.path not in records:
                self.send_error(404)
                return
            payload = records[self.path]
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with HTTPServer((ip, 0), Register) as server:
        server.requests = []
        server.applications = applications
        server.socket = test_tls(work, ip).wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def sign(key, request):
    # Match the one version and wire format of the platform TestTransit fixture.
    digest = base64.b64decode(request["input"], validate=True)
    if (
        request.get("key_version") != "1"
        or request.get("marshaling_algorithm") != "jws"
        or request.get("prehashed") is not True
        or len(digest) != 32
    ):
        raise ValueError("Unexpected Transit request")
    der = key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    raw = b"".join(n.to_bytes(32) for n in utils.decode_dss_signature(der))
    return "vault:v1:" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@contextmanager
def transit(work):
    private = json.loads((work / "test-key/signing-p256-private-jwk").read_bytes())
    key = ec.derive_private_key(int.from_bytes(_decode(private["d"])), ec.SECP256R1())
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    class Proxy(BaseHTTPRequestHandler):
        timeout = 3

        def log_message(self, *_):
            pass

        def reply(self, data):
            body = json.dumps({"data": data}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path != "/v1/transit/keys/evidence-signing":
                self.send_error(404)
                return
            self.reply(
                {
                    "type": "ecdsa-p256",
                    "derived": False,
                    "exportable": False,
                    "allow_plaintext_backup": False,
                    "supports_signing": True,
                    "latest_version": 1,
                    "min_encryption_version": 1,
                    "keys": {"1": {"public_key": pem.decode()}},
                }
            )

        def do_POST(self):
            if self.path != "/v1/transit/sign/evidence-signing/sha2-256":
                self.send_error(404)
                return
            try:
                length = int(self.headers["Content-Length"])
                if not 0 < length <= 4096:
                    raise ValueError
                signature = sign(key, json.loads(self.rfile.read(length)))
            except (ValueError, KeyError, TypeError):
                self.send_error(400)
                return
            self.reply({"signature": signature})

    with UnixStreamServer(str(work / "transit.sock"), Proxy) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield
        finally:
            server.shutdown()
            worker.join()


def stage(work, binaries, issuer, address, source, rate_limits=None):
    def run(binary, *args):
        result = subprocess.run(
            [binaries / binary, *args],
            cwd=work,
            env={**os.environ, "EVIDENCE_BIN": str(binaries / "evidence")},
            timeout=60,
            capture_output=True,
            check=False,
        )
        if result.returncode:
            codes = re.findall(rb"error\[([a-z0-9.-]+)\]", result.stderr)
            raise RuntimeError(
                f"{binary} {args[0]} failed ({result.returncode}) {codes}"
            )

    target = yaml.safe_load((PROJECT / "local-target.yaml").read_text())
    authority = yaml.safe_load((PROJECT / "dev-authority.yaml").read_text())
    target["id"] = authority["target"] = target["assuranceProfile"] = "production"
    target["authority"] = "authority.yaml"
    target["package"]["root"] = str(work / "activated/bundle")
    target["service"]["publicOrigin"] = "https://evidence.example.test"
    target["listener"].update(
        bind=address, tlsTermination="operator-controlled-upstream"
    )
    oidc = target["authentication"]["oidc"]["issuers"]["primary"]
    oidc["issuer"] = issuer.issuer
    oidc["jwksSource"]["uri"] = issuer.issuer + "/oauth2/jwks"
    oidc["allowedClients"] = ["example-caller"]
    endpoint = target["connections"]["synthetic-register"]["endpoints"]["register"]
    endpoint["origin"] = "https://source.example.invalid"
    if source:
        ip, port = source.server_address
        endpoint.update(origin=f"https://{ip}:{port}", tlsTrustProfile="test-register")
        target["connections"]["synthetic-register"]["allowedPrivateCidrs"] = [
            f"{ip}/32"
        ]
        target["outboundTls"] = {
            "systemRoots": True,
            "trustProfiles": {"test-register": {"caBundleFile": str(work / "ca.pem")}},
        }
    target["secretProviders"]["file"]["root"] = str(work / "secrets")
    target["rateLimits"].update(rate_limits or {})
    target["audit"]["path"] = str(work / "audit/evidence.jsonl")
    (work / "audit").mkdir(mode=0o700)
    run(
        "evidencectl",
        "keygen",
        "signing",
        "--output-dir",
        work / "test-key",
        "--public-output",
        work / "signing.jwk.json",
    )
    target["signer"] = {
        "type": "transit",
        "algorithm": "ES256",
        "publicJwkFile": "signing.jwk.json",
        "unixSocketPath": str(work / "transit.sock"),
        "mount": "transit",
        "keyName": "evidence-signing",
        "keyVersion": 1,
        "attemptTimeoutMilliseconds": 2000,
    }
    project = (
        permit.stage_project(PROJECT, work, authority)
        if source and source.applications
        else PROJECT
    )
    (work / "target.yaml").write_text(yaml.safe_dump(target))
    (work / "authority.yaml").write_text(yaml.safe_dump(authority))
    if project != PROJECT:
        run(
            "evidencectl",
            "test",
            project,
            "--target",
            work / "target.yaml",
            "--fixture",
            "fixtures/permit-review.yaml",
        )
    candidate = work / "candidate"
    run(
        "evidencectl",
        "package",
        project,
        "--target",
        work / "target.yaml",
        "--output",
        candidate,
    )
    shutil.copytree(candidate / "bundle", work / "activated/bundle")
    for name in ["subject-binding-hmac-key", "audit-hmac-key"]:
        run("evidencectl", "keygen", "secret", "--output", work / "secrets" / name)
    config = candidate / "runtime.yaml"
    run(
        "evidence",
        "authority",
        "activate",
        "--runtime-config",
        config,
        "--document",
        candidate / "compiled-authority.yaml",
    )
    return config


def get(address, path, expected, token=None):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    with closing(HTTPConnection(address, timeout=5)) as client:
        client.request("GET", path, headers=headers)
        response = client.getresponse()
        if response.status != expected:
            raise RuntimeError(
                f"{path} expected HTTP {expected}, got {response.status}"
            )
        if expected == 200:
            return json.loads(response.read(262145))
        return None


def expected_binding(work, body):
    # Independent expectation for the fixture's one string selector and v1 key.
    # Mirror registry-evidence/src/binding.rs, never trust a returned binding.
    def field(text):
        data = text.encode()
        return len(data).to_bytes(4) + data

    subject = body["subjects"][0]
    selector = subject["selector"]
    canonical = (
        field("registry-evidence/subject-binding/v1")
        + (1).to_bytes(4)
        + field("urn:example:trust:standalone-evidence")
        + field(AUDIENCE)
        + field(body["purpose"])
        + field(subject["role"])
        + field(selector["profile"])
        + (1).to_bytes(4)
        + field("record-id")
        + bytes([1])
        + field(selector["values"]["record-id"])
    )
    key = (work / "secrets/subject-binding-hmac-key").read_bytes()
    digest = hmac.digest(key, canonical, "sha256")
    return (
        "urn:evidence:subject:v1_"
        + base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    )


def request_answer(address, token, body, expected):
    with closing(HTTPConnection(address, timeout=10)) as client:
        client.request(
            "POST",
            "/v1/evidence",
            json.dumps(body),
            {
                "Accept": "application/jose+json",
                "Content-Type": "application/json",
                "Authorization": "Bearer " + token,
            },
        )
        response = client.getresponse()
        raw = response.read(262145)
        if response.status != expected:
            raise RuntimeError(
                f"Expected HTTP {expected} for Evidence, got {response.status}"
            )
        if expected == 403:
            if json.loads(raw).get("code") != "evidence.denied":
                raise RuntimeError("Expected a grant denial")
        elif response.headers.get_content_type() != "application/jose+json":
            raise RuntimeError("Expected a signed Evidence response")
        return raw


def verify_answer(
    work,
    binaries,
    source,
    address,
    token,
    revision,
    protected,
    application=None,
    expected=True,
):
    body = permit_request(application) if application else _request_body()
    concept, handle = CONCEPT, "adult"
    evidence_type = "urn:example:evidence-type:adult-status:v1"
    path = "/people/adult"
    if application:
        concept, handle = permit.CONCEPT, "approved"
        evidence_type = permit.TYPE
        path = "/permits/" + application
    body["expectedConfigurationRevision"] = revision
    binding = expected_binding(work, body)
    before = len(source.requests)
    raw = request_answer(address, token, body, 200)
    payload = json.loads(_decode(json.loads(raw)["payload"]))
    if (
        source.requests[before:] != [path]
        or any(value in json.dumps(payload) for value in protected)
        or payload["supportedValues"]
        != [{"providesValueFor": concept, "value": expected}]
        or payload["supportedValues"][0]["value"] is not expected
    ):
        raise RuntimeError("The production assertion failed minimum disclosure checks")
    policy = {
        "apiVersion": "id.registrystack.org/formats/evidence/verification-policy/v1",
        "kind": "EvidenceVerificationPolicy",
        "expectedAssuranceProfile": "production",
        "issuedBy": "urn:example:issuer:standalone-evidence",
        "providedBy": "urn:example:provider:standalone-evidence",
        "requirement": body["requirement"],
        "evidenceType": evidence_type,
        "purpose": body["purpose"],
        "audience": AUDIENCE,
        "configurationRevision": revision,
        "requestNonce": body["requestNonce"],
        "expectedSubjects": [{"role": body["subjects"][0]["role"], "binding": binding}],
        "expectedOutputs": [
            {
                "handle": handle,
                "concept": concept,
                "required": True,
                "form": {"type": "boolean"},
            }
        ],
        "revokedKeyIds": [],
        "maximumAssertionLifetimeSeconds": 300,
        "clockSkewSeconds": 30,
    }
    signing_key = json.loads((work / "signing.jwk.json").read_bytes())
    (work / "response.json").write_bytes(raw)
    (work / "policy.yaml").write_text(json.dumps(policy))
    (work / "keys.json").write_text(json.dumps({"keys": [signing_key]}))
    _run(
        work,
        binaries,
        "evidence",
        "verify",
        "--jws",
        work / "response.json",
        "--jwks",
        work / "keys.json",
        "--policy",
        work / "policy.yaml",
    )
    protected.append(body["requestNonce"])
    return body["requirement"], concept, payload["id"], signing_key["kid"]


def permit_request(application):
    body = _request_body()
    body.update(requirement=permit.REQUIREMENT, purpose=permit.PURPOSE)
    body["subjects"][0]["role"] = "application"
    body["subjects"][0]["selector"]["values"]["record-id"] = application
    return body


def caller_claims():
    return dict(
        client_id="example-caller",
        registry_actor_kind="service",
        evidence_tags=["standalone-service"],
        evidence_audience=AUDIENCE,
        scope="evidence:request",
        exp=int(time.time()) + 290,
    )


def exercise(process, address, issuer, work, binaries, source):
    deadline = time.monotonic() + 20
    # For the image check the parent runner owns the container lifecycle.
    while (process is None or process.poll() is None) and time.monotonic() < deadline:
        try:
            check_ready(get(address, "/ready", 200))
            break
        except ConnectionRefusedError:
            time.sleep(0.05)
    else:
        raise RuntimeError("Evidence failed to start")
    claims = caller_claims()
    allowed = issuer.token(RESOURCE, "synthetic-service", **claims)
    wrong = issuer.token("other-service", "synthetic-service", **claims)
    revision = check_definitions(get(address, DEFINITIONS, 200, allowed))
    get(address, DEFINITIONS, 401, wrong)
    development = issuer.token(
        RESOURCE, "synthetic-service", **claims, registry_posture="development"
    )
    get(address, DEFINITIONS, 401, development)
    unscoped = issuer.token(
        RESOURCE, "synthetic-service", **(claims | {"scope": "other"})
    )
    get(address, DEFINITIONS, 403, unscoped)
    for path in ["/v1/records/contacts", "/v1/casework", "/v1/runs", "/v1/messages"]:
        get(address, path, 404, allowed)
    # Keep all authentication facts valid but remove the tag the grant requires.
    denied = issuer.token(
        RESOURCE, "synthetic-service", **(claims | {"evidence_tags": ["other"]})
    )
    body = _request_body()
    body["subjects"][0]["selector"]["values"]["record-id"] = "selector-canary"
    protected = [
        allowed,
        denied,
        body["requestNonce"],
        "synthetic-service",
        "selector-canary",
        "PRIVATE_ADDRESS_CANARY_DO_NOT_RELEASE",
        "1980-01-02",
        (work / "secrets/synthetic-source-token").read_text().strip(),
    ]
    denials = [request_answer(address, denied, body, 403)]
    checks = [(allowed, revision, None, True)]
    if source and source.applications:
        # A grant for the adult question conveys no permit authority.
        restricted = permit_request(next(iter(source.applications)))
        protected.extend(
            [
                *source.applications,
                *source.applications.values(),
                permit.PRIVATE,
                restricted["requestNonce"],
            ]
        )
        denials.append(request_answer(address, allowed, restricted, 403))
        permit_token = issuer.token(
            RESOURCE,
            "synthetic-service",
            **(claims | {"evidence_tags": [permit.PROFILE]}),
        )
        protected.append(permit_token)
        permit_revision = check_definitions(
            get(address, DEFINITIONS, 200, permit_token), permit.REQUIREMENT
        )
        checks.extend(
            (permit_token, permit_revision, application, outcome == permit.ACCEPTED)
            for application, outcome in source.applications.items()
        )
    if any(value in raw.decode() for raw in denials for value in protected):
        raise RuntimeError("The denial contains protected values")
    if source and source.requests:
        raise RuntimeError("Unexpected register access before authorization")
    answers = []
    if source:
        for token, revision, application, expected in checks:
            answers.append(
                verify_answer(
                    work,
                    binaries,
                    source,
                    address,
                    token,
                    revision,
                    protected,
                    application,
                    expected,
                )
            )
    return protected, answers


@contextmanager
def activated(binaries, root, source_ip=None, *, review=None, rate_limits=None):
    """Keep an activated production package, its issuer and its register alive."""
    if os.getenv("REGISTRY_STACK_POSTURE", "production") != "production":
        raise RuntimeError("Unset REGISTRY_STACK_POSTURE or set it to production")
    if source_ip and not any(
        ipaddress.IPv4Address(source_ip) in ipaddress.ip_network(network)
        for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise RuntimeError("Use only the private address of an isolated test container")
    with (
        tempfile.TemporaryDirectory(dir=root.resolve()) as directory,
        _issuer() as issuer,
    ):
        work = Path(directory)
        address = f"127.0.0.1:{free_port()}"
        token = work / "secrets/synthetic-source-token"
        _run(work, binaries, "evidencectl", "keygen", "token", "--output", token)
        with (
            synthetic_source(work, source_ip, token.read_text().strip(), review)
            if source_ip
            else nullcontext() as source
        ):
            config = stage(work, binaries, issuer, address, source, rate_limits)
            yield work, binaries, config, address, issuer, source


def probe(binaries, root, source_ip=None, *, serve=None, review=None):
    with activated(binaries, root, source_ip, review=review) as inputs:
        (serve or run_service)(*inputs)


def run_service(work, binaries, config, address, issuer, source):
    with (
        transit(work),
        subprocess.Popen(
            [
                binaries / "registry-service-runtime",
                "evidence",
                "--runtime-config",
                config,
            ],
            cwd=work,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) as process,
    ):
        try:
            protected, answers = exercise(
                process, address, issuer, work, binaries, source
            )
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                raise
        if process.returncode:
            raise RuntimeError("Evidence failed to drain")
    check_audit((work / "audit/evidence.jsonl").read_text(), protected, answers)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--work-root", type=Path, required=True)
    parser.add_argument(
        "--isolated-source-ip",
        help="Private IPv4 of this isolated test container for the authenticated HTTPS register",
    )
    arguments = parser.parse_args()
    probe(
        arguments.bin_dir.resolve(), arguments.work_root, arguments.isolated_source_ip
    )
    if arguments.isolated_source_ip:
        print(
            "Verified one production assertion from the authenticated HTTPS register with correlated access and release audit"
        )
    print(
        "Evidence production ready, authenticated discovery, wrong audience and development tokens refused, scope and grant denials, minimized audit, sibling routes absent, clean SIGTERM"
    )

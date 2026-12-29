#!/usr/bin/env python3
# manual-test: Gap: no job passes a built registry-document-generation and the pyhanko validator to it.
# /// script
# requires-python = ">=3.11"
# dependencies = ["pyhanko==0.38.1"]
# ///
# SPDX-License-Identifier: Apache-2.0
"""Exercise the published Document Generation seal endpoint and verify the delivered PDF."""

import argparse
import base64
import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from asn1crypto import keys, tsp
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.timestamps import DummyTimeStamper

HERE = Path(__file__).resolve().parent
NOTICE = HERE.parents[2] / "crates/registry-document-generation/tests/fixtures/sealed-notice"
ISSUER = "https://issuer.example.test"
AUDIENCE = "urn:document-generation:qualification"
CLIENT = "records-service"
DOCUMENT_SIGNING = ObjectIdentifier("1.3.6.1.5.5.7.3.36")
REQUEST = json.dumps({
    "issuedAt": "2026-01-01T00:00:00Z",
    "data": {"reference": "SYNTHETIC-01", "body": "Fictional qualification notice."},
})


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sign_token(key, scope):
    now = int(time.time())
    header = {"alg": "ES256", "kid": "fixture", "typ": "at+jwt"}
    claims = {
        "iss": ISSUER, "sub": "qualification-caller", "aud": AUDIENCE,
        "client_id": CLIENT, "iat": now, "exp": now + 300, "scope": scope,
    }
    data = ".".join(b64url(json.dumps(value).encode()) for value in (header, claims))
    r, s = utils.decode_dss_signature(key.sign(data.encode(), ec.ECDSA(hashes.SHA256())))
    return data + "." + b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def issue_certificate(public_key, name, issuer, issuer_key, *, purpose=None, names=None):
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    is_root = issuer is None
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject if is_root else issuer.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=is_root, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=not is_root, content_commitment=not is_root,
            key_encipherment=False, data_encipherment=False, key_agreement=False,
            key_cert_sign=is_root, crl_sign=is_root, encipher_only=False, decipher_only=False,
        ), critical=True)
    )
    if purpose is not None:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([purpose]), critical=purpose == ExtendedKeyUsageOID.TIME_STAMPING
        )
    if names is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def write_private(path, text):
    """Create a fixture file only its owner can read."""
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
        file.write(text)


def write_fixture(binary, directory, *, transit_socket=None):
    def run(*args):
        subprocess.run([binary, *args], check=True, stdout=subprocess.DEVNULL, timeout=30)

    run("package", "--bundle", NOTICE, "--output", directory / "package")
    secrets = directory / "secrets"
    secrets.mkdir(mode=0o700)
    csr_path = directory / "seal.csr"
    key_settings = ["--key", secrets / "seal.jwk"]
    if transit_socket is not None:
        key_settings = [
            "--transit-unix-socket-path", transit_socket, "--transit-mount", "transit",
            "--transit-key-name", "render-seal", "--transit-key-version", "1",
        ]
    run("keygen", *key_settings, "--csr", csr_path,
        "--common-name", "Qualification test seal", "--country", "FR")
    signer_key = x509.load_pem_x509_csr(csr_path.read_bytes()).public_key()
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = issue_certificate(root_key.public_key(), "Qualification root", None, root_key)
    other_key = ec.generate_private_key(ec.SECP256R1())
    other = issue_certificate(other_key.public_key(), "Unrelated root", None, other_key)
    leaf = issue_certificate(
        signer_key, "Qualification test seal", root, root_key, purpose=DOCUMENT_SIGNING
    )
    for name, certificates in (
        ("root.pem", [root]), ("other-root.pem", [other]), ("chain.pem", [leaf, root])
    ):
        (directory / name).write_bytes(b"".join(
            certificate.public_bytes(serialization.Encoding.PEM) for certificate in certificates
        ))

    issuer_key = ec.generate_private_key(ec.SECP256R1())
    point = issuer_key.public_key().public_numbers()
    jwks = {"keys": [{
        "kty": "EC", "crv": "P-256", "alg": "ES256", "kid": "fixture",
        "x": b64url(point.x.to_bytes(32, "big")), "y": b64url(point.y.to_bytes(32, "big")),
    }]}
    (secrets / "jwks.json").write_text(json.dumps(jwks))
    return issuer_key, "sha256:" + leaf.fingerprint(hashes.SHA256()).hex()


@contextmanager
def timestamp_authority(directory, *, tls=None):
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = issue_certificate(root_key.public_key(), "Qualification TSA root", None, root_key)
    (directory / "tsa-root.pem").write_bytes(root.public_bytes(serialization.Encoding.PEM))
    tsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = issue_certificate(
        tsa_key.public_key(), "Qualification TSA", root, root_key,
        purpose=ExtendedKeyUsageOID.TIME_STAMPING,
    )
    fixture = DummyTimeStamper(
        asn1_x509.Certificate.load(leaf.public_bytes(serialization.Encoding.DER)),
        keys.PrivateKeyInfo.load(tsa_key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )),
    )
    timestamp_digests = []

    class TimestampHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.connection.settimeout(3)
            assert self.path == "/timestamp"
            assert self.headers["Content-Type"] == "application/timestamp-query"
            data = self.rfile.read(int(self.headers["Content-Length"]))
            reply = fixture.request_tsa_response(tsp.TimeStampReq.load(data))
            timestamp_digests.append(
                "sha256:" + hashlib.sha256(reply["time_stamp_token"].dump()).hexdigest()
            )
            response = reply.dump()
            self.send_response_only(200)
            self.send_header("Content-Type", "application/timestamp-reply")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    with HTTPServer(("127.0.0.1", 0), TimestampHandler) as server:
        scheme = "http"
        if tls is not None:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            scheme = "https"
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"{scheme}://127.0.0.1:{server.server_port}/timestamp", timestamp_digests
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def reserved_port():
    """Hold a loopback port for a server that is told its number.

    The socket never listens. On Linux a listener that sets SO_REUSEADDR, as
    Document Generation and OpenBao do, can bind the port meanwhile, and nothing else is
    given it. Other systems refuse that second bind, so there the port is
    released before the server starts.
    """
    with socket.socket() as reservation:
        reservation.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
        if sys.platform != "linux":
            reservation.close()
        yield port


def request(port, path, *, token=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=25)
    try:
        if token is None:
            connection.request("GET", path)
        else:
            connection.request("POST", path, REQUEST, {
                "Authorization": "Bearer " + token,
                "Accept": "application/pdf",
                "Content-Type": "application/json",
            })
        response = connection.getresponse()
        return response.status, response.headers, response.read()
    finally:
        connection.close()


def delivery(binary, directory, issuer_key, **options):
    with reserved_port() as port:
        return delivery_on(port, binary, directory, issuer_key, **options)


def delivery_on(
    port, binary, directory, issuer_key, *, tsa_url=None, transit_socket=None,
    tsa_ca=False, expect_timestamp_failure=False,
):
    audit = directory / "audit.jsonl"
    runtime = directory / "runtime.yaml"
    if tsa_url is None:
        timestamp_settings = "withoutTimestamp: seal-stops-validating-when-certificate-expires"
    else:
        timestamp_settings = f"timestampAuthority:\n        url: {tsa_url}"
        if tsa_ca:
            timestamp_settings += "\n        caBundleRef: secret:file/tsa-tls-root.pem"
    posture = "development"
    assurance = "local"
    signer = "type: local-jwk\n        privateKeyRef: secret:file/seal.jwk"
    expected_warnings = ["document-generation.posture.local-assurance"]
    if transit_socket is not None:
        posture = assurance = "production"
        signer = (
            f"type: transit\n        unixSocketPath: {json.dumps(str(transit_socket))}\n"
            "        mount: transit\n        keyName: render-seal\n        keyVersion: 1\n"
            "        attemptTimeoutMilliseconds: 10000"
        )
        expected_warnings = []
    write_private(runtime, f"""\
apiVersion: id.registrystack.org/formats/document-generation/runtime/v1alpha1
kind: DocumentGenerationRuntimeConfig
listener:
  bind: 127.0.0.1:{port}
package:
  root: {json.dumps(str(directory / 'package'))}
secretProviders:
  file:
    root: {json.dumps(str(directory / 'secrets'))}
authentication:
  oidc:
    issuers:
      fixture:
        issuer: {ISSUER}
        audience: {AUDIENCE}
        allowedClients: [{CLIENT}]
        jwksSource:
          type: static
          documentRef: secret:file/jwks.json
audit:
  path: {json.dumps(str(audit))}
  retentionDays: 90
assuranceProfile: {assurance}
signing:
  seals:
    ministry:
      signer:
        {signer}
      certificateChainFile: {json.dumps(str(directory / 'chain.pem'))}
      {timestamp_settings}
      allowedClients: [{CLIENT}]
""")
    checked = subprocess.run(
        [binary, "check", "--bundle", directory / "package", "--runtime-config", runtime,
         "--environment", "--posture", posture, "--format", "json"],
        capture_output=True, timeout=30,
        check=False,
    )
    report = json.loads(checked.stdout)
    assert checked.returncode == 0 and report["ok"], report
    assert [item["code"] for item in report["diagnostics"]] == expected_warnings, report
    log_path = directory / "serve.jsonl"
    with log_path.open("w") as log, subprocess.Popen(
        [binary, "serve", "--runtime-config", runtime, "--posture", posture],
        stdout=subprocess.DEVNULL, stderr=log,
    ) as server:
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                if server.poll() is not None:
                    raise RuntimeError(f"Document Generation exited before readiness ({server.returncode})")
                try:
                    status, _, body = request(port, "/ready")
                except ConnectionRefusedError:
                    time.sleep(0.1)
                    continue
                if status == 200 and json.loads(body)["signing"]["ministry"]["status"] == "ready":
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("Document Generation seal did not become ready")

            path = "/v1/seal/notice"
            status, headers, body = request(port, path, token=sign_token(issuer_key, "document-generation:seal"))
            if expect_timestamp_failure:
                assert status == 502 and headers.get_content_type() == "application/problem+json"
                assert json.loads(body)["code"] == "document-generation.timestamp-failed"
            else:
                assert status == 200, f"seal returned HTTP {status}"
                assert headers.get_content_type() == "application/pdf"
                assert headers["X-Registry-Seal-Id"] == "ministry"
                assert headers["X-Registry-Seal-Level"] == ("B-B" if tsa_url is None else "B-T")
                assert ("X-Registry-Timestamped-At" in headers) == (tsa_url is not None)
                if posture == "development":
                    assert headers["Registry-Posture"] == "development"
                    assert headers["X-Registry-Seal-Test-Only"] == "true"
                else:
                    assert "Registry-Posture" not in headers
                    assert "X-Registry-Seal-Test-Only" not in headers
            refused, _, problem = request(port, path, token=sign_token(issuer_key, "document-generation:render"))
            assert refused == 403, f"wrong scope returned HTTP {refused}"
            refusal = json.loads(problem)
            assert refusal["code"] == "document-generation.forbidden"
            if posture == "development":
                assert refusal["failedCheck"] == "scope"
            else:
                assert "failedCheck" not in refusal
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
                    raise
    assert server.returncode == 0, f"Document Generation shutdown exited {server.returncode}"
    warnings = [
        event["fields"].get("error_code") or event["fields"].get("problem")
        for event in map(json.loads, log_path.read_text().splitlines())
        if event["level"] in ("WARN", "ERROR")
    ]
    if expect_timestamp_failure:
        expected_warnings.append("timestamp-failed")
    assert warnings == expected_warnings, warnings
    entries = [json.loads(line) for line in audit.read_text().splitlines()]
    if expect_timestamp_failure:
        assert not any(entry["record"].get("outcome") == "sealed" for entry in entries)
        assert any(entry["record"].get("problem") == "timestamp-failed" for entry in entries)
        return headers, body, None
    sealed, = (entry for entry in entries if entry["record"].get("outcome") == "sealed")
    matching = [entry["phase"] for entry in entries
                if entry["correlation"] == sealed["correlation"]]
    assert matching == ["request", "response"], matching
    for name, header in (
        ("documentDigest", "X-Registry-Document-Digest"),
        ("signedFileDigest", "X-Registry-Signed-File-Digest"),
        ("certificateDigest", "X-Registry-Certificate-Digest"),
    ):
        assert sealed["record"][name] == headers[header], name
    return headers, body, sealed["record"]


def verify_delivery(directory, headers, pdf, expected_certificate, *, tsa_root=None):
    signed_digest = "sha256:" + hashlib.sha256(pdf).hexdigest()
    assert headers["X-Registry-Signed-File-Digest"] == signed_digest
    assert headers["X-Registry-Certificate-Digest"] == expected_certificate
    signed = directory / "document.pdf"
    signed.write_bytes(pdf)
    with signed.open("rb") as stream:
        signature, = PdfFileReader(stream).embedded_signatures
        certificate_digest = "sha256:" + hashlib.sha256(signature.signer_cert.dump()).hexdigest()
        assert certificate_digest == expected_certificate

    def verify(path, *trust_roots):
        roots = [argument for root in trust_roots for argument in ("--trust-root", root)]
        result = subprocess.run(
            [sys.executable, HERE / "validate-seal.py", "--pdf", path,
             *roots, "--document-digest",
             headers["X-Registry-Document-Digest"]],
            capture_output=True, timeout=30,
            check=False,
        )
        return result.returncode, json.loads(result.stdout)

    root = directory / "root.pem"
    roots = [root]
    if tsa_root is not None:
        roots.append(tsa_root)
        code, report = verify(signed, root)
        assert code == 1 and not report["ok"], report
        assert any(
            check["name"] == "signature-timestamp-valid" and not check["ok"]
            for check in report["checks"]
        ), report
    code, report = verify(signed, *roots)
    assert (code, report["ok"], report["level"]) == (
        0, True, headers["X-Registry-Seal-Level"]
    ), report
    code, report = verify(signed, directory / "other-root.pem")
    assert code == 1 and not report["ok"], report
    assert any(check["name"] == "trusted" and not check["ok"] for check in report["checks"])

    # Change a byte in the original revision without breaking PDF syntax.
    tampered = directory / "tampered.pdf"
    assert pdf.startswith(b"%PDF-") and pdf[7:8].isdigit()
    replacement = b"6" if pdf[7:8] != b"6" else b"7"
    tampered.write_bytes(pdf[:7] + replacement + pdf[8:])
    code, report = verify(tampered, *roots)
    assert code == 1 and not report["ok"], report
    assert any(check["name"] == "intact" and not check["ok"] for check in report["checks"]), report
    assert "sha256:" + hashlib.sha256(tampered.read_bytes()).hexdigest() != signed_digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--document-generation", type=Path, required=True, help="published Document Generation executable")
    parser.add_argument("--scratch", type=Path, required=True, help="parent for a private fixture")
    args = parser.parse_args()
    binary = args.document_generation.resolve(strict=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="document-generation-delivery-", dir=args.scratch) as temporary:
        directory = Path(temporary).resolve()
        issuer_key, certificate = write_fixture(binary, directory)
        headers, pdf, audit = delivery(binary, directory, issuer_key)
        verify_delivery(directory, headers, pdf, certificate)
        assert "timestampTokenDigest" not in audit
        (directory / "timestamped").mkdir()
        with timestamp_authority(directory) as (tsa_url, timestamp_digests):
            # Each runtime needs its own audit file and a single fixture key set.
            timestamped = directory / "timestamped"
            issuer_key, certificate = write_fixture(binary, timestamped)
            headers, pdf, audit = delivery(binary, timestamped, issuer_key, tsa_url=tsa_url)
            verify_delivery(timestamped, headers, pdf, certificate, tsa_root=directory / "tsa-root.pem")
            assert timestamp_digests == [audit["timestampTokenDigest"]]
    print("B-B and B-T signed delivery passed: exact PDF, first revision, signer, audit, and refusals")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# manual-test: Gap: no job starts OpenBao and a time-stamping server for it.
# /// script
# requires-python = ">=3.11"
# dependencies = ["pyhanko==0.38.1"]
# ///
# SPDX-License-Identifier: Apache-2.0
"""Qualify production-posture Document Generation with disposable OpenBao and an HTTPS TSA."""

import argparse
import http.client
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

from test_signed_delivery import (
    delivery,
    issue_certificate,
    reserved_port,
    timestamp_authority,
    verify_delivery,
    write_fixture,
    write_private,
)

OPENBAO = "ghcr.io/openbao/openbao@sha256:09f1eaaee351c329d75a5a89654d6e1ad4792998650c3cbf0c3513a76d9d9b6e"
POLICY = """
path "transit/keys/render-seal" {
  capabilities = ["read"]
}

path "transit/sign/render-seal/sha2-256" {
  capabilities = ["update"]
  required_parameters = ["input", "key_version", "marshaling_algorithm", "prehashed"]
  allowed_parameters = {
    "input"                 = []
    "key_version"           = ["1"]
    "marshaling_algorithm" = ["jws"]
    "prehashed"             = [true]
  }
}
"""


@contextmanager
def bao_process(config, command):
    directory = config.parent
    identity = f"{os.getuid()}:{os.getgid()}"
    container_id = subprocess.check_output(
        ["docker", "run", "--pull", "never", "--rm", "--detach",
         "--network", "host", "--user", identity,
         "--mount", f"type=bind,source={directory},target={directory}",
         "--entrypoint", "bao", OPENBAO, command, "-config", config],
        text=True, timeout=30,
    ).strip()
    try:
        yield
    finally:
        subprocess.run(["docker", "stop", "--time", "3", container_id],
                       check=True, stdout=subprocess.DEVNULL, timeout=15)


def bao_request(connection, method, path, *, token=None, data=None):
    headers = {"X-Vault-Request": "true", "Content-Type": "application/json"}
    if token is not None:
        headers["X-Vault-Token"] = token
    try:
        connection.request(method, "/v1/" + path, json.dumps(data) if data is not None else None,
                           headers)
        response = connection.getresponse()
        payload = response.read()
        return response.status, json.loads(payload) if payload else None
    finally:
        connection.close()


def wait_for(probe, expected):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            status, result = probe()
        except (ConnectionRefusedError, FileNotFoundError):
            time.sleep(0.1)
            continue
        if status == expected:
            return result
        time.sleep(0.1)
    raise RuntimeError(f"OpenBao did not return HTTP {expected} for the readiness probe")


class UnixHttpConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=3)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.path))


@contextmanager
def transit_proxy(directory):
    with reserved_port() as port, transit_proxy_on(port, directory) as unix_socket:
        yield unix_socket


@contextmanager
def transit_proxy_on(port, directory):
    server = directory / "bao.hcl"
    server.write_text(f"""
disable_mlock = true
api_addr = "http://127.0.0.1:{port}"
storage "inmem" {{}}
listener "tcp" {{
  address = "127.0.0.1:{port}"
  tls_disable = true
}}
""")
    root_token = None

    def request(method, path, expected, data=None):
        status, response = bao_request(
            http.client.HTTPConnection("127.0.0.1", port, timeout=3),
            method, path, token=root_token, data=data,
        )
        assert status == expected, f"OpenBao {method} {path}: HTTP {status}, expected {expected}"
        return response

    with bao_process(server, "server"):
        def health():
            return bao_request(http.client.HTTPConnection("127.0.0.1", port, timeout=3),
                               "GET", "sys/health")

        wait_for(health, 501)
        init = request("PUT", "sys/init", 200, {"secret_shares": 1, "secret_threshold": 1})
        root_token = init["root_token"]
        request("PUT", "sys/unseal", 200, {"key": init["keys_base64"][0]})
        request("POST", "sys/mounts/transit", 204, {"type": "transit"})
        request("POST", "transit/keys/render-seal", 200, {
            "type": "ecdsa-p256", "derived": False, "exportable": False,
            "allow_plaintext_backup": False,
        })
        request("PUT", "sys/policies/acl/render-seal", 204, {"policy": POLICY})
        request("POST", "sys/auth/approle", 204, {"type": "approle"})
        request("POST", "auth/approle/role/render-seal", 204, {
            "token_policies": ["render-seal"], "token_ttl": "10m", "token_max_ttl": "10m",
            "secret_id_ttl": "10m",
        })
        role = request("GET", "auth/approle/role/render-seal/role-id", 200)
        secret = request("POST", "auth/approle/role/render-seal/secret-id", 200)
        write_private(directory / "role-id", role["data"]["role_id"])
        write_private(directory / "secret-id", secret["data"]["secret_id"])
        unix_socket = directory / "bao.sock"
        agent = directory / "agent.hcl"
        agent.write_text(f"""
vault {{
  address = "http://127.0.0.1:{port}"
  retry {{ num_retries = -1 }}
}}
auto_auth {{
  method "approle" {{
    config = {{
      role_id_file_path = {json.dumps(str(directory / 'role-id'))}
      secret_id_file_path = {json.dumps(str(directory / 'secret-id'))}
    }}
  }}
}}
api_proxy {{ use_auto_auth_token = "force" }}
listener "unix" {{
  address = {json.dumps(str(unix_socket))}
  tls_disable = true
  socket_mode = "0660"
  socket_user = "{os.getuid()}"
  socket_group = "{os.getgid()}"
  require_request_header = true
}}
""")
        with bao_process(agent, "agent"):
            metadata = wait_for(lambda: bao_request(
                UnixHttpConnection(unix_socket), "GET", "transit/keys/render-seal"
            ), 200)["data"]
            assert metadata["type"] == "ecdsa-p256" and metadata["latest_version"] == 1
            for setting in ("derived", "exportable", "allow_plaintext_backup"):
                assert metadata[setting] is False, setting
            owner = unix_socket.stat()
            mode = owner.st_mode & 0o777
            assert mode == 0o660, f"OpenBao Agent socket has mode {mode:#o}"
            assert (owner.st_uid, owner.st_gid) == (os.getuid(), os.getgid())
            forced, _ = bao_request(UnixHttpConnection(unix_socket), "GET", "sys/mounts",
                                    token=root_token)
            assert forced == 403, f"proxy forwarded the caller token, HTTP {forced}"
            yield unix_socket


def tsa_tls(directory):
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = issue_certificate(root_key.public_key(), "Qualification TLS root", None, root_key)
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = issue_certificate(
        key.public_key(), "Qualification RFC 3161 server", root, root_key,
        purpose=ExtendedKeyUsageOID.SERVER_AUTH,
        names=[x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))],
    )
    chain = directory / "tls-chain.pem"
    chain.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    private = directory / "tls-key.pem"
    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(chain, private)
    return context, root.public_bytes(serialization.Encoding.PEM)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--document-generation", type=Path, required=True, help="published Document Generation executable")
    parser.add_argument("--scratch", type=Path, required=True, help="parent for a private fixture")
    args = parser.parse_args()
    binary = args.document_generation.resolve(strict=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="transit-", dir=args.scratch) as temporary:
        directory = Path(temporary).resolve()
        tls, tls_root = tsa_tls(directory)
        with transit_proxy(directory) as proxy, timestamp_authority(directory, tls=tls) as tsa:
            url, digests = tsa
            untrusted = directory / "untrusted"
            untrusted.mkdir()
            issuer, _ = write_fixture(binary, untrusted, transit_socket=proxy)
            delivery(binary, untrusted, issuer, tsa_url=url, transit_socket=proxy,
                     expect_timestamp_failure=True)
            assert digests == [], "a timestamp query crossed the untrusted TLS connection"

            trusted = directory / "trusted"
            trusted.mkdir()
            issuer, certificate = write_fixture(binary, trusted, transit_socket=proxy)
            (trusted / "secrets/tsa-tls-root.pem").write_bytes(tls_root)
            headers, pdf, audit = delivery(
                binary, trusted, issuer, tsa_url=url, transit_socket=proxy, tsa_ca=True
            )
            verify_delivery(trusted, headers, pdf, certificate, tsa_root=directory / "tsa-root.pem")
            assert digests == [audit["timestampTokenDigest"]]
            assert {
                path.name for path in (trusted / "secrets").iterdir()
            } == {"jwks.json", "tsa-tls-root.pem"}
    print("Production-posture Document Generation passed with OpenBao Transit and an independently trusted HTTPS TSA")


if __name__ == "__main__":
    main()

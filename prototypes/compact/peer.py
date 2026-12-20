# SPDX-License-Identifier: Apache-2.0
"""Loopback private_key_jwt exchange for one synthetic service grant."""

import base64
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from threading import Thread
import time
from urllib.parse import parse_qs

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

CLIENT = "directory-reader"
SCOPE = "registry:directory:read"
PURPOSE = "directory-check"
KEY_ID = "synthetic-reader"


def _decode(value):
    return base64.b64decode(
        value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
    )


def _authenticate(body, key, issuer, resource, used, *, client=CLIENT, scope=SCOPE):
    form = parse_qs(body.decode("ascii"), strict_parsing=True, keep_blank_values=True)
    (assertion,) = form.pop("client_assertion")
    if form != {
        "client_id": [client],
        "grant_type": ["client_credentials"],
        "client_assertion_type": [
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        ],
        "resource": [resource],
        "scope": [scope],
    }:
        return False
    header, payload, encoded = assertion.split(".")
    signature = _decode(encoded)
    if len(signature) != 64 or json.loads(_decode(header)) != {
        "alg": "ES256",
        "typ": "client-authentication+jwt",
        "kid": KEY_ID,
    }:
        return False
    r, s = int.from_bytes(signature[:32]), int.from_bytes(signature[32:])
    key.verify(
        utils.encode_dss_signature(r, s),
        f"{header}.{payload}".encode("ascii"),
        ec.ECDSA(hashes.SHA256()),
    )
    claims = json.loads(_decode(payload))
    issued, expires, nonce = claims["iat"], claims["exp"], claims["jti"]
    if not (
        claims["iss"] == claims["sub"] == client
        and claims["aud"] == issuer
        and type(issued) is int
        and type(expires) is int
        and issued <= time.time() < expires <= issued + 60
        and isinstance(nonce, str)
        and nonce
        and nonce not in used
    ):
        return False
    used.add(nonce)
    return True


@contextmanager
def token_service(public_key, resource, issue, *, client=CLIENT, scope=SCOPE):
    # The single-threaded server owns the replay set across listener restarts.
    used = set()

    class Handler(BaseHTTPRequestHandler):
        timeout = 3

        def log_message(self, *_):
            pass

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length", 0))
                valid = (
                    self.path == "/token"
                    and self.headers.get_content_type()
                    == "application/x-www-form-urlencoded"
                    and 0 < length <= 8192
                    and _authenticate(
                        self.rfile.read(length),
                        public_key,
                        issuer,
                        resource,
                        used,
                        client=client,
                        scope=scope,
                    )
                )
            except (KeyError, TypeError, ValueError, InvalidSignature):
                valid = False
            if not valid:
                self.send_error(401)
                return
            response = json.dumps(
                {
                    "access_token": issue(),
                    "token_type": "Bearer",
                    "expires_in": 300,
                    "scope": scope,
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(response)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        issuer = f"http://127.0.0.1:{server.server_port}"
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield issuer
        finally:
            server.shutdown()
            thread.join()

# SPDX-License-Identifier: Apache-2.0
"""Short-lived identities for synthetic development fixtures only."""

import base64
import json
import os
import secrets
import socket
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def write_private(path, value):
    """Create a fixture input once, with owner-only access from the first open."""
    with os.fdopen(
        os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
    ) as file:
        file.write(value.encode() if isinstance(value, str) else value)
    return path


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class Issuer:
    def __init__(self, issuer):
        self.issuer = issuer
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._kid = secrets.token_hex(12)
        numbers = self._key.public_key().public_numbers()
        self.jwks = {
            "keys": [
                {
                    "kid": self._kid,
                    "alg": "RS256",
                    "kty": "RSA",
                    "use": "sig",
                    "e": _encode(numbers.e.to_bytes(3)),
                    "n": _encode(numbers.n.to_bytes(256)),
                }
            ]
        }

    def token(self, audience, subject, **claims):
        now = int(time.time())
        header = {"typ": "at+jwt", "alg": "RS256", "kid": self._kid}
        payload = {
            "sub": subject,
            "client_id": subject,
            "iss": self.issuer,
            "aud": audience,
            "exp": now + 3600,
            "iat": now,
            "jti": secrets.token_hex(16),
            **claims,
        }
        signed = ".".join(
            _encode(json.dumps(part).encode()) for part in (header, payload)
        )
        signature = self._key.sign(
            signed.encode("ascii"), padding.PKCS1v15(), hashes.SHA256()
        )
        return f"{signed}.{_encode(signature)}"

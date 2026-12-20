# SPDX-License-Identifier: Apache-2.0
import json
import secrets
import time
import unittest
from contextlib import closing
from http.client import HTTPConnection
from urllib.parse import urlencode, urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from common import _encode
from peer import CLIENT, SCOPE, token_service


class TokenExchange(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.issuer = self.enterContext(
            token_service(
                self.key.public_key(), "urn:test:directory", lambda: "test-only"
            )
        )

    def assertion(self, key=None, **claims):
        now = int(time.time())
        header = {
            "alg": "ES256",
            "kid": "synthetic-reader",
            "typ": "client-authentication+jwt",
        }
        payload = {
            "iss": CLIENT,
            "sub": CLIENT,
            "aud": self.issuer,
            "iat": now,
            "exp": now + 60,
            "jti": secrets.token_hex(12),
            **claims,
        }
        signing = ".".join(
            _encode(json.dumps(data).encode()) for data in (header, payload)
        )
        signature = (key or self.key).sign(signing.encode(), ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(signature)
        return signing + "." + _encode(r.to_bytes(32) + s.to_bytes(32))

    def post(self, assertion, **changes):
        form = {
            "grant_type": "client_credentials",
            "client_id": CLIENT,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": assertion,
            "resource": "urn:test:directory",
            "scope": SCOPE,
            **changes,
        }
        with closing(
            HTTPConnection(urlsplit(self.issuer).netloc, timeout=2)
        ) as connection:
            connection.request(
                "POST",
                "/token",
                urlencode(form),
                {"Content-Type": "application/x-www-form-urlencoded"},
            )
            response = connection.getresponse()
            if response.status != 200:
                self.assertEqual(response.read().count(b"test-only"), 0)
            return response.status

    def test_accepts_a_signed_read_once(self):
        signed = self.assertion()
        self.assertEqual(self.post(signed), 200)
        self.assertEqual(self.post(signed), 401)

    def test_refuses_unknown_key_wrong_identity_stale_or_wrong_grant(self):
        for assertion in [
            self.assertion(ec.generate_private_key(ec.SECP256R1())),
            self.assertion(sub="other"),
            self.assertion(aud="urn:other"),
            self.assertion(iat=1, exp=61),
            "malformed",
        ]:
            self.assertEqual(self.post(assertion), 401)
        for claims in [
            {"scope": "write"},
            {"resource": "urn:other"},
            {"client_id": "other"},
        ]:
            self.assertEqual(self.post(self.assertion(), **claims), 401)

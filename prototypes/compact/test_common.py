# SPDX-License-Identifier: Apache-2.0
import base64
import json
import unittest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from common import Issuer, free_port


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class Identity(unittest.TestCase):
    def test_test_token_is_signed_for_only_the_intended_product(self):
        issuer = Issuer("https://identity.example.test")
        token = issuer.token("urn:example:review", "reviewer", scope="review:read")
        header, claims, signature = token.split(".")
        (key,) = issuer.jwks["keys"]
        public = rsa.RSAPublicNumbers(
            int.from_bytes(decode(key["e"])), int.from_bytes(decode(key["n"]))
        ).public_key()
        public.verify(
            decode(signature),
            f"{header}.{claims}".encode(),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        self.assertEqual(json.loads(decode(header))["typ"], "at+jwt")
        self.assertEqual(json.loads(decode(claims))["aud"], "urn:example:review")
        self.assertNotIn("d", key)
        self.assertGreater(free_port(), 0)

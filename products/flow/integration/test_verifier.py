# SPDX-License-Identifier: Apache-2.0
"""Refuse malformed local verification requests without recording them."""

import tempfile
import unittest
from pathlib import Path

from services import exchange
from verifier import verifier


class VerifierTests(unittest.TestCase):
    def test_reject_unsigned_and_misbound_pdf(self):
        with tempfile.TemporaryDirectory() as root, verifier(Path(root)) as test:
            headers = {"Content-Type": "application/pdf", "X-Content-SHA256": "0" * 64}
            exchange(test.origin, "/verify", headers, method="POST", body=b"oops", expected=(401,))
            headers.update(Authorization="Bearer " + test.key)
            exchange(test.origin, "/verify", headers, method="POST", body=b"oops", expected=(400,))
            self.assertEqual(test.results, [])

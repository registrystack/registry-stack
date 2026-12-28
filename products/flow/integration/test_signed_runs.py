# SPDX-License-Identifier: Apache-2.0
"""A human-signed file set and its date must be checked at the committing owner."""
import os
import tempfile
import unittest
from pathlib import Path

from projects import project, read
from services import STACK


class SignedTests(unittest.TestCase):
    def test_exact_signed_terms_and_two_person_policy(self):
        with tempfile.TemporaryDirectory() as work:
            source = project(Path(work), "renewal-files", "http://127.0.0.1:41415", Path(os.getenv("FLOW_BIN_DIR", STACK / "target/debug")))
            policy = read(source / "casework/casework.yaml")["reviewPolicies"]["licence_renewal"]
            self.assertTrue(policy["outcomes"]["renew"]["resultRequired"])
            self.assertEqual(policy["stages"][0]["requiredApprovals"], 2)
            self.assertEqual(set(policy["resultSchema"]["required"]), {"report", "newExpiry"})
            owner = read(source / "breg/registry.yaml")
            action = owner["actions"]["renew_licence"]
            proof = action["commitGuards"]["approval"]
            self.assertEqual(proof["resultFields"], ["new-expiry"])
            self.assertEqual(proof["resultFiles"], ["report"])
            self.assertIn("new-expiry", proof["contextInputs"])

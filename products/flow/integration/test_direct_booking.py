# SPDX-License-Identifier: Apache-2.0
"""Check the direct booking contract and a separately persistent inspection office."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import direct_booking as booking


ONE, TWO, DIGEST = ("sha256:" + digit * 64 for digit in "123")


class Booking(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "office.sqlite"

    def test_receipt_survives_reopen_and_conflict_is_a_distinct_first_request(self):
        partner = booking.Partner(self.path)
        self.assertEqual(partner.send(ONE, DIGEST, "case"), (201, dict(requestKey=ONE, id="visit-1")))
        reopened = booking.Partner(self.path)
        self.assertEqual(reopened.record(ONE), (DIGEST, "case", "visit-1"))
        self.assertEqual(reopened.send(TWO, DIGEST, "case"), (409, dict(requestKey=TWO, code="slot_taken")))
        self.assertIsNone(reopened.record(TWO))
        with self.assertRaises(ValueError):
            reopened.send(ONE, TWO, "case")
        self.assertEqual(reopened.record(ONE), (DIGEST, "case", "visit-1"))

    def test_fixed_grant_and_public_provider_have_distinct_responsibilities(self):
        op, = json.loads(booking.PROVIDER.read_text())["operations"]["book"]
        grant = booking.grant("10.2.3.4")
        self.assertEqual(grant["tokenRef"], "secret:env/BOOKING_TOKEN")
        policy = grant["variants"][0]["directHttp"]
        self.assertEqual(policy["verifiedFields"], ["visit"])
        self.assertEqual(policy["allowedPrivateCidrs"], ["10.2.3.4/32"])
        self.assertEqual((policy["transport"], policy["authentication"]), ("verified-tls", "bearer"))
        self.assertEqual(policy["protocol"]["nonCommit"], op["directHttp"]["responses"]["409"]["when"])
        self.assertNotIn("secret:", booking.PROVIDER.read_text())
        self.assertEqual(op["directHttp"]["body"]["json"]["/requestKey"], {"from": "operationKey"})
        self.assertEqual(op["recovery"]["settlement"], "by-key")

    @unittest.skipUnless(os.getenv("FLOW_BIN_DIR"), "Set FLOW_BIN_DIR for the integrated native CLI")
    def test_installed_checker(self):
        flow = Path(os.environ["FLOW_BIN_DIR"]) / "flow"
        result = subprocess.run([flow, "test", booking.SOURCE, "--format", "json"], timeout=30, capture_output=True)
        report = json.loads(result.stdout)
        self.assertEqual(result.returncode, 0, report["diagnostics"])
        self.assertEqual(report["simulation"]["passed"], 2)
        self.assertEqual(report["simulation"]["liveCalls"], 0)


if __name__ == "__main__":
    unittest.main()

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
        self.assertEqual(policy["protocol"]["nonCommit"], op["http"]["responses"]["409"]["when"])
        self.assertNotIn("secret:", booking.PROVIDER.read_text())
        self.assertEqual(op["http"]["body"]["json"]["/requestKey"], {"from": "operationKey"})
        self.assertEqual(op["recovery"]["settlement"], "by-key")

    def test_loss_then_miss_and_conflict_still_recovers_exactly_one_visit(self):
        office = booking.Partner(self.path)
        office.drop.add("case")
        office.miss.add("case")
        request = dict(requestKey=ONE, application="case")
        path = "/visits/by-request/" + ONE
        self.assertIsNone(office.exchange("POST", "/visits", request, DIGEST))
        self.assertEqual(office.exchange("GET", path, None), (404, {"requestKey": ONE}))
        self.assertEqual(office.exchange("POST", "/visits", request, DIGEST),
                         (409, dict(requestKey=ONE, code="slot_taken")))
        original = dict(requestKey=ONE, id="visit-1")
        self.assertEqual(office.exchange("GET", path, None), (200, original))
        self.assertEqual(office.record(ONE), (DIGEST, "case", "visit-1"))
        self.assertEqual(office.events[ONE], [("send", DIGEST, None), ("lookup", DIGEST, 404),
                                              ("send", DIGEST, 409), ("lookup", DIGEST, 200)])
        self.assertEqual(booking.Partner(self.path).exchange("GET", path, None), (200, original))

    def test_stop_fences_the_original_key_or_recovers_a_real_commit(self):
        for committed, key in [(False, ONE), (True, TWO)]:
            partner = booking.Partner(self.path)
            partner.drop.add("case")
            if not committed:
                partner.defer.add("case")
            request = dict(requestKey=key, application="case")
            self.assertIsNone(partner.exchange("POST", "/visits", request, DIGEST))
            path = f"/visits/by-request/{key}/settle"
            proof = dict(requestKey=key, requestDigest=DIGEST)
            with self.assertRaises(ValueError):
                partner.exchange("POST", path, dict(proof, requestKey="other"))
            result = partner.exchange("POST", path, proof)
            fresh = booking.Partner(self.path)
            self.assertEqual(fresh.exchange("POST", path, proof), result)
            if committed:
                self.assertEqual(result, (200, dict(requestKey=key, id="visit-1")))
                self.assertEqual(fresh.record(key), (DIGEST, "case", "visit-1"))
            else:
                self.assertEqual(result, (410, dict(proof, code="key_retired")))
                self.assertEqual(partner.deferred[key], (key, DIGEST, "case"))
                self.assertEqual(fresh.send(*partner.deferred[key]), result)
                self.assertIsNone(fresh.record(key))
            with self.assertRaises(ValueError):
                fresh.exchange("POST", path, dict(proof, requestDigest=ONE))

    def test_reject_undeclared_release_or_changed_binding(self):
        office = booking.Partner(self.path)
        for body in [dict(application="case", requestKey=ONE, privateTag="local-only"), dict(application="case")]:
            with self.assertRaises(ValueError):
                office.exchange("POST", "/visits", body, DIGEST)
        with self.assertRaises(ValueError):
            office.exchange("POST", "/visits", dict(application="case", requestKey=ONE))
        self.assertIsNone(office.record(ONE))
        with self.assertRaises(ValueError):
            booking.grant("127.0.0.1")

    @unittest.skipUnless(os.getenv("FLOW_BIN_DIR"), "Set FLOW_BIN_DIR for the integrated native CLI")
    def test_installed_checker(self):
        flow = Path(os.environ["FLOW_BIN_DIR"]) / "flow"
        result = subprocess.run([flow, "test", booking.SOURCE, "--format", "json"], timeout=30, capture_output=True, check=False)
        report = json.loads(result.stdout)
        self.assertEqual(result.returncode, 0, report["diagnostics"])
        self.assertEqual(report["simulation"]["passed"], 2)
        self.assertEqual(report["simulation"]["liveCalls"], 0)


if __name__ == "__main__":
    unittest.main()

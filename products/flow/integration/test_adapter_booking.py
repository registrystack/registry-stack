# SPDX-License-Identifier: Apache-2.0
"""Native inspection authoring and the partner side of Adapter's reviewed wire."""

from base64 import b64encode
import http.client
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import adapter_booking as fixture

KEY = "sha256:" + "5" * 64
PATH = "/visits/by-request/" + KEY[7:]
BODY = b'{"applicationRef":"record-1","requestKey":"' + KEY.encode() + b'"}'


class Inspection(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_only_original_key_and_confirmed_input_are_released(self):
        partner = fixture.Office(self.root / "office.sqlite")
        for keys, raw in [([], BODY), ([KEY, KEY], BODY), (["changed"], BODY),
                          ([KEY], BODY[:-1] + b',"private":"field"}')]:
            with self.assertRaises(ValueError):
                partner.receive("POST", "/visits", keys, raw)
        self.assertFalse(partner.events)
        self.assertIsNone(partner.record(KEY))
        partner.fault = "taken"
        status, response = partner.receive("POST", "/visits", [KEY], BODY)
        self.assertEqual(status, 409)
        self.assertEqual(response, dict(requestKey=KEY, requestDigest=fixture.digest(BODY), code="slot_taken"))
        self.assertIsNone(partner.record(KEY))

    def test_lost_reply_and_missed_lookup_recover_identical_proof(self):
        office = fixture.Office(self.root / "office.sqlite")
        office.fault = "miss"
        self.assertIsNone(office.receive("POST", "/visits", [KEY], BODY))
        self.assertEqual(office.receive("GET", PATH, [], b""), (404, dict(requestKey=KEY)))
        key = dict(requestKey=KEY, requestDigest=fixture.digest(BODY))
        self.assertEqual(office.receive("GET", PATH, [], b""), (200, dict(key, id="visit-1")))
        self.assertEqual(office.record(KEY), (key["requestDigest"], "record-1", "visit-1"))
        self.assertEqual(office.receive("POST", PATH + "/settle", [KEY], json.dumps(key).encode()),
                         (200, dict(key, id="visit-1")))

    def test_stop_fences_the_late_packet_after_partner_restart(self):
        office = fixture.Office(self.root / "office.sqlite")
        office.fault = "before"
        self.assertIsNone(office.receive("POST", "/visits", [KEY], BODY))
        key = dict(requestKey=KEY, requestDigest=fixture.digest(BODY))
        retired = 410, dict(key, code="key_retired")
        self.assertEqual(office.receive("POST", PATH + "/settle", [KEY], json.dumps(key).encode()), retired)
        reopened = fixture.Office(office.path)
        self.assertEqual(reopened.receive("POST", "/visits", [KEY], BODY), retired)
        self.assertIsNone(reopened.record(KEY))

    def test_listener_counts_every_bad_request(self):
        office = fixture.Office(self.root / "office.sqlite")
        basic = {"Authorization": "Basic " + b64encode(b"user:pass").decode()}

        def status(endpoint, headers):
            connection = http.client.HTTPConnection(endpoint.removeprefix("http://"), timeout=10)
            try:
                connection.request("POST", "/visits", BODY, headers)
                return connection.getresponse().status
            finally:
                connection.close()

        with fixture.partner(office, "user", "pass") as endpoint:
            self.assertEqual(status(endpoint, {"Authorization": "Basic wrong"}), 403)
            self.assertEqual(office.rejected, 1)
            # The key is missing from the header.
            self.assertEqual(status(endpoint, basic), 400)
            self.assertEqual(office.rejected, 2)
            self.assertEqual(status(endpoint, dict(basic, **{"Idempotency-Key": KEY})), 201)
        self.assertEqual(office.rejected, 2)
        with self.assertRaises(AssertionError):
            fixture.direct.check_counts(office, 1, [1, 0, 0], (1, 0))

    @unittest.skipUnless(os.getenv("FLOW_BIN_DIR") and os.getenv("FLOW_OWNER_BIN"),
                         "Provide flow and bregctl directories")
    def test_native_export_booking_and_provenance(self):
        flow = Path(os.environ["FLOW_BIN_DIR"]) / "flow"
        bregctl = Path(os.environ["FLOW_OWNER_BIN"]) / "bregctl"
        source = fixture.project(self.root, flow, bregctl, fixture.FLOW / "owners/licensing/breg")
        test = fixture.report(flow, "test", source)
        self.assertEqual(test["simulation"]["passed"], 2)
        self.assertEqual(test["simulation"]["liveCalls"], 0)
        self.assertEqual(test["simulation"]["coverage"]["untested"], [])
        process = source / "processes/enquiry.bpmn"
        original = process.read_text()
        for old, bad, code in [(' operationName="inspection.book"', '', 'flow.operation.unavailable'),
                               ('from="read.licence"', 'from="start.recordId"', 'flow.mapping.origin')]:
            self.assertEqual(original.count(old), 1)
            process.write_text(original.replace(old, bad))
            result = subprocess.run([flow, "check", source, "--format", "json"], timeout=30, capture_output=True, check=False)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)["diagnostics"][0]["code"], code)


if __name__ == "__main__":
    unittest.main()

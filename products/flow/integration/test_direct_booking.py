# SPDX-License-Identifier: Apache-2.0
"""Check the direct booking contract and a separately persistent inspection office."""

from collections import Counter
import http.client
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
from threading import Thread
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

    def test_late_result_keeps_one_charge_and_refuses_a_second_key(self):
        office = booking.Partner(self.path)
        office.set_fault("case", "late")
        first, second = (dict(requestKey=key, application="case") for key in (ONE, TWO))
        path = "/visits/by-request/" + ONE
        self.assertIsNone(office.exchange("POST", "/visits", first, DIGEST))
        self.assertEqual(office.exchange("GET", path, None), (404, {"requestKey": ONE}))
        self.assertEqual((office.charges, office.record(ONE)), (Counter(case=1), None))
        # Neither a second request nor the original one buys the unit again.
        for request in (second, first):
            self.assertEqual(office.exchange("POST", "/visits", request, DIGEST),
                             (409, dict(requestKey=request["requestKey"], code="slot_taken")))
        self.assertEqual(office.exchange("GET", path, None), (404, {"requestKey": ONE}))
        reopened = booking.Partner(self.path)
        self.assertEqual(reopened.finish("case"), "visit-1")
        self.assertEqual(reopened.finish("case"), "visit-1")
        self.assertEqual(reopened.exchange("GET", path, None), (200, dict(requestKey=ONE, id="visit-1")))
        self.assertEqual(reopened.charges, Counter(case=1))
        self.assertIsNone(reopened.record(TWO))
        self.assertEqual(reopened.events[TWO], [("send", DIGEST, 409)])

    def test_settlement_of_a_charged_unit_finishes_it(self):
        office = booking.Partner(self.path)
        office.set_fault("case", "late")
        self.assertIsNone(office.exchange("POST", "/visits", dict(requestKey=ONE, application="case"), DIGEST))
        with self.assertRaises(ValueError):
            office.settle(ONE, TWO)
        self.assertIsNone(office.record(ONE))
        self.assertEqual(office.settle(ONE, DIGEST), (200, dict(requestKey=ONE, id="visit-1")))
        self.assertEqual(office.charges, Counter(case=1))

    def test_refusal_can_leave_out_the_key(self):
        office = booking.Partner(self.path)
        office.send(ONE, DIGEST, "case")
        office.set_fault("case", "bare")
        self.assertEqual(office.exchange("POST", "/visits", dict(requestKey=TWO, application="case"), DIGEST),
                         (409, dict(code="slot_taken")))
        self.assertEqual(office.exchange("GET", "/visits/by-request/" + TWO, None), (404, {"requestKey": TWO}))
        self.assertEqual(office.charges, Counter(case=1))

    def test_charge_counter_reports_a_second_charge(self):
        office = booking.Partner(self.path)
        office.send(ONE, DIGEST, "case")
        booking.check_charges(office, {"case"})
        for units in (set(), {"case", "other"}):
            with self.assertRaises(AssertionError):
                booking.check_charges(office, units)
        office.charge("case")
        self.assertEqual(booking.Partner(self.path).charges, Counter(case=2))
        with self.assertRaises(AssertionError):
            booking.check_charges(office, {"case"})

    def test_counts_compare_bookings_with_charges(self):
        office = booking.Partner(self.path)
        office.exchange("POST", "/visits", dict(requestKey=ONE, application="case"), DIGEST)
        booking.check_counts(office, 1, [1, 0, 0], (1, 0))
        office.charge("case")
        with self.assertRaises(AssertionError):
            booking.check_counts(office, 1, [1, 0, 0], (1, 0))

    def test_recovery_accepts_one_send_and_the_original_receipt_only(self):
        sent, absent, found = ("send", DIGEST, None), ("lookup", None, 404), ("lookup", DIGEST, 200)
        booking.check_recovered([sent, absent, absent, found], DIGEST)
        for events in ([sent, absent, sent, found], [sent, absent], [sent, found, found],
                       [sent, ("settle", DIGEST, 200)], [sent, absent, ("lookup", TWO, 200)]):
            with self.subTest(events=events), self.assertRaises(AssertionError):
                booking.check_recovered(events, DIGEST)

    def test_killed_partner_recovers_from_its_own_files(self):
        from collection_runs import certificates

        root = self.path.parent
        _, bundle = certificates(root)
        for name, target in (("registry.pem", "server.pem"), ("registry.key", "server.key")):
            (root / name).rename(root / target)
        trust = ssl.create_default_context(cafile=bundle)
        office = booking.Partner(self.path)
        office.set_fault("case", "stall")
        partner = booking.Standalone("127.0.0.1", root, self.path)
        self.addCleanup(partner.kill)
        endpoint = partner.open("secret")
        lost = []

        def call(method, path, body=None):
            connection = http.client.HTTPSConnection("127.0.0.1", int(endpoint.rpartition(":")[2]),
                                                     context=trust, timeout=10)
            headers = {"Authorization": "Bearer secret", "Content-Type": "application/json",
                       "X-Flow-Request-Digest": DIGEST}
            try:
                connection.request(method, path, body and json.dumps(body), headers if body else
                                   {"Authorization": "Bearer secret"})
                reply = connection.getresponse()
                return reply.status, json.loads(reply.read())
            except (OSError, http.client.HTTPException) as error:
                lost.append(error)
                return None
            finally:
                connection.close()

        sender = Thread(target=call, args=("POST", "/visits", dict(requestKey=ONE, application="case")))
        sender.start()
        booking.wait_for(lambda: office.events)
        self.assertTrue(sender.is_alive())
        partner.kill()
        sender.join(10)
        self.assertEqual(len(lost), 1)
        self.assertIsNone(call("GET", "/visits/by-request/" + ONE))
        self.assertEqual(partner.start(), endpoint)
        path = "/visits/by-request/" + ONE
        self.assertEqual(call("GET", path), (404, {"requestKey": ONE}))
        office.finish("case")
        self.assertEqual(call("GET", path), (200, dict(requestKey=ONE, id="visit-1")))
        booking.check_recovered(office.events[ONE], DIGEST)
        booking.check_charges(office, {"case"})
        self.assertEqual(office.rejected, 0)

    def test_single_attempt_changes_recovery_only(self):
        copy = booking.single_attempt(self.path.parent)
        changed = json.loads((copy / booking.PROVIDER.relative_to(booking.SOURCE)).read_text())
        original = json.loads(booking.PROVIDER.read_text())
        recovery = changed["operations"]["book"][0]["recovery"]
        self.assertEqual((recovery["maximumAttempts"], recovery["protection"]), (1, "none"))
        self.assertEqual((recovery["method"], recovery["settlement"]), ("lookup", "by-key"))
        original["operations"]["book"][0]["recovery"] = recovery
        self.assertEqual(changed, original)
        for name in ("flow.yaml", "processes/booking.bpmn"):
            self.assertEqual((copy / name).read_bytes(), (booking.SOURCE / name).read_bytes())

    @unittest.skipUnless(os.getenv("FLOW_BIN_DIR"), "Set FLOW_BIN_DIR for the integrated native CLI")
    def test_installed_checker(self):
        flow = Path(os.environ["FLOW_BIN_DIR"]) / "flow"
        for source in (booking.SOURCE, booking.single_attempt(self.path.parent)):
            with self.subTest(source=source.name):
                result = subprocess.run([flow, "test", source, "--format", "json"], timeout=30, capture_output=True, check=False)
                report = json.loads(result.stdout)
                self.assertEqual(result.returncode, 0, report["diagnostics"])
                self.assertEqual(report["simulation"]["passed"], 2)
                self.assertEqual(report["simulation"]["liveCalls"], 0)


if __name__ == "__main__":
    unittest.main()

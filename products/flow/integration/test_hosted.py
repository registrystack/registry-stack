# SPDX-License-Identifier: Apache-2.0
"""Guard direct source selection, recipient disclosure and permit package pins."""

import unittest

from hosted import check_recipient, hook_binding, permit_digest, PERMIT
from office_runs import ANSWERS, check_answers


class HostedTests(unittest.TestCase):
    def test_sources_are_bound_before_receiving_any_bytes(self):
        for variant, project, trigger, kind in (
                ("move", "residents", "notify", "resident"),
                ("submission", "conditional-documents", "conditional_submit", "proposal"),
                ("offices", "events", "request", "application"),
                ("permits", "events", "permit_issue", "application")):
            name, hook = hook_binding(variant, "test")
            self.assertEqual(name, trigger)
            self.assertEqual(hook["source"], f"urn:registrystack:registry:{project}:instance:dev-test-breg")
            self.assertEqual(hook["objectType"], kind)
            self.assertNotIn("street", hook["projection"])
            self.assertNotIn("socialLevel", hook["projection"])
            self.assertNotIn("attachments", hook["projection"])
        with self.assertRaises(KeyError):
            hook_binding("unknown", "test")

    def test_exact_recipient(self):
        row = ("event", "record", "key", "receipt")
        check_recipient([row], "event", "record")
        for rows in ([], [row, row], [("other", *row[1:])], [("event", "other", *row[2:])]):
            with self.assertRaises(AssertionError):
                check_recipient(rows, "event", "record")

    def test_only_the_mapped_answer_receipts_are_accepted(self):
        places = dict(requestId="one", resultId="p", submissionDigest="first")
        fire = dict(requestId="two", resultId="f", submissionDigest="second")
        other = dict(fire, requestId="three", resultId="another")
        expected = dict(public_places=places, fire_safety=fire)
        original = (dict(places, policy=ANSWERS["places"]), dict(fire, policy=ANSWERS["fire"]))
        check_answers(expected, *original)
        for wrong in (dict(public_places=places), dict(expected, fire_safety=other),
                      dict(expected, extra=other), dict(public_places=fire, fire_safety=places)):
            with self.assertRaises(AssertionError):
                check_answers(wrong, *original)

    def test_untimed_package_only(self):
        permit_digest(PERMIT)
        with self.assertRaises(ValueError):
            permit_digest("sha256:" + "b" * 64)

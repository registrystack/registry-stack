# SPDX-License-Identifier: Apache-2.0
"""Owner roles are separate from step IDs and staffing policy names."""
import unittest

import licensing


class LicensingTests(unittest.TestCase):
    def test_two_visits_bind_distinct_steps_and_clocks(self):
        pin = dict(id="site_visit", version="1", digest="sha256:" + "6" * 64)
        answers = licensing.visits(pin)
        self.assertEqual(list(answers), ["filing", "visit"])
        for role, name, deadline in (("filing", "verify", 172800), ("visit", "inspect", 259200)):
            proof = answers[role]
            self.assertEqual(proof["from"]["procedure"], "renewal_visits")
            self.assertEqual(proof["from"]["step"], name)
            self.assertEqual(proof["from"]["policy"], pin["id"])
            self.assertEqual(proof["expiresAfterSeconds"], [deadline])
        self.assertEqual(answers["filing"]["from"]["result"], {"finding": "firstFinding"})
        self.assertEqual(answers["visit"]["from"]["result"],
                         {"finding": "finding", "inspectedOn": "inspectedOn"})

    def test_duplicate_acceptance_does_not_count_as_recovery(self):
        first = dict(requestId="one", submissionDigest="digest")
        second = dict(requestId="two", submissionDigest="another")
        rows = [("GET", 200, key, reply["submissionDigest"], False, reply)
                for key, reply in (("a", first), ("b", second))]
        observed = ("origin", [first, second], (["a", "b"], rows))
        licensing.check_recovery(observed, {"one", "two"})
        for invalid in [("origin", [first, first], (["a", "b"], rows)),
                        ("origin", [second, first], (["a", "b"], rows)),
                        ("origin", [first, second], (["a", "a"], rows)),
                        ("origin", [first, second], (["a", "b"], rows[:1]))]:
            with self.assertRaises(AssertionError):
                licensing.check_recovery(invalid, {"one", "two"})

# SPDX-License-Identifier: Apache-2.0
"""Controls for the two-stage formal correction journey."""

from pathlib import Path
import tempfile
import unittest

from formal_resumption import office_policy, POLICY
from projects import read


class FormalResumption(unittest.TestCase):
    def test_only_a_category_correction_can_keep_the_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy = office_policy(root)
            self.assertEqual(policy, read(root / "casework/casework.yaml")["reviewPolicies"][POLICY])
            self.assertEqual(policy.get("resubmission"), "resume-at-returning-stage")
            self.assertEqual(policy["correctable"], ["category"])
            check, review = policy["stages"]
            self.assertEqual(check["outcomes"], ["renew"])
            self.assertTrue(check["excludeInitiator"] and review["excludeInitiator"])
            self.assertTrue(review["excludePreviousStageReviewers"])
            self.assertNotEqual(check["id"], review["id"])

    def test_no_returning_stage_or_unrelated_evidence_is_ever_carried(self):
        from formal_resumption import check_carried

        first = dict(requestId="old", subject=dict(digest="before"))
        second = dict(requestId="new", subject=dict(digest="after"))
        carried = (0, "staff", "old", "before", "after")
        check_carried([carried], first, second, "resume")
        for i, value in enumerate((1, "other", "unrelated", "different", "before")):
            altered = (*carried[:i], value, *carried[i+1:])
            with self.subTest(column=i), self.assertRaises(AssertionError):
                check_carried([altered], first, second, "resume")
        for case in ("changed", "excluded"):
            check_carried([], first, second, case)
            with self.subTest(case=case), self.assertRaises(AssertionError):
                check_carried([carried], first, second, case)

    def test_changed_case_restores_the_values_without_forcing_escalation(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = office_policy(Path(tmp), case="changed")
            limit = policy["displaySchema"]["x-registry-office"]["formalReturn"]["limit"]
            self.assertEqual(limit["maximumReturns"], 3)
            self.assertEqual(policy["correctable"], ["category"])
        from formal_resumption import correction

        original = dict(category="retail", proposedExpiry="2028-01-31")
        changed = correction(original, 3, "changed")
        self.assertNotEqual(changed["category"], original["category"])
        self.assertNotEqual(changed["proposedExpiry"], original["proposedExpiry"])
        self.assertEqual(correction(original, 4, "changed"), original)

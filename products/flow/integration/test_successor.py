# SPDX-License-Identifier: Apache-2.0
"""An approval counts only for the filing revision that it was given for."""

from copy import deepcopy
import unittest

import filing_order
import successor


def review(version, *, phase):
    accepted = dict(requestId="request-" + version, submissionDigest="digest-" + version, policy={"id": "renewal"},
                    subject=dict(id="same", version=version))
    result = dict(accepted, status="approved", resultId="result-" + version, outcome="renew")
    trace = dict(read=("confirmed", None, None, None),
                 review=("confirmed", dict(status="approved", receipt=result["resultId"]), accepted, result),
                 renew=(phase, result["resultId"], None, None))
    return trace, accepted, result


class ReviewsOfTwoRevisions(unittest.TestCase):
    def test_each_renewal_uses_the_approval_of_its_own_review(self):
        for version, phase, written in (("3", "confirmed", True), ("2", "reserved", False)):
            trace, accepted, result = review(version, phase=phase)
            successor.check_trace(trace, accepted, result, written=written)
            with self.assertRaises(AssertionError):
                successor.check_trace(trace, accepted, result, written=not written)
            for approval in ("other", None):
                with self.subTest(approval=approval), self.assertRaises(AssertionError):
                    successor.check_trace(dict(trace, renew=(phase, approval, None, None)), accepted, result,
                                          written=written)
            for field, change in (
                    ("requestId", "next"), ("subject", dict(id="same", version="4")),
                    ("submissionDigest", "corrected"), ("policy", {"id": "other"})):
                with self.subTest(field=field), self.assertRaises(AssertionError):
                    successor.check_trace(trace, accepted, dict(result, **{field: change}), written=written)
            for change in (dict(resultId="another"), dict(outcome="refuse"), dict(status="superseded")):
                altered = deepcopy(trace)
                altered["review"][3].update(change)
                with self.subTest(change=change), self.assertRaises(AssertionError):
                    successor.check_trace(altered, accepted, result, written=written)
            missing = dict(trace)
            del missing["renew"]
            with self.assertRaises(AssertionError):
                successor.check_trace(missing, accepted, result, written=written)

    def test_an_outdated_approval_is_held_before_anything_leaves(self):
        status = dict(state="blocked", reason="record-changed", nextAction="operator-cancel", receipt=None, outcome=None)
        unsent = ("record-changed", True, False, None)
        filing_order.check_outdated(status, [unsent])
        for change in (dict(state="waiting"), dict(reason="authority-denied"), dict(nextAction="operator-reconcile"),
                       dict(receipt="ended"), dict(outcome="done")):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                filing_order.check_outdated(dict(status, **change), [unsent])
        for writes in ([], [unsent, unsent], [("record-changed", False, False, None)],
                       [("record-changed", True, True, None)], [("record-changed", True, False, "committed")]):
            with self.subTest(writes=writes), self.assertRaises(AssertionError):
                filing_order.check_outdated(status, writes)


if __name__ == "__main__":
    unittest.main()

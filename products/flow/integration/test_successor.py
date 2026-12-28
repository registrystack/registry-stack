# SPDX-License-Identifier: Apache-2.0
"""The accepted older review must terminate without authority to renew."""

from copy import deepcopy
import unittest

import successor


class SupersededReview(unittest.TestCase):
    def test_only_the_successor_approval_can_reach_the_register(self):
        accepted = dict(requestId="second", submissionDigest="corrected", policy={"id": "renewal"},
                        subject=dict(id="same", version="3"))
        result = dict(accepted, status="approved", resultId="new", outcome="renew")
        trace = dict(read=("confirmed", None, None, None),
                     review=("confirmed", dict(status="approved", receipt="new"), accepted, result),
                     renew=("confirmed", "new", None, None))
        successor.check_trace(trace, accepted, result)
        for phase, approval in (("reserved", "new"), ("confirmed", "closed"), ("confirmed", None)):
            with self.subTest(phase=phase, approval=approval), self.assertRaises(AssertionError):
                successor.check_trace(dict(trace, renew=(phase, approval, None, None)), accepted, result)

    def test_require_the_original_accepted_review_without_action_or_approval(self):
        accepted = dict(requestId="first", submissionDigest="initial", policy={"id": "renewal"},
                        subject=dict(id="same", version="2"))
        result = dict(accepted, status="superseded", resultId="closed")
        trace = dict(read=("confirmed", None, None, None),
                     review=("confirmed", {"status": "superseded"}, accepted, result))
        successor.check_trace(trace, accepted, result)
        for field, change in (
                ("requestId", "next"), ("subject", dict(id="same", version="3")),
                ("submissionDigest", "corrected"), ("policy", {"id": "other"})):
            with self.subTest(field=field), self.assertRaises(AssertionError):
                successor.check_trace(trace, accepted, dict(result, **{field: change}))
        for bad in (dict(trace, renew=("reserved", None, None, None)),
                    dict(trace, review=("confirmed", dict(status="superseded", receipt="closed"),
                                        accepted, result)),
                    dict(trace, review=("confirmed", dict(status="approved"), accepted, result)),
                    dict(trace, review=("confirmed", dict(status="superseded"), None, result))):
            with self.subTest(reason="invalid trace"), self.assertRaises(AssertionError):
                successor.check_trace(bad, accepted, result)
        for change in (dict(resultId="another"), dict(outcome="renew"), dict(status="approved")):
            altered = deepcopy(trace)
            altered["review"][3].update(change)
            with self.subTest(change=change), self.assertRaises(AssertionError):
                successor.check_trace(altered, accepted, result)

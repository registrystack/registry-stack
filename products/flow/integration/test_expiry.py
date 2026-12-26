# SPDX-License-Identifier: Apache-2.0
"""Only a matching terminal owner result proves an expiry."""

import unittest

from permit_expiry import check_expiry


class ExpiryTests(unittest.TestCase):
    def test_missing_crossed_and_early_evidence_cannot_time_out(self):
        accepted = dict(requestId="id", submissionDigest="digest", subject=dict(id="application"),
                        policy=dict(id="street_event"))
        binding = dict(accepted=accepted, dueAt="2026-07-01T00:00:00Z")
        result = dict(accepted, status="expired", resultId="receipt", completedAt=binding["dueAt"])
        check_expiry(binding, result)
        for field in accepted:
            with self.assertRaises(AssertionError):
                check_expiry(binding, dict(result, **{field: "wrong"}))
        for changed in (dict(result, completedAt="2026-06-30T23:59:59.999999Z"),
                        dict(result, status="cancelled"), dict(result, resultId=""),
                        dict(result, outcome="approved")):
            with self.assertRaises(AssertionError):
                check_expiry(binding, changed)

    def test_only_a_matching_strictly_early_approval_can_survive_late_settlement(self):
        from permit_expiry import check_approval
        accepted = dict(requestId="id", submissionDigest="digest", subject=dict(id="application"),
                        policy=dict(id="street_event"))
        binding = dict(accepted=accepted, createdAt="2026-06-01T00:00:00Z", dueAt="2026-07-01T00:00:00Z")
        result = dict(accepted, status="approved", outcome="approved", resultId="receipt",
                      completedAt="2026-06-30T23:59:59.999999Z")
        check_approval(binding, result)
        for changed in (dict(result, completedAt=binding["dueAt"]),
                        dict(result, completedAt="2026-05-31T00:00:00Z"),
                        dict(result, status="expired"), dict(result, requestId="other")):
            with self.assertRaises(AssertionError):
                check_approval(binding, changed)

# SPDX-License-Identifier: Apache-2.0
"""Only a matching terminal owner result proves an expiry."""

import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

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

    def test_an_outage_has_to_outlast_the_permitted_delay(self):
        from permit_expiry import late_checks
        host = SimpleNamespace(origin="unused", headers=dict(view="only"))
        for count in (0, 1, 12):
            body = b"# TYPE flow_late_checks_total counter\nflow_late_checks_total %d\nflow_sweep_age_seconds 3\n" % count
            with patch("permit_expiry.exchange", return_value=(200, body, {})) as probe:
                self.assertEqual(late_checks(host), count)
            self.assertEqual(probe.call_args.args, ("unused", "/metrics", host.headers))
        with patch("permit_expiry.exchange", return_value=(200, b"flow_sweep_age_seconds 3\n", {})):
            with self.assertRaises(ValueError):
                late_checks(host)

    def test_only_an_unhurried_wait_is_a_moment_to_stop(self):
        from permit_expiry import between_looks
        now = datetime(2026, 7, 1, tzinfo=timezone.utc)
        ready = dict(state="waiting", receipt=None, waitingFor="office", dueAt="next",
                     checkExpectedAt="2026-07-01T00:00:03Z", nextAction="await-owner",
                     occurrences=dict(byState={"accepted": 1}))
        self.assertEqual(between_looks(ready, now), ready)
        for changes in (dict(state="running"), dict(checkExpectedAt=None),
                        dict(checkExpectedAt="2026-07-01T00:00:00.5Z")):
            self.assertIsNone(between_looks(dict(ready, **changes), now))
        with self.assertRaises(AssertionError):
            between_looks(dict(ready, state="blocked"), now)

# SPDX-License-Identifier: Apache-2.0
"""Require a closed owner projection and the exact approval behind each permit."""

import unittest

from permit_runs import check_context, check_issued
from permits import VENUE, DAY


class PermitRuns(unittest.TestCase):
    def test_projection_does_not_allow_a_level_or_extra_field(self):
        actual = dict(venue=VENUE, day=DAY, band="lower")
        check_context(actual, "lower")
        for changed in (dict(actual, band="higher"), dict(actual, socialLevel=2), dict(actual, phone="x")):
            with self.assertRaises(AssertionError):
                check_context(changed, "lower")

    def test_one_matching_authority_and_band(self):
        decision = dict(requestId="req", resultId="result")
        permit = dict(recordId="permit", domainData=dict(applicationId="appl", band="lower",
                      approvalRequestId="req", approvalResultId="result"))
        check_issued([permit], "appl", "lower", decision, "permit")
        for rows in ([], [permit, permit], [dict(permit, recordId="other")]):
            with self.assertRaises(AssertionError):
                check_issued(rows, "appl", "lower", decision, "permit")
        for field in permit["domainData"]:
            with self.assertRaises(AssertionError):
                check_issued([dict(permit, domainData={**permit["domainData"], field: "changed"})],
                             "appl", "lower", decision, "permit")

    def test_issue_targets_the_record_bound_to_the_approval(self):
        from permit_runs import variants
        lookup, issue, review = variants("registry", "definition", "https://issuer.example", {"id": "street_event", "version": "1"})
        filing = lookup["register"]["read"]
        action = issue["register"]["action"]
        guard = action["approval"]
        self.assertEqual(action["inputs"][guard["target"]], filing["identity"])
        self.assertEqual(guard["subject"], filing["filing"]["subject"])
        self.assertEqual(guard["receipt"], "approval")
        self.assertEqual(guard["subjectFields"], ["venue", "day"])
        self.assertEqual(guard["contextInputs"], ["band"])
        self.assertEqual(set(review["human"]["display"]), {"venue", "day", "band"})
        self.assertEqual(review["human"]["policy"], guard["policy"])

    def test_change_during_review_closes_work_and_reads_registration_state(self):
        import json
        import tempfile
        from pathlib import Path
        from permit_runs import watched

        flow = Path(__file__).resolve().parents[1]
        for base in ("examples/permit", "starters/permit-timed"):
            with self.subTest(base=base), tempfile.TemporaryDirectory() as work:
                project = watched(Path(work), flow / base)
                sample = json.loads((project / "examples/withdrawn.json").read_text())
                self.assertEqual(sample["expect"]["end"], "withdrawn")
                self.assertEqual([call["step"] for call in sample["expect"]["calls"]], ["read", "review", "state"])
                self.assertEqual(sample["events"][-2]["step"], "review/read")
                self.assertEqual(sample["events"][-1]["response"], {"status": "withdrawn"})
                replaced = json.loads((project / "examples/replaced.json").read_text())
                self.assertEqual(replaced["expect"]["end"], "application_changed")
                self.assertEqual([call["step"] for call in replaced["expect"]["calls"]], ["read", "state"])

    def test_ledger_keeps_one_request_and_the_original_office_limit(self):
        from permit_runs import check_kept

        due = "2026-07-01T00:00:00Z"
        kept = dict(dueAt="2026-07-01T00:00:00+00:00")
        check_kept([(1, kept)], due)
        for rows in ([], [(2, kept)], [(1, kept), (1, kept)], [(1, dict(dueAt="2026-06-30T23:59:59Z"))]):
            with self.assertRaises((AssertionError, ValueError)):
                check_kept(rows, due)

    def test_owner_deadline_requires_the_accepted_office_wait(self):
        from permit_runs import accepted_review

        ready = dict(state="waiting", receipt=None, waitingFor="office", checkExpectedAt="check",
                     dueAt="deadline", nextAction="await-owner", occurrences=dict(byState={"accepted": 1}))
        self.assertEqual(accepted_review(ready), ready)
        for changes in (dict(state="running"), dict(waitingFor="timer"), dict(dueAt=None),
                        dict(occurrences=dict(byState={"reserved": 1}))):
            self.assertIsNone(accepted_review(dict(ready, **changes)))

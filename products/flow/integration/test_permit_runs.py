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

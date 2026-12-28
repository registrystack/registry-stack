# SPDX-License-Identifier: Apache-2.0
"""Keep a duplicate or unrelated run from satisfying the admission assertion."""

import unittest
import uuid

from admission import check_single_run


class AdmissionChecks(unittest.TestCase):
    def test_lookup_requires_exactly_the_admitted_run_and_version(self):
        run = str(uuid.uuid4())
        original = dict(run=run, receipt=str(uuid.uuid4()), version="one",
                        statusLink="/v1/runs/" + run)
        status = dict(run=run, version="one", state="waiting")
        check_single_run(original, status, [status])
        for rows in ([], [status, status], [dict(status, run=str(uuid.uuid4()))],
                     [dict(status, version="other")]):
            with self.assertRaises(AssertionError):
                check_single_run(original, status, rows)
        with self.assertRaises(AssertionError):
            check_single_run(dict(original, statusLink="/v1/runs/other"), status, [status])

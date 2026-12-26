# SPDX-License-Identifier: Apache-2.0
"""The submission event carries neither a venue nor a verified social level."""

import unittest

from permits import check_projection


class PermitChecks(unittest.TestCase):
    def test_once_per_revision_and_closed_projection(self):
        record = "synthetic"
        data = {"recordType": "application", "recordId": record, "revision": 2,
                "trigger": "patched", "values": {"replaces-revision": None}}
        check_projection(data, record, 2, None)
        with self.assertRaises(AssertionError):
            check_projection(dict(data, values={}), record, 2, None)
        check_projection(dict(data, revision=3, values={"replaces-revision": 2}), record, 3, 2)
        for values in ({"social-level": 7}, {"replaces-revision": 1}, {"venue": "Example"}):
            with self.assertRaises(AssertionError):
                check_projection(dict(data, revision=3, values=values), record, 3, 2)

# SPDX-License-Identifier: Apache-2.0
"""Require the same action, key and receipt after the two response losses."""

import unittest

from permit_loss import assert_recovery, observed


class PermitRecovery(unittest.TestCase):
    def test_exact_reservation_and_receipt(self):
        command = {"input": {"applicationId": "sample"}, "preconditions": {"revision": 2}}
        lookup = {"lookupReceipt": command}
        reply = {"results": {"permit": {"recordId": "original"}}}
        issue = observed("key", command, reply)
        receipt = observed("key", lookup, reply)
        assert_recovery([issue, receipt, receipt], "original")
        for wrong in ([issue, receipt], [issue, issue, receipt], [issue, receipt, issue],
                      [issue, receipt, observed("wrong", lookup, reply)],
                      [issue, receipt, observed("key", {"lookupReceipt": {}}, reply)],
                      [issue, receipt, observed("key", lookup, dict(reply, other=True))]):
            with self.assertRaises(AssertionError):
                assert_recovery(wrong, "original")
        with self.assertRaises(AssertionError):
            assert_recovery([issue, receipt, receipt], "other")

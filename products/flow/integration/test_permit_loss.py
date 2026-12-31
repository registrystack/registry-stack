# SPDX-License-Identifier: Apache-2.0
"""Require the same action, key and receipt after the two response losses."""

import unittest

from permit_loss import assert_recovery, observed


class PermitRecovery(unittest.TestCase):
    def test_exact_reservation_and_receipt(self):
        command = {"input": {"applicationId": "sample"}, "preconditions": {"revision": 2}}
        lookup = {"observeReceipt": command}
        reply = {"results": {"permit": {"recordId": "original"}}}
        issue = observed("key", command, reply)
        receipt = observed("key", lookup, reply)
        assert_recovery([issue, receipt, receipt], "original")
        for wrong in ([issue, receipt], [issue, issue, receipt], [issue, receipt, issue],
                      [issue, receipt, observed("wrong", lookup, reply)],
                      [issue, receipt, observed("key", {"observeReceipt": {}}, reply)],
                      [issue, receipt, observed("key", lookup, dict(reply, other=True))]):
            with self.assertRaises(AssertionError):
                assert_recovery(wrong, "original")
        with self.assertRaises(AssertionError):
            assert_recovery([issue, receipt, receipt], "other")

    def test_review_recovery_needs_one_creation_and_the_original_binding(self):
        from permit_loss import check_review_recovery
        accepted = dict(requestId="one", submissionDigest="digest", policy={"id": "review"},
                        subject={"id": "application"})
        result = dict(accepted, status="approved", resultId="original")
        check_review_recovery([accepted], result)
        for replies in ([], [accepted, accepted]):
            with self.assertRaises(AssertionError):
                check_review_recovery(replies, result)
        for field in accepted:
            with self.assertRaises(AssertionError):
                check_review_recovery([accepted], dict(result, **{field: "other"}))

    def test_only_a_bodyless_read_recovers_the_creation(self):
        from permit_loss import check_lookup
        accepted = dict(requestId="one", submissionDigest="digest")
        lookup = ("GET", 200, "key", "digest", False, accepted)
        check_lookup(["key"], [lookup], accepted)
        for keys, attempts in [([], [lookup]), (["key", "key"], [lookup]), (["key"], [])]:
            with self.assertRaises(AssertionError):
                check_lookup(keys, attempts, accepted)
        for i, bad in enumerate(("POST", 410, "other", "wrong", True, dict(accepted, requestId="two"))):
            changed = list(lookup)
            changed[i] = bad
            with self.assertRaises(AssertionError):
                check_lookup(["key"], [changed], accepted)

    def test_settlement_and_observation_must_match_the_original_command(self):
        command = {"input": {"applicationId": "one"}}
        reply = {"results": {"permit": {"recordId": "permit"}}}
        issue = observed("key", command, reply)
        lookup = observed("key", {"observeReceipt": command}, reply)
        close = observed("key", {"settleReceipt": command}, reply)
        assert_recovery([issue, lookup, close], "permit")
        with self.assertRaises(AssertionError):
            assert_recovery([issue, lookup, observed("key", {"settleReceipt": {}}, reply)], "permit")

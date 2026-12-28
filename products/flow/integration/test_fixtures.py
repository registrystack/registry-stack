# SPDX-License-Identifier: Apache-2.0
"""Negative synthetic disclosure and fail-closed fixture checks."""

import unittest

from services import loopback
from delivery import assert_inbox, reject_leaks


class ProofChecks(unittest.TestCase):
    def test_exact_recipient_fields_and_count(self):
        message = {"channel": "sms", "from": "Registry", "to": "+15555550100", "text": "record-1"}
        entry = {"provider": "sms-gateway", "body": message}
        assert_inbox([entry], ["record-1"])
        for wrong in ([], [entry, entry],
                      [dict(entry, body=dict(message, street="private"))],
                      [dict(entry, body=dict(message, to="+15555550101"))]):
            with self.assertRaises(AssertionError):
                assert_inbox(wrong, ["record-1"])

    def test_recursively_detects_leaks_without_printing_values(self):
        with self.assertRaisesRegex(AssertionError, "^unexpected disclosure$"):
            reject_leaks({"nested": [{"field": "prefix private-canary"}]}, "private-canary")

    def test_do_not_send_credentials_outside_loopback(self):
        for origin in ("https://127.0.0.1:1234", "http://example.test:1234",
                       "http://user@127.0.0.1:1234", "http://127.0.0.1"):
            with self.assertRaises(ValueError):
                loopback(origin)

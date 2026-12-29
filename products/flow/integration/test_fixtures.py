# SPDX-License-Identifier: Apache-2.0
"""Negative synthetic disclosure and fail-closed fixture checks."""

import unittest
from unittest.mock import patch

from owner_http import loopback, owner_route
from services import exchange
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

    def test_owner_probe_rebuilds_local_routes_and_keeps_query_order(self):
        with patch("services.http.client.HTTPConnection") as connect:
            response = connect.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = b""
            exchange("http://127.0.0.1:1234", "/v1/records/slots:get?cursor=x%2By&tag=one%20two&tag=")
            connect.assert_called_once_with("127.0.0.1", 1234, timeout=30)
            connect.return_value.request.assert_called_once_with(
                "GET", "/v1/records/slots:get?cursor=x%2By&tag=one+two&tag=", body=None, headers={})

    def test_ambiguous_routes_never_open_a_connection(self):
        with patch("services.http.client.HTTPConnection") as connect:
            for path in ("relative", "//example.test", "/v1/registry#extra", "/v1/../ready",
                         "/v1/records//id", "/v1/registry?missing-value"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    exchange("http://127.0.0.1:1234", path)
            connect.assert_not_called()

    def test_grant_contains_only_an_environment_reference(self):
        from hosted import grant
        self.assertEqual(grant("read", "operator", "READ_TOKEN")["tokenRef"], "secret:env/READ_TOKEN")
        with self.assertRaises(ValueError):
            grant("read", "operator", "not a variable name")

    def test_owner_relays_match_only_the_rebuilt_api_route(self):
        for path in ("/", "/ready", "/v1//messages", "/v1/registry#extra", "http://example.test/v1/registry"):
            with self.subTest(path=path):
                self.assertIsNone(owner_route(path))
        target = "/v1/records/slots:get?accessProfile=inventory_read&cursor=x%2By"
        route = owner_route(target)
        self.assertEqual(route.path, "/v1/records/slots:get")
        self.assertEqual(route.geturl(), target)

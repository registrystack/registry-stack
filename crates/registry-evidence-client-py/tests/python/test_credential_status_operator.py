"""Credential status operator methods against a stub server.

Each change sends the caller's idempotency key and the `{entry,
caseReference, reason}` body once, invalid input raises before any request,
and a refusal maps to the same exception kinds as every other route.
"""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

_TESTS_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS_DIR))
sys.path.insert(0, str(_TESTS_DIR / "helpers"))

import bootstrap  # noqa: E402

bootstrap.ensure_built()

import fixtures  # noqa: E402
import registry_evidence_client as revc  # noqa: E402
from stub_server import StubRoute, StubServer  # noqa: E402

JSON_MEDIA_TYPE = "application/json"
PROBLEM_MEDIA_TYPE = "application/problem+json"
ENTRY = "AAAAAAAAAAAAAAAAAAAAAA/7"
CHANGE = {"entry": ENTRY, "caseReference": "CASE-1", "reason": "lost-device"}
PREFIX = "/v1/operator/credential-status"


def _json(status: int, body: dict) -> StubRoute:
    return StubRoute(
        status=status,
        headers={"Content-Type": JSON_MEDIA_TYPE},
        body=json.dumps(body).encode("utf-8"),
    )


class CredentialStatusOperatorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.server = StubServer({})
        self.addCleanup(self.server.close)

    def _client(self):
        return revc.EvidenceClient(
            self.server.base_url, fixtures.VALID_JWKS, [], "test-token"
        )

    def test_each_change_sends_the_caller_key_and_body_and_returns_the_report(self):
        client = self._client()
        calls = [
            ("suspensions", "suspend", client.suspend_status_entry),
            ("revocations", "revoke", client.revoke_status_entry),
            ("reinstatements", "reinstate", client.reinstate_status_entry),
        ]
        for index, (route, action, method) in enumerate(calls, start=1):
            report = {
                "action": action,
                "matched": 1,
                "changed": 1,
                "unchanged": 0,
                "refused": {},
            }
            self.server.routes[f"POST {PREFIX}/{route}"] = _json(200, report)
            self.assertEqual(method(f"key-{index}", CHANGE), report)
        self.assertEqual(len(self.server.requests), 3)
        for index, request in enumerate(self.server.requests, start=1):
            self.assertEqual(request.headers["idempotency-key"], f"key-{index}")
            self.assertEqual(request.headers["authorization"], "Bearer test-token")
            self.assertEqual(json.loads(request.body), CHANGE)

    def test_invalid_inputs_raise_before_any_request_and_repeat_no_value(self):
        client = self._client()
        cases = [
            ("", CHANGE),
            ("a b", CHANGE),
            ("key", {**CHANGE, "entry": "short/1"}),
            ("key", {**CHANGE, "caseReference": "CASE\nSECRET"}),
            ("key", {**CHANGE, "reason": "Not A Category"}),
            ("key", {**CHANGE, "selector": "givenName=Canary"}),
            ("key", {"entry": ENTRY, "reason": "lost-device"}),
        ]
        for key, change in cases:
            with self.subTest(key=key, change=sorted(change)):
                with self.assertRaises(revc.ConfigurationError) as raised:
                    client.suspend_status_entry(key, change)
                self.assertNotIn("SECRET", str(raised.exception))
                self.assertNotIn("Canary", str(raised.exception))
        for cursor, limit in [("", None), (None, 0), (None, 101)]:
            with self.subTest(cursor=cursor, limit=limit):
                with self.assertRaises(revc.ConfigurationError):
                    client.pending_reinstatements(cursor, limit)
        self.assertEqual(len(self.server.requests), 0)

    def test_the_pending_list_sends_the_caller_cursor_and_limit(self):
        item = {
            "entry": ENTRY,
            "requirement": "urn:example:requirement",
            "sourceRevision": 3,
            "observedAt": "2026-01-01T00:00:00Z",
        }
        self.server.routes[f"GET {PREFIX}/pending"] = _json(
            200, {"items": [item], "nextCursor": "next-1"}
        )
        self.server.routes[f"GET {PREFIX}/pending?cursor=next-1&limit=2"] = _json(
            200, {"items": [item]}
        )
        client = self._client()
        self.assertEqual(client.pending_reinstatements()["nextCursor"], "next-1")
        self.assertEqual(
            client.pending_reinstatements(cursor="next-1", limit=2), {"items": [item]}
        )

    def test_a_conflict_raises_an_invalid_request_with_its_code_and_is_sent_once(self):
        self.server.routes[f"POST {PREFIX}/suspensions"] = StubRoute(
            status=409,
            headers={"Content-Type": PROBLEM_MEDIA_TYPE},
            body=json.dumps(
                {
                    "type": "https://id.registrystack.org/problems/registry-evidence/idempotency/key-reused",
                    "title": "Idempotency key was reused",
                    "status": 409,
                    "detail": "the idempotency key names another request",
                    "code": "idempotency.key-reused",
                    "traceId": fixtures.TRACE_ID,
                }
            ).encode("utf-8"),
        )
        with self.assertRaises(revc.InvalidRequestError) as raised:
            self._client().suspend_status_entry("key-1", CHANGE)
        self.assertEqual(raised.exception.status, 409)
        self.assertEqual(raised.exception.code, "idempotency.key-reused")
        self.assertEqual(raised.exception.trace_id, fixtures.TRACE_ID)
        self.assertEqual(len(self.server.requests), 1)


if __name__ == "__main__":
    unittest.main()

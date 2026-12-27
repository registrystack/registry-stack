from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from bootstrap import ensure_built

ensure_built()

from registry_casework_client import CaseworkClient, CaseworkClientError  # noqa: E402

TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
TRACEPARENT = f"00-{TRACE_ID}-00f067aa0ba902b7-01"
ITEM_ID = "00000000-0000-4000-8000-000000000001"
OTHER_ITEM_ID = "00000000-0000-4000-8000-000000000005"
CLOCK_OCCURRENCE_ID = "00000000-0000-4000-8000-000000000002"
PREVIEW_ID = "00000000-0000-4000-8000-000000000003"
EXPIRED_CURSOR = "00000000-0000-4000-8000-000000000004"
SUPERVISORY_CURSOR = "00000000-0000-4000-8000-000000000008"
POLICY_DIGEST = (
    "sha256:38ea436942f78766fc2db332c18e3ed545ec4e907d3386ec41b0c2eeb60e7f6c"
)
DIRECT_RESPONSES = json.loads((
    Path(__file__).resolve().parents[3]
    / "registry-casework-client/tests/fixtures/direct-response-additions.json"
).read_text(encoding="utf-8"))

PROBLEM_RESPONSES = json.loads((
    Path(__file__).resolve().parents[3]
    / "registry-casework-client/tests/fixtures/problem-responses.json"
).read_text(encoding="utf-8"))


REVIEW = {"requestId": ITEM_ID, "state": "closed", "createdAt": "2026-11-01T00:00:00Z"}
DELIVERY = {
    "requestId": ITEM_ID, "eventId": OTHER_ITEM_ID, "state": "retrying",
    "attempts": 2, "lastFailureClass": "delivery_failed",
    "completedAt": REVIEW["createdAt"], "updatedAt": REVIEW["createdAt"],
}
OPERATOR_ROWS = {
    "/tenant/v1/operator/review-requests": {"items": [REVIEW], "nextCursor": ITEM_ID},
    f"/tenant/v1/operator/review-requests/{ITEM_ID}": REVIEW,
    "/tenant/v1/operator/completion-deliveries": {"items": [DELIVERY]},
    f"/tenant/v1/operator/completion-deliveries/{OTHER_ITEM_ID}": DELIVERY,
}


class _Handler(BaseHTTPRequestHandler):
    observations: list[dict[str, str]] = []
    review_feed_responses: list[dict] = []
    problem_response: dict | None = None

    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        self.observations.append({
            "path": self.path,
            "route": parts.path,
            "access_profile": query.get("accessProfile", [""])[0] if "accessProfile" in query else "",
            "has_access_profile": "accessProfile" in query,
            "authorization": self.headers.get("authorization", ""),
            "profile": self.headers.get("registry-casework-profile", ""),
            "review_profile": self.headers.get("registry-review-profile", ""),
            "source_profile": self.headers.get("registry-source-profile", ""),
            "source_authorization": self.headers.get("registry-source-authorization", ""),
        })
        if self.respond_raw_fixture():
            return
        if f"cursor={EXPIRED_CURSOR}" in self.path:
            self.respond_problem(
                "cursor.expired",
                "Cursor expired",
                "This cursor has expired. Start again without a cursor and deduplicate entries by eventId.",
            )
            return
        if parts.path in OPERATOR_ROWS:
            self.respond(OPERATOR_ROWS[parts.path])
            return
        if parts.path == "/tenant/v1/review-results":
            self.respond(self.review_feed_responses.pop(0))
            return
        if parts.path == f"/tenant/v1/review-requests/{ITEM_ID}/result":
            self.respond({
                "resultId": "00000000-0000-4000-8000-000000000099",
                "requestId": ITEM_ID,
                "subject": {
                    "source": "source-one",
                    "type": "case",
                    "id": "case-one",
                    "version": "1",
                    "digest": f"sha256:{'a' * 64}",
                },
                "policy": {
                    "id": "registry-correction",
                    "version": "1",
                    "digest": f"sha256:{'b' * 64}",
                },
                "submissionDigest": f"sha256:{'c' * 64}",
                "status": "changes-requested",
                "outcome": "needs-correction",
                "result": ["not", "an", "object"],
                "completedAt": "2026-09-19T00:00:00Z",
                "availableUntil": "2026-10-19T00:00:00Z",
            })
            return
        if parts.path == f"/tenant/v1/review-tasks/{ITEM_ID}":
            self.respond({
                "taskId": OTHER_ITEM_ID,
                "requestId": ITEM_ID,
                "stageIndex": 0,
                "stageId": "review",
                "queue": "review",
                "revision": 1,
                "eligibleProfiles": ["staff"],
                "state": "open",
            })
            return
        if parts.path == "/tenant/v1/review-tasks/own-decisions":
            self.respond({
                "items": [{
                    "taskId": ITEM_ID, "requestId": OTHER_ITEM_ID,
                    "queue": "reviews", "requesterReference": "BATCH-0042", "title": "Review batch",
                    "decisionReceipt": {
                        "policy": {"id": "registry-correction", "version": "1", "digest": POLICY_DIGEST},
                        "decision": "answer", "outcome": "confirm", "outcomeLabel": "Confirm",
                        "decidedAt": "2026-10-10T01:00:00Z",
                    },
                }], "status": "complete",
            })
            return
        if (
            parts.path == "/tenant/v1/review-tasks/supervision"
            and query.get("state") == ["decided"]
            and "cursor" not in query
        ):
            self.respond({"items": [], "status": "budget-exhausted", "nextCursor": SUPERVISORY_CURSOR})
            return
        if (
            parts.path == "/tenant/v1/review-tasks/supervision"
            and query.get("queue") == ["reviews"]
            and query.get("requestId") in ([OTHER_ITEM_ID], [ITEM_ID])
            and query.get("cursor") == [SUPERVISORY_CURSOR]
            and query.get("limit") == ["10"]
        ):
            self.respond({
                "items": [{
                    "taskId": ITEM_ID,
                    "requestId": OTHER_ITEM_ID,
                    "queue": "reviews",
                    "revision": 3,
                    "state": "decided",
                    "accountabilityEventId": CLOCK_OCCURRENCE_ID,
                }],
                "status": "complete",
            })
            return
        if parts.path == f"/tenant/v1/review-tasks/{ITEM_ID}/context":
            self.respond({
                "taskId": ITEM_ID,
                "requestId": "10000000-0000-4000-8000-000000000001",
                "subject": {
                    "source": "professional-licences",
                    "type": "change-request",
                    "id": "correction-42",
                    "version": "1",
                    "digest": f"sha256:{'a' * 64}",
                },
                "asks": [{**ask, "taskId": ITEM_ID} for ask in DIRECT_RESPONSES["asks"]],
                "requesterReference": "correction-42",
                "title": "Review licence correction",
                "policy": {
                    "id": "registry-correction",
                    "version": "1",
                    "digest": POLICY_DIGEST,
                },
                "policyClosure": {
                    "identity": {
                        "id": "registry-correction",
                        "version": "1",
                        "digest": POLICY_DIGEST,
                    },
                    "purpose": "approval",
                    "contextStrategy": "source",
                    "stages": [{
                        "id": "review", "queue": "review",
                        "decidingProfiles": ["staff"], "requiredApprovals": 1,
                        "excludeInitiator": False,
                        "excludePreviousStageReviewers": False,
                    }],
                    "retention": {"terminalRetentionDays": 30, "accountabilityRetentionDays": 30},
                    "displaySchema": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {},
                    },
                    "outcomes": [{
                        "id": "approved", "label": "Approve",
                        "settlement": "approved", "reasonRequired": False,
                        "publicReason": "optional",
                    }],
                },
                "context": {
                    "strategy": "source",
                    "reference": "correction-42",
                    "bindingStatus": "current",
                    "projection": {
                        "binding": {
                            "sourceRevision": "revision-42",
                            "version": "1",
                            "generation": "generation-42",
                            "integrity": f"sha256:{'a' * 64}",
                        },
                        "displayReference": "Correction 42",
                        "display": {},
                    },
                },
            })
            return
        if parts.path == "/tenant/v1/directory/holidays/statutory/revisions/7":
            self.respond({
                "holidaySet": "statutory",
                "revision": 7,
                "dates": ["2026-09-11"],
            })
        elif parts.path == f"/tenant/v1/review-requests/{ITEM_ID}/history":
            # Review history pages bind a present cursor to the final
            # returned event, so the fixture serves the entry it names.
            self.respond({
                "items": [{
                    "eventId": EXPIRED_CURSOR,
                    "requestId": ITEM_ID,
                    "kind": "note",
                    "detail": {},
                    "occurredAt": "2026-09-20T00:00:00Z",
                }],
                "nextCursor": EXPIRED_CURSOR,
            })
        elif parts.path == f"/tenant/v1/review-requests/{ITEM_ID}/clocks":
            self.respond([])
        elif parts.path == "/tenant/v1/directory/targets":
            self.respond({
                "items": [{
                    "issuer": "https://id.example",
                    "subject": "cover-officer",
                    "displayName": "Cover Officer",
                }],
                "nextCursor": "target-next",
                "status": "complete",
            })
        elif parts.path == "/tenant/v1/review-tasks":
            self.respond({"items": [], "nextCursor": None, "status": "complete"})
        elif parts.path == "/tenant/v1/directory/absences":
            self.respond({
                "directoryRevision": 12,
                "items": [],
                "nextCursor": "absence-next",
            })
        elif parts.path == "/tenant/v1/casework" and query.get("accessProfile") == ["future"]:
            problem = DIRECT_RESPONSES["problem"]
            self.respond(
                problem, status=problem["status"], media_type="application/problem+json",
                traceparent=f"00-{problem['traceId']}-00f067aa0ba902b7-01",
            )
        else:
            self.respond(DIRECT_RESPONSES["description"])

    def respond_raw_fixture(self) -> bool:
        if self.problem_response is None:
            return False
        fixture = self.problem_response
        body = fixture["body"].encode("utf-8")
        self.send_response(fixture["status"])
        self.send_header("content-type", "application/json" if fixture["status"] == 200 else "application/problem+json")
        self.send_header("traceparent", "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01")
        self.send_header("content-length", str(len(body)))
        for name, value in fixture["headers"].items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)
        return True

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("content-length", "0"))
        body = json.loads(self.rfile.read(length))
        if self.respond_raw_fixture():
            return
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        self.observations.append({
            "path": self.path,
            "route": parts.path,
            "access_profile": query.get("accessProfile", [""])[0] if "accessProfile" in query else "",
            "has_access_profile": "accessProfile" in query,
            "authorization": self.headers.get("authorization", ""),
            "profile": self.headers.get("registry-casework-profile", ""),
            "review_profile": self.headers.get("registry-review-profile", ""),
            "source_profile": self.headers.get("registry-source-profile", ""),
            "idempotency_key": self.headers.get("idempotency-key", ""),
            "body": json.dumps(body, sort_keys=True),
        })
        if self.headers.get("idempotency-key") == "expired-create-key":
            self.respond_problem(
                "idempotency.expired",
                "Idempotency window expired",
                "The stored response for this idempotency key has expired. Reconcile the original operation before choosing a new key.",
            )
            return
        if self.headers.get("idempotency-key") == "undeclared-outcome-key":
            self.respond_outcome_refusal()
            return
        if self.headers.get("idempotency-key") == "unknown-member-key":
            self.respond_unknown_member()
            return
        if parts.path == "/tenant/v1/directory/holidays":
            self.respond(body["document"], status=201)
            return
        if parts.path == "/tenant/v1/directory/clocks/recompute/preview":
            self.respond({
                "previewId": PREVIEW_ID,
                "clockId": body["clockId"],
                "holidaySet": body["holidaySet"],
                "holidayRevision": body["holidayRevision"],
                "expiresAt": "2026-09-10T01:00:00Z",
                "changes": [{
                    "clockOccurrenceId": CLOCK_OCCURRENCE_ID,
                    "itemId": ITEM_ID,
                    "expectedCalculationGeneration": 1,
                    "oldDueAt": "2026-09-14T00:00:00Z",
                    "proposedDueAt": "2026-09-15T00:00:00Z",
                }],
            })
            return
        if parts.path == "/tenant/v1/directory/clocks/recompute/apply":
            self.respond({
                "previewId": body["previewId"],
                "appliedOccurrences": [CLOCK_OCCURRENCE_ID],
            })
            return
        if parts.path == "/tenant/v1/directory/caseload/preview":
            self.respond({"items": [], "status": "complete"})
            return
        if parts.path == f"/tenant/v1/review-requests/{ITEM_ID}/notes":
            self.respond({
                "eventId": EXPIRED_CURSOR,
                "requestId": ITEM_ID,
                "kind": "note",
                "detail": body,
                "occurredAt": "2026-09-20T00:00:00Z",
            })
            return
        self.respond({}, status=201)

    def do_PUT(self) -> None:  # noqa: N802
        length = int(self.headers.get("content-length", "0"))
        body = json.loads(self.rfile.read(length))
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        self.observations.append({
            "path": self.path,
            "route": parts.path,
            "access_profile": query.get("accessProfile", [""])[0] if "accessProfile" in query else "",
            "has_access_profile": "accessProfile" in query,
            "authorization": self.headers.get("authorization", ""),
            "profile": self.headers.get("registry-casework-profile", ""),
            "review_profile": self.headers.get("registry-review-profile", ""),
            "source_profile": self.headers.get("registry-source-profile", ""),
            "if_match": self.headers.get("if-match", ""),
            "idempotency_key": self.headers.get("idempotency-key", ""),
            "body": json.dumps(body, sort_keys=True),
        })
        self.respond({
            "revision": 4,
            "teams": [{
                "id": "intake",
                "members": body["staff"],
                "supervisors": body["supervisors"],
                "servedQueues": body["servedQueues"],
                "revision": 4,
            }],
        })

    def respond(
        self,
        value: object,
        status: int = 200,
        media_type: str = "application/json",
        traceparent: str = TRACEPARENT,
    ) -> None:
        value = normalized_fixture(value)
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("content-type", media_type)
        self.send_header("cache-control", "no-store")
        self.send_header("traceparent", traceparent)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def respond_problem(self, code: str, title: str, detail: str) -> None:
        self.respond({
            "type": (
                "https://id.registrystack.org/problems/registry-casework/"
                + code.replace(".", "/")
            ),
            "title": title,
            "status": 410,
            "detail": detail,
            "code": code,
            "traceId": TRACE_ID,
        }, status=410, media_type="application/problem+json")

    def respond_outcome_refusal(self) -> None:
        body = json.dumps({
            "type": "https://id.registrystack.org/problems/registry-casework/request/invalid",
            "title": "Invalid request",
            "status": 400,
            "detail": "The Casework request is invalid.",
            "code": "request.invalid",
            "traceId": TRACE_ID,
        }).encode()
        self.send_response(400)
        self.send_header("content-type", "application/problem+json")
        self.send_header("cache-control", "no-store")
        self.send_header("traceparent", TRACEPARENT)
        self.send_header("registry-casework-validation-path", "$.outcome")
        self.send_header("registry-casework-validation-reason", "outcome-not-declared")
        self.send_header("registry-casework-validation-allowed", "approved,approved-with-note")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def respond_unknown_member(self) -> None:
        body = json.dumps({
            "type": "https://id.registrystack.org/problems/registry-casework/request/unprocessable",
            "title": "Request could not be processed",
            "status": 422,
            "detail": "The request body does not match the Casework contract.",
            "code": "request.unprocessable",
            "traceId": TRACE_ID,
        }).encode()
        self.send_response(422)
        self.send_header("content-type", "application/problem+json")
        self.send_header("cache-control", "no-store")
        self.send_header("traceparent", TRACEPARENT)
        self.send_header("registry-casework-validation-path", "$.decision.note")
        self.send_header("registry-casework-validation-reason", "schema-mismatch")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


class NativeRequestTests(unittest.TestCase):
    def setUp(self) -> None:
        _Handler.observations = []
        _Handler.review_feed_responses = []
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        port = self.server.server_address[1]
        self.client = CaseworkClient(f"http://127.0.0.1:{port}/tenant")

    def tearDown(self) -> None:
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()

    def test_separate_human_source_credential_is_explicit_and_not_retained(self) -> None:
        self.assertEqual(self.client.human_source_credential_contract(),
                         "registry.casework.human-source-credential.v1")
        credential = {"source_profile": "source-reader", "token": "source-call-canary"}
        self.client.review_tasks("casework-call-canary", "staff", source_credential=credential)
        self.client.review_tasks("casework-call-canary", "staff")
        first, second = _Handler.observations
        self.assertEqual(first["authorization"], "Bearer casework-call-canary")
        self.assertEqual(first["source_authorization"], "Bearer source-call-canary")
        self.assertEqual(first["source_profile"], "source-reader")
        self.assertEqual(second["source_authorization"], "")
        self.assertEqual(second["source_profile"], "")
        for value, profile in [(credential, "conflicting-profile"),
                               ({**credential, "unknown": "refuse"}, None),
                               ({"source_profile": "source-reader"}, None)]:
            with self.subTest(value=value.keys(), profile=profile):
                with self.assertRaises(CaseworkClientError):
                    self.client.review_tasks("casework-call-canary", "staff",
                                             source_profile=profile, source_credential=value)
        self.assertEqual(len(_Handler.observations), 2)

    def test_description_ignores_additive_response_members(self) -> None:
        description = self.client.description("staff-token", "staff")
        self.assertEqual(description["value"]["projectId"], "fixture")
        self.assertNotIn("futureMember", description["value"])
        self.assertEqual(
            description["value"]["reviewPolicies"][0]["stages"][0]["asks"],
            {"answerWithin": {"hours": 1}, "pauseClocks": True},
        )
        self.assertEqual(_Handler.observations[0]["access_profile"], "staff")
        self.assertEqual(_Handler.observations[0]["profile"], "")
        self.assertEqual(_Handler.observations[0]["review_profile"], "")

    def test_ask_responses_require_their_contract_shapes(self) -> None:
        fixtures = json.loads((
            Path(__file__).resolve().parents[3]
            / "registry-casework-client/tests/fixtures/ask-response-shapes.json"
        ).read_text(encoding="utf-8"))
        self.addCleanup(setattr, _Handler, "problem_response", None)
        task = "00000000-0000-0000-0000-000000000001"
        for fixture in fixtures:
            _Handler.problem_response = fixture
            route = fixture["route"]
            with self.subTest(fixture=fixture["name"]):
                call = {
                    "policy": lambda: self.client.review_policy("fixture-token", "staff", "review"),
                    "policies": lambda: self.client.review_policies("fixture-token", "staff"),
                    "description": lambda: self.client.description("fixture-token", "staff"),
                    "context": lambda: self.client.review_task_context("fixture-token", "staff", task),
                    "ask": lambda: self.client.ask_applicant(
                        "fixture-token", "staff", task, 2, "ask-1",
                        {"text": "Send the signed form.", "wants": [{"kind": "answer"}]},
                    ),
                }[route]
                if fixture["accepted"]:
                    call()
                    continue
                with self.assertRaises(CaseworkClientError) as raised:
                    call()
                error = raised.exception
                self.assertEqual(error.status, fixture["status"])
                if fixture["status"] == 400:
                    self.assertEqual(error.kind, "problem")
                    self.assertEqual(error.validation["path"], "$.remote-path-canary")
                    self.assertEqual(error.validation["allowed"], ["remote-value-canary"])
                    self.assertNotIn("remote-path-canary", repr(error))
                    self.assertNotIn("remote-value-canary", repr(error))
                else:
                    self.assertEqual(error.kind, "protocol")
                    self.assertEqual(error.protocol_failure, "body")
                    if route == "ask":
                        self.assertTrue(error.outcome_unknown)

    def test_direct_and_review_problem_boundaries_share_raw_http_fixtures(self) -> None:
        self.addCleanup(setattr, _Handler, "problem_response", None)
        for fixture in PROBLEM_RESPONSES:
            _Handler.problem_response = fixture
            for route, call in (
                ("direct", self.client.description),
                ("delegated", self.client.review_results),
            ):
                with self.subTest(fixture=fixture["name"], route=route):
                    with self.assertRaises(CaseworkClientError) as raised:
                        call("fixture-token", "requester")
                    error = raised.exception
                    self.assertEqual(error.kind, "problem" if fixture[route] else "protocol")
                    self.assertEqual(error.status, fixture["status"])
                    diagnostic = f"{error!s} {error!r}"
                    self.assertNotIn("Synthetic future", diagnostic)
                    if fixture[route]:
                        body = json.loads(fixture["body"])
                        self.assertEqual(error.code, body["code"])
                        self.assertEqual(error.problem_type, body["type"])
                        self.assertEqual(error.trace_id, body["traceId"])
                        self.assertEqual(error.outcome_unknown, fixture["status"] >= 500)
                        self.assertIsNone(error.validation)
                        if body["code"] != "request.invalid":
                            self.assertIsNone(error.detail)
                            self.assertNotIn(body["code"], diagnostic)
                            self.assertNotIn(body["type"], diagnostic)

    def test_description_preserves_unknown_problem_identifiers(self) -> None:
        with self.assertRaises(CaseworkClientError) as raised:
            self.client.description("staff-token", "future")
        error = raised.exception
        problem = DIRECT_RESPONSES["problem"]
        self.assertEqual(error.kind, "problem")
        self.assertEqual(error.problem_type, problem["type"])
        self.assertEqual(error.code, problem["code"])
        self.assertEqual(error.status, problem["status"])
        self.assertEqual(error.trace_id, problem["traceId"])
        self.assertIsNone(error.detail)
        self.assertIsNone(error.validation)
        self.assertFalse(error.outcome_unknown)
        self.assertEqual(str(error), "Registry Casework refused the request")

    def test_omitted_profile_sends_no_access_profile_query_or_header(self) -> None:
        description = self.client.description("staff-token")
        self.assertEqual(description["value"]["projectId"], "fixture")
        observation = _Handler.observations[0]
        self.assertEqual(observation["path"], "/tenant/v1/casework")
        self.assertFalse(observation["has_access_profile"])
        self.assertEqual(observation["profile"], "")
        self.assertEqual(observation["review_profile"], "")

        absences = self.client.absences("staff-token", None, "source-one", {"limit": 10})
        self.assertEqual(absences["value"]["directoryRevision"], 12)
        second = _Handler.observations[1]
        self.assertEqual(parse_qs(urlsplit(second["path"]).query), {"limit": ["10"]})
        self.assertFalse(second["has_access_profile"])
        self.assertEqual(second["profile"], "")
        self.assertEqual(second["review_profile"], "")

    def test_review_result_feed_preserves_distinct_ids_and_refuses_nil_correlations(self) -> None:
        entry = {
            "eventId": CLOCK_OCCURRENCE_ID,
            "requestId": ITEM_ID,
            "resultId": OTHER_ITEM_ID,
            "completedAt": "2026-09-19T00:00:00Z",
        }
        _Handler.review_feed_responses = [
            {"items": [entry], "nextCursor": CLOCK_OCCURRENCE_ID},
            *({
                "items": [{**entry, field: "00000000-0000-0000-0000-000000000000"}],
                "nextCursor": CLOCK_OCCURRENCE_ID,
            } for field in ("requestId", "resultId")),
        ]
        query = {"cursor": CLOCK_OCCURRENCE_ID, "limit": 1}

        page = self.client.review_results("requester-token", "requester", query)
        self.assertEqual(page["value"]["items"], [entry])
        self.assertEqual(page["value"]["nextCursor"], CLOCK_OCCURRENCE_ID)
        for field in ("requestId", "resultId"):
            with self.subTest(field=field):
                with self.assertRaises(CaseworkClientError) as raised:
                    self.client.review_results("requester-token", "requester", query)
                self.assertEqual(raised.exception.kind, "protocol")
                self.assertEqual(raised.exception.protocol_failure, "body")
                self.assertEqual(raised.exception.status, 200)
                self.assertEqual(raised.exception.trace_id, TRACE_ID)
                self.assertNotIn("requester-token", str(raised.exception))
                self.assertNotIn("00000000-", str(raised.exception))
        self.assertEqual(len(_Handler.observations), 3)
        self.assertEqual(_Handler.review_feed_responses, [])
        for observation in _Handler.observations:
            self.assertEqual(observation["route"], "/tenant/v1/review-results")
            self.assertEqual(
                parse_qs(urlsplit(observation["path"]).query),
                {
                    "cursor": [CLOCK_OCCURRENCE_ID],
                    "limit": ["1"],
                    "accessProfile": ["requester"],
                },
            )
            self.assertEqual(observation["review_profile"], "")
            self.assertEqual(observation["profile"], "")


    def test_review_task_context_uses_exact_route_and_source_profile(self) -> None:
        context = self.client.review_task_context(
            "staff-token", "staff", ITEM_ID, "source-one"
        )

        self.assertEqual(
            context["value"]["context"]["projection"]["displayReference"],
            "Correction 42",
        )
        self.assertEqual(context["value"]["title"], "Review licence correction")
        ask = context["value"]["asks"][0]
        self.assertEqual(ask["wants"], [{"kind": "answer"}, {"kind": "document"}])
        self.assertEqual(ask["answer"]["text"], "Synthetic answer")
        self.assertNotIn("futureAnswerMember", ask["answer"])
        document = ask["answer"]["documents"][0]
        self.assertEqual(document["id"], "document-1")
        self.assertEqual(document["byteSize"], 42)
        self.assertNotIn("futureDocumentMember", document)
        self.assertEqual(document["download"], {
            "method": "GET", "operation": "read-document", "accessProfile": "reviewer",
            "path": "/documents/document-1",
        })
        observation = _Handler.observations[0]
        self.assertEqual(
            observation["route"], f"/tenant/v1/review-tasks/{ITEM_ID}/context"
        )
        self.assertEqual(observation["access_profile"], "staff")
        self.assertEqual(observation["authorization"], "Bearer staff-token")
        self.assertEqual(observation["profile"], "")
        self.assertEqual(observation["review_profile"], "")
        self.assertEqual(observation["source_profile"], "source-one")

    def test_operator_reads_preserve_filters_and_exclude_source_authority(self) -> None:
        auth = ("fixture", "operator")
        page = self.client.operator_review_requests(*auth, {"state": "closed", "limit": 1})
        self.assertEqual(page["value"], {"items": [REVIEW], "nextCursor": ITEM_ID})
        self.assertEqual(self.client.operator_review_request(*auth, ITEM_ID)["value"], REVIEW)
        query = {"state": "retrying", "requestId": ITEM_ID, "minAgeSeconds": 300}
        page = self.client.completion_deliveries(*auth, query)
        self.assertEqual(page["value"], {"items": [DELIVERY]})
        self.assertEqual(self.client.completion_delivery(*auth, OTHER_ITEM_ID)["value"], DELIVERY)
        for bad in ({"state": "closed"}, {"minAgeSeconds": 2**32}, {"limit": 101}, {"requestId": "bad"}):
            with self.assertRaises(CaseworkClientError) as raised:
                self.client.completion_deliveries(*auth, bad)
            self.assertEqual(raised.exception.kind, "invalid-request")
        self.assertEqual(len(_Handler.observations), 4)
        self.assertEqual(parse_qs(urlsplit(_Handler.observations[2]["path"]).query), {
            "requestId": [ITEM_ID], "minAgeSeconds": ["300"],
            "state": ["retrying"], "accessProfile": ["operator"],
        })
        for call in _Handler.observations:
            self.assertEqual(call["access_profile"], "operator")
            self.assertEqual(call["source_profile"], "")
            self.assertEqual(call["source_authorization"], "")

    def test_supervisory_review_tasks_use_exact_route_and_bounded_row(self) -> None:
        page = self.client.supervisory_review_tasks(
            "supervisor-token",
            "supervisor",
            {"queue": "reviews", "requestId": OTHER_ITEM_ID, "cursor": SUPERVISORY_CURSOR, "limit": 10},
            "source-one",
        )

        self.assertEqual(
            page["value"]["items"][0]["accountabilityEventId"],
            CLOCK_OCCURRENCE_ID,
        )
        observation = _Handler.observations[0]
        self.assertEqual(observation["route"], "/tenant/v1/review-tasks/supervision")
        self.assertEqual(
            parse_qs(urlsplit(observation["path"]).query),
            {
                "queue": ["reviews"],
                "requestId": [OTHER_ITEM_ID],
                "cursor": [SUPERVISORY_CURSOR],
                "limit": ["10"],
                "accessProfile": ["supervisor"],
            },
        )
        self.assertEqual(observation["profile"], "")
        self.assertEqual(observation["review_profile"], "")
        self.assertEqual(observation["source_profile"], "source-one")

    def test_own_decisions_preserve_reference_and_pinned_receipt(self) -> None:
        page = self.client.own_review_decisions(
            "staff-token", "staff", {"queue": "reviews", "cursor": SUPERVISORY_CURSOR, "limit": 10}, "source-one",
        )
        row = page["value"]["items"][0]
        self.assertEqual(set(row), {"taskId", "requestId", "queue", "requesterReference", "decisionReceipt", "title"})
        self.assertEqual(row["requesterReference"], "BATCH-0042")
        self.assertEqual(row["decisionReceipt"]["outcome"], "confirm")
        self.assertEqual(row["decisionReceipt"]["outcomeLabel"], "Confirm")
        observation = _Handler.observations[0]
        self.assertEqual(observation["route"], "/tenant/v1/review-tasks/own-decisions")
        self.assertEqual(
            parse_qs(urlsplit(observation["path"]).query),
            {
                "queue": ["reviews"],
                "cursor": [SUPERVISORY_CURSOR],
                "limit": ["10"],
                "accessProfile": ["staff"],
            },
        )
        self.assertEqual(observation["profile"], "")
        self.assertEqual(observation["review_profile"], "")
        self.assertEqual(observation["source_profile"], "source-one")
        with self.assertRaises(CaseworkClientError) as raised:
            self.client.own_review_decisions("staff-token", "staff", {"queue": "another"})
        self.assertEqual(raised.exception.kind, "protocol")
        self.assertEqual(raised.exception.protocol_failure, "body")

    def test_supervision_preserves_state_across_an_empty_partial_page(self) -> None:
        query = {"queue": "reviews", "requestId": OTHER_ITEM_ID, "state": "decided", "limit": 10}
        first = self.client.supervisory_review_tasks("supervisor-token", "supervisor", query, "source-one")
        self.assertEqual(first["value"], {
            "items": [], "status": "budget-exhausted", "nextCursor": SUPERVISORY_CURSOR,
        })
        continued = self.client.supervisory_review_tasks(
            "supervisor-token", "supervisor", {**query, "cursor": first["value"]["nextCursor"]}, "source-one",
        )
        self.assertEqual(continued["value"]["items"][0]["state"], "decided")
        self.assertEqual(len(_Handler.observations), 2)
        expected = {
            "queue": ["reviews"], "requestId": [OTHER_ITEM_ID], "state": ["decided"],
            "limit": ["10"], "accessProfile": ["supervisor"],
        }
        for observation, params in zip(
            _Handler.observations, (expected, {**expected, "cursor": [SUPERVISORY_CURSOR]}), strict=True
        ):
            self.assertEqual(observation["route"], "/tenant/v1/review-tasks/supervision")
            self.assertEqual(parse_qs(urlsplit(observation["path"]).query), params)
            self.assertEqual(observation["source_profile"], "source-one")

    def test_supervision_rejects_reviewer_ownership_as_state_before_http(self) -> None:
        with self.assertRaises(CaseworkClientError) as raised:
            self.client.supervisory_review_tasks("supervisor-token", "supervisor", {"state": "unclaimed"})
        self.assertEqual(raised.exception.kind, "invalid-request")
        self.assertEqual(_Handler.observations, [])

    def test_supervisory_review_tasks_refuse_rows_for_another_request(self) -> None:
        with self.assertRaises(CaseworkClientError) as raised:
            self.client.supervisory_review_tasks(
                "supervisor-token", "supervisor",
                {"queue": "reviews", "requestId": ITEM_ID,
                 "cursor": SUPERVISORY_CURSOR, "limit": 10},
                "source-one",
            )
        self.assertEqual(raised.exception.kind, "protocol")
        self.assertEqual(raised.exception.protocol_failure, "body")

    def test_review_optional_arguments_may_be_omitted(self) -> None:
        calls = (
            lambda: self.client.review_results("", "requester"),
            lambda: self.client.review_tasks("", "staff"),
            lambda: self.client.supervisory_review_tasks("", "supervisor"),
            lambda: self.client.own_review_decisions("", "staff"),
            lambda: self.client.review_task("", "staff", ITEM_ID),
            lambda: self.client.review_task_context("", "staff", ITEM_ID),
            lambda: self.client.claim_review_task("", "staff", ITEM_ID, 1, "claim-key"),
            lambda: self.client.assign_review_task(
                "", "staff", ITEM_ID, 1, "assign-key", {"assignee": "officer"}
            ),
            lambda: self.client.delegate_review_task(
                "", "staff", ITEM_ID, 1, "delegate-key", {"templateId": "delegate"}
            ),
            lambda: self.client.review_task_draft("", "staff", ITEM_ID),
            lambda: self.client.save_review_task_draft(
                "", "staff", ITEM_ID, 1, "draft-key", {"body": {}}
            ),
            lambda: self.client.delete_review_task_draft(
                "", "staff", ITEM_ID, 1, "delete-key"
            ),
            lambda: self.client.decide_review_task(
                "", "staff", ITEM_ID, 1, "decision-key",
                {"decision": {"type": "approve", "outcome": "approved"}},
            ),
            lambda: self.client.ask_applicant(
                "", "staff", ITEM_ID, 1, "ask-key",
                {"text": "Send the form.", "wants": [{"kind": "answer"}]},
            ),
            lambda: self.client.review_history("", "staff", ITEM_ID),
            lambda: self.client.add_review_note(
                "", "staff", ITEM_ID, "note-key", {"audience": "requester", "note": "Note"}
            ),
            lambda: self.client.review_clocks("", "staff", ITEM_ID),
        )

        for call in calls:
            with self.subTest(call=call):
                with self.assertRaises(CaseworkClientError) as error:
                    call()
                self.assertEqual(error.exception.kind, "invalid-request")
        self.assertEqual(_Handler.observations, [])

    def test_an_undeclared_outcome_refusal_names_the_declared_outcomes(self) -> None:
        with self.assertRaises(CaseworkClientError) as error:
            self.client.decide_review_task(
                "secret", "staff", ITEM_ID, 1, "undeclared-outcome-key",
                {"decision": {"type": "approve", "outcome": "accepted"}},
            )
        self.assertEqual(error.exception.code, "request.invalid")
        self.assertEqual(error.exception.validation, {
            "path": "$.outcome",
            "reason": "outcome-not-declared",
            "allowed": ["approved", "approved-with-note"],
        })

    def test_a_member_the_service_does_not_know_is_named(self) -> None:
        with self.assertRaises(CaseworkClientError) as error:
            self.client.decide_review_task(
                "secret", "staff", ITEM_ID, 1, "unknown-member-key",
                {"decision": {"type": "approve", "outcome": "approved"}},
            )
        self.assertEqual(error.exception.code, "request.unprocessable")
        self.assertEqual(error.exception.validation, {
            "path": "$.decision.note",
            "reason": "schema-mismatch",
            "allowed": [],
        })

    def test_review_responses_enforce_object_results_and_exact_tasks(self) -> None:
        accepted = {
            "requestId": ITEM_ID,
            "subject": {
                "source": "source-one",
                "type": "case",
                "id": "case-one",
                "version": "1",
                "digest": f"sha256:{'a' * 64}",
            },
            "policy": {
                "id": "registry-correction",
                "version": "1",
                "digest": f"sha256:{'b' * 64}",
            },
            "submissionDigest": f"sha256:{'c' * 64}",
        }

        with self.assertRaises(CaseworkClientError) as result_error:
            self.client.review_result("requester-token", "requester", accepted)
        self.assertEqual(result_error.exception.kind, "protocol")
        self.assertEqual(result_error.exception.protocol_failure, "body")

        with self.assertRaises(CaseworkClientError) as task_error:
            self.client.review_task("staff-token", "staff", ITEM_ID, None)
        self.assertEqual(task_error.exception.kind, "protocol")
        self.assertEqual(task_error.exception.protocol_failure, "body")

    def test_review_create_refuses_non_object_and_unsafe_constraints_before_http(self) -> None:
        digest = f"sha256:{'a' * 64}"
        request = {
            "policy": {"id":"decision", "version":"1", "digest": f"sha256:{'a' * 64}"},
            "subject": {
                "source": "standalone",
                "type": "batch",
                "id": "batch-1",
                "version": "1",
                "digest": digest,
            },
            "requesterReference": "batch-1",
            "context": {"mode": "submitted", "snapshot": {"count": 1}},
            "resultConstraints": [],
        }
        with self.assertRaises(CaseworkClientError) as shape_error:
            self.client.create_or_recover_review_request(
                "requester-token", "requester", "review-array", request, digest
            )
        self.assertEqual(shape_error.exception.kind, "invalid-request")

        request["resultConstraints"] = {"maximum": 9_007_199_254_740_992}
        with self.assertRaises(CaseworkClientError) as range_error:
            self.client.create_or_recover_review_request(
                "requester-token", "requester", "review-unsafe", request, digest
            )
        self.assertEqual(range_error.exception.kind, "invalid-request")
        self.assertEqual(_Handler.observations, [])

    def test_expiry_is_typed_and_never_retried(self) -> None:
        with self.assertRaises(CaseworkClientError) as cursor_error:
            self.client.review_results(
                "requester-token", "requester", {"cursor": EXPIRED_CURSOR}
            )
        self.assertEqual(cursor_error.exception.kind, "problem")
        self.assertEqual(cursor_error.exception.code, "cursor.expired")
        self.assertEqual(cursor_error.exception.status, 410)
        self.assertEqual(cursor_error.exception.trace_id, TRACE_ID)

        accepted = {
            "requestId": ITEM_ID,
            "subject": {
                "source": "source-one",
                "type": "case",
                "id": "case-one",
                "version": "1",
                "digest": f"sha256:{'a' * 64}",
            },
            "policy": {
                "id": "registry-correction",
                "version": "1",
                "digest": f"sha256:{'b' * 64}",
            },
            "submissionDigest": f"sha256:{'c' * 64}",
        }
        with self.assertRaises(CaseworkClientError) as key_error:
            self.client.cancel_review_request(
                "requester-token",
                "requester",
                accepted,
                "expired-create-key",
                {
                    "subject": accepted["subject"],
                    "reason": "No longer needed",
                },
            )
        self.assertEqual(key_error.exception.kind, "problem")
        self.assertEqual(key_error.exception.code, "idempotency.expired")
        self.assertEqual(key_error.exception.status, 410)
        self.assertEqual(len(_Handler.observations), 2)

    def test_review_history_notes_and_clocks_preserve_authority(self) -> None:
        review_page = self.client.review_history(
            "staff-token",
            "staff",
            ITEM_ID,
            {"limit": 25},
            "source-one",
        )
        self.assertEqual(review_page["value"]["nextCursor"], EXPIRED_CURSOR)
        self.assertEqual(
            _Handler.observations[0]["route"],
            f"/tenant/v1/review-requests/{ITEM_ID}/history",
        )
        self.assertEqual(
            parse_qs(urlsplit(_Handler.observations[0]["path"]).query),
            {"limit": ["25"], "accessProfile": ["staff"]},
        )
        self.assertEqual(_Handler.observations[0]["source_profile"], "source-one")

        note = self.client.add_review_note(
            "staff-token",
            "staff",
            ITEM_ID,
            "note-1",
            {"audience": "reviewers", "note": "Review note"},
            "source-one",
        )
        self.assertEqual(note["value"]["kind"], "note")
        self.assertEqual(
            _Handler.observations[1]["route"],
            f"/tenant/v1/review-requests/{ITEM_ID}/notes",
        )
        self.assertEqual(_Handler.observations[1]["access_profile"], "staff")
        self.assertEqual(_Handler.observations[1]["source_profile"], "source-one")
        self.assertEqual(_Handler.observations[1]["idempotency_key"], "note-1")

        clocks = self.client.review_clocks(
            "staff-token",
            "staff",
            ITEM_ID,
            "source-one",
        )
        self.assertEqual(clocks["value"], [])
        self.assertEqual(
            _Handler.observations[2]["route"],
            f"/tenant/v1/review-requests/{ITEM_ID}/clocks",
        )
        self.assertEqual(_Handler.observations[2]["access_profile"], "staff")
        self.assertEqual(_Handler.observations[2]["source_profile"], "source-one")




    def test_directory_targets_preserve_exact_query_without_source_authority(self) -> None:
        page = self.client.directory_targets(
            "supervisor-token",
            "supervisor",
            {
                "purpose": "absence-cover",
                "personIssuer": "https://id.example",
                "personSubject": "absent-officer",
                "cursor": "opaque-target-cursor",
                "limit": 25,
            },
        )

        self.assertEqual(page["value"], {
            "items": [{
                "issuer": "https://id.example",
                "subject": "cover-officer",
                "displayName": "Cover Officer",
            }],
            "nextCursor": "target-next",
            "status": "complete",
        })
        observation = _Handler.observations[0]
        self.assertEqual(
            parse_qs(urlsplit(observation["path"]).query),
            {
                "purpose": ["absence-cover"],
                "personIssuer": ["https://id.example"],
                "personSubject": ["absent-officer"],
                "cursor": ["opaque-target-cursor"],
                "limit": ["25"],
                "accessProfile": ["supervisor"],
            },
        )
        self.assertEqual(observation["profile"], "")
        self.assertEqual(observation["review_profile"], "")
        self.assertEqual(observation["source_profile"], "")

    def test_absence_list_carries_pagination_after_source_profile(self) -> None:
        absences = self.client.absences(
            "staff-token",
            "staff",
            "source-one",
            {"cursor": "opaque-absence-cursor", "limit": 1000},
        )

        self.assertEqual(absences["value"], {
            "directoryRevision": 12,
            "items": [],
            "nextCursor": "absence-next",
        })
        observation = _Handler.observations[0]
        self.assertEqual(
            parse_qs(urlsplit(observation["path"]).query),
            {"cursor": ["opaque-absence-cursor"], "limit": ["1000"], "accessProfile": ["staff"]},
        )
        self.assertEqual(observation["source_profile"], "source-one")


    def test_directory_team_update_preserves_admin_precondition_and_key(self) -> None:
        request = {
            "staff": [{"issuer": "issuer", "subject": "staff-one", "displayName": "Staff One"}],
            "supervisors": [{"issuer": "issuer", "subject": "supervisor-one"}],
            "servedQueues": ["intake", "review"],
        }
        updated = self.client.update_directory_team(
            "administrator-token",
            "administrator",
            "intake",
            3,
            "exact-team-update-key",
            request,
        )

        self.assertEqual(updated["value"]["revision"], 4)
        self.assertEqual(updated["value"]["teams"][0]["servedQueues"], ["intake", "review"])
        self.assertEqual(updated["value"]["teams"][0]["members"][0]["displayName"], "Staff One")
        self.assertEqual(len(_Handler.observations), 1)
        observation = _Handler.observations[0]
        self.assertEqual(observation["route"], "/tenant/v1/directory/teams/intake")
        self.assertEqual(observation["access_profile"], "administrator")
        self.assertEqual(observation["authorization"], "Bearer administrator-token")
        self.assertEqual(observation["profile"], "")
        self.assertEqual(observation["review_profile"], "")
        self.assertEqual(observation["source_profile"], "")
        self.assertEqual(observation["if_match"], '"3"')
        self.assertEqual(observation["idempotency_key"], "exact-team-update-key")
        self.assertEqual(json.loads(observation["body"]), request)



def normalized_fixture(value):
    if not isinstance(value, dict) or "policyClosure" not in value:
        return value
    import hashlib
    closure = value["policyClosure"]
    policy = {
        "id": closure["identity"]["id"], "version": closure["identity"]["version"],
        "purpose": closure["purpose"],
        "context": {"mode":"current-source", "provider":"registry", "contract":{"id":"registry-context", "revision":POLICY_DIGEST, "schemaDigest":POLICY_DIGEST}},
        "stages": closure["stages"], "retention": closure["retention"], "displaySchema": closure["displaySchema"],
    }
    if "outcomes" in closure:
        policy["outcomes"] = closure["outcomes"]
    dependencies = {"accessProfiles":[],"queues":[],"teams":[],"clocks":[],"calendars":[],"contextProvider":None,"taskTemplates":[],"trustedProducers":[],"inbox":{"defaultPageSize":25,"maximumCandidateScan":100,"maximumSourceReads":25,"maximumConcurrentSourceReads":4,"pageDeadlineMilliseconds":2000}}
    # Outcome labels are presentation and stay out of the behavioral digest.
    digested = dict(policy)
    if "outcomes" in digested:
        digested["outcomes"] = [{**outcome, "label": ""} for outcome in digested["outcomes"]]
    canonical = json.dumps({"schema":"registry-casework-review-policy/v1","policy":digested,"dependencies":dependencies},sort_keys=True,separators=(",",":"))
    digest = "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()
    value["policy"] = {"id":policy.pop("id"),"version":policy.pop("version"),"digest":digest}
    value["policyClosure"] = {"identity":value["policy"],**policy,"dependencies":dependencies}
    value["context"]["mode"] = "current-source"
    value["context"].pop("strategy",None)
    value["context"]["projection"]["binding"] = value["subject"]
    return value

if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from bootstrap import ensure_built

ensure_built()
from registry_casework_client import CaseworkClient, CaseworkClientError

ITEM = "00000000-0000-4000-8000-000000000001"
GRANT = "00000000-0000-4000-8000-000000000002"
PREVIEW = {"id": "verify-status", "version": "1", "label": "Verify status", "agent": {"issuer": "https://issuer.example", "subject": "agent-one"}, "client": "agent-client", "resource": "urn:evidence", "scopes": ["evidence:invoke"], "evidenceContext": {"requesterTags": ["licensing-authority"], "audience": "urn:licensing:review"}, "purpose": "verify-status", "bounds": {"type": "evidence", "requirement": "status"}, "subjects": {"person_reference": "synthetic-reference"}, "lifetimeSeconds": 900}
VIEW = {"id": GRANT, "templateId": PREVIEW["id"], "templateVersion": "1", **{k: PREVIEW[k] for k in ("agent", "client", "resource", "scopes", "evidenceContext", "purpose", "bounds")}, "expiresAt": 2000000900, "invalidated": False}

class TaskGrantTests(unittest.TestCase):
    def test_bounded_human_approval_and_token_only_machine_requests(self):
        self.assert_task_grant_round_trip(dict(PREVIEW), dict(VIEW))

    def test_deferred_approval_preserves_mode_and_deadline(self):
        self.assert_task_grant_round_trip(
            {**PREVIEW, "authorizationMode": "deferred", "lifetimeSeconds": 604800},
            {**VIEW, "authorizationMode": "deferred", "expiresAt": 2000604800},
        )

    def assert_task_grant_round_trip(self, preview, view):
        requests = []
        advice = (
            "The task grant assertion exceeds the 32768-byte exchange limit. "
            "Choose a template with fewer permissions, scopes or subject fields."
        )
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_GET(self): self.respond()
            def do_POST(self): self.respond()
            def respond(self):
                body = self.rfile.read(int(self.headers.get("content-length", "0")))
                requests.append((self.path, dict(self.headers), body))
                route_path = urlsplit(self.path).path
                if (self.command == "POST" and route_path.endswith("/task-grants")
                        and self.headers.get("idempotency-key") == "oversize-approval"):
                    self.send_response(400)
                    self.send_header("content-type", "application/problem+json")
                    self.send_header("traceparent", "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01")
                    self.send_header("registry-casework-validation-path", "$.assertion")
                    self.send_header("registry-casework-validation-reason", "maximum-bytes-exceeded")
                    self.end_headers()
                    self.wfile.write(json.dumps({
                        "type": "https://id.registrystack.org/problems/registry-casework/request/invalid",
                        "title": "Invalid request", "status": 400, "code": "request.invalid",
                        "detail": advice, "traceId": "0123456789abcdef0123456789abcdef",
                    }).encode())
                    return
                if route_path.endswith("/task-templates"): value = {"taskRevision": 7, "templates": [preview]}
                elif route_path.endswith("/assertion"): value = {"assertion": "synthetic-assertion", "expiresAt": 2000000060, "grantExpiresAt": view["expiresAt"]}
                elif route_path.endswith("/status"): value = {"active": False}
                elif route_path.endswith("/revoke"): value = {"id": GRANT, "invalidated": True}
                else: value = view if self.command == "POST" else {"grants": [view]}
                self.send_response(200); self.send_header("content-type", "application/json"); self.send_header("traceparent", "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"); self.end_headers()
                self.wfile.write(json.dumps(value).encode())
        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            client = CaseworkClient(f"http://127.0.0.1:{server.server_port}/")
            self.assertEqual(client.task_assertion_endpoint(GRANT), f"http://127.0.0.1:{server.server_port}/v1/task-grants/{GRANT}/assertion")
            args = ("human-token", "staff", ITEM)
            self.assertEqual(client.preview_review_task_templates(*args, source_profile="source-reviewer")["value"]["templates"], [preview])
            self.assertEqual(client.list_review_task_grants(*args, source_profile="source-reviewer")["value"]["grants"], [view])
            self.assertEqual(requests[0][0], f"/v1/review-tasks/{ITEM}/task-templates?accessProfile=staff")
            self.assertEqual(requests[1][0], f"/v1/review-tasks/{ITEM}/task-grants?accessProfile=staff")
            approval = {"templateId": "verify-status", "templateVersion": "1"}
            self.assertEqual(client.approve_review_task_grant(*args, 7, "caller-attempt-key", approval, "source-reviewer")["value"], view)
            headers = {k.lower(): v for k, v in requests[2][1].items()}
            self.assertEqual(headers["if-match"], '\"7\"')
            self.assertEqual(headers["idempotency-key"], "caller-attempt-key")
            self.assertEqual(json.loads(requests[2][2]), approval)
            client.revoke_review_task_grant(*args, GRANT)
            self.assertEqual(requests[3][2], b"")
            self.assertEqual(client.task_assertion("bootstrap-token", GRANT)["value"], {"assertion": "synthetic-assertion", "expiresAt": 2000000060, "grantExpiresAt": view["expiresAt"]})
            self.assertEqual(client.task_grant_status("resource-token", GRANT)["value"], {"active": False})
            for path, headers, _ in requests[:3]:
                headers = {k.lower(): v for k, v in headers.items()}
                self.assertEqual(parse_qs(urlsplit(path).query).get("accessProfile"), ["staff"])
                self.assertNotIn("registry-casework-profile", headers)
                self.assertEqual(headers["registry-source-profile"], "source-reviewer")
            for path, headers, _ in requests[4:]:
                headers = {k.lower(): v for k, v in headers.items()}
                self.assertNotIn("accessProfile", parse_qs(urlsplit(path).query))
                self.assertNotIn("registry-casework-profile", headers)
                self.assertNotIn("registry-source-profile", headers)
            self.assertEqual(client.preview_review_task_templates(*args)["value"]["templates"], [preview])
            self.assertNotIn("registry-source-profile", {k.lower():v for k,v in requests[-1][1].items()})
            count = len(requests)
            for read in (client.preview_review_task_templates, client.list_review_task_grants):
                with self.assertRaises(TypeError):
                    read("human-token", "staff", "source-reviewer", ITEM)
            with self.assertRaises(CaseworkClientError): client.approve_review_task_grant(*args, 7, "caller-attempt-key", {**approval, "resource": "urn:other"}, "source-reviewer")
            with self.assertRaises(CaseworkClientError): client.approve_review_task_grant(*args, 7, "caller-attempt-key", {**approval, "authorizationMode": "deferred"}, "source-reviewer")
            with self.assertRaises(CaseworkClientError): client.task_assertion("bootstrap-token", "invalid")
            with self.assertRaises(CaseworkClientError): client.task_assertion_endpoint("invalid")
            self.assertEqual(len(requests), count)
            with self.assertRaises(CaseworkClientError) as oversized:
                client.approve_review_task_grant(*args, 7, "oversize-approval", approval, "source-reviewer")
            error = oversized.exception
            self.assertEqual(error.code, "request.invalid")
            self.assertEqual(str(error), advice)
            self.assertEqual(error.detail, advice)
            self.assertEqual(error.validation, {
                "path": "$.assertion", "reason": "maximum-bytes-exceeded", "allowed": [],
            })
            self.assertIs(error.outcome_unknown, False)
            self.assertEqual(len(requests), count + 1)
            preview["authorizationMode"] = "unbounded"
            with self.assertRaises(CaseworkClientError) as refused:
                client.preview_review_task_templates(*args, source_profile="source-reviewer")
            self.assertEqual(refused.exception.kind, "protocol")
        finally:
            server.shutdown(); thread.join(); server.server_close()

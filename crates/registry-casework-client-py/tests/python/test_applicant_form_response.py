"""Public Casework operations project the shared applicant Form HTTP fixtures."""

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from bootstrap import ensure_built

ensure_built()
from registry_casework_client import CaseworkClient, CaseworkClientError  # noqa: E402

FIXTURE = json.loads(
    (Path(__file__).resolve().parents[3] / "registry-casework-client" / "tests"
     / "fixtures" / "applicant-form-response.json").read_text(encoding="utf-8")
)
TASK_ID = FIXTURE["contextResponse"]["taskId"]
TASK_PATH = f"/v1/review-tasks/{TASK_ID}"
TRACEPARENT = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"


class ApplicantFormResponseTests(unittest.TestCase):
    def test_form_response_survives_ask_and_reviewer_context(self):
        wants = FIXTURE["validWants"]
        observations = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                content = self.rfile.read(int(self.headers["content-length"]))
                observations.append((self.command, self.path, json.loads(content)))
                self.respond(FIXTURE["askResponse"])

            def do_GET(self):
                observations.append((self.command, self.path, None))
                self.respond(FIXTURE["contextResponse"])

            def respond(self, template):
                body = json.dumps(template).replace('"__WANTS__"', wants).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("traceparent", TRACEPARENT)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                return

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                client = CaseworkClient(f"http://127.0.0.1:{server.server_port}/")

                def ask():
                    return client.ask_applicant(
                        "synthetic-token", "staff", TASK_ID, 2, "ask-form", FIXTURE["askRequest"]
                    )

                def read_context():
                    return client.review_task_context("synthetic-token", "staff", TASK_ID)

                asked = ask()["value"]
                reviewer_context = read_context()["value"]
                context_ask, = reviewer_context["asks"]
                self.assertEqual(asked["ask"]["askId"], context_ask["askId"])
                self.assertEqual(asked["task"]["taskId"], context_ask["taskId"])
                self.assertEqual(asked["ask"]["wants"], FIXTURE["askRequest"]["wants"])
                self.assertEqual(context_ask["wants"], FIXTURE["askRequest"]["wants"])
                self.assertEqual(
                    reviewer_context["additionalForms"], FIXTURE["contextResponse"]["additionalForms"]
                )

                self.assertEqual(reviewer_context["messages"], FIXTURE["contextResponse"]["messages"])

                expected = FIXTURE["contextResponse"]["asks"][0]["answer"]
                entry, changed = context_ask["answer"]["formEntries"]
                self.assertEqual(entry["id"], expected["formEntries"][0]["id"])
                self.assertEqual(entry["input"], expected["formEntries"][0]["input"])
                self.assertEqual(changed["id"], expected["formEntries"][1]["id"])
                self.assertIs(changed["contractChanged"], True)
                self.assertNotIn("input", changed)
                document, = context_ask["answer"]["documents"]
                self.assertEqual(document["sha256"], expected["documents"][0]["sha256"])
                expected_download = dict(expected["documents"][0]["download"])
                del expected_download["futureDownloadMember"]
                self.assertEqual(document["download"], expected_download)
                self.assertEqual(observations[:2], [
                    ("POST", f"{TASK_PATH}/asks?accessProfile=staff", FIXTURE["askRequest"]),
                    ("GET", f"{TASK_PATH}/context?accessProfile=staff", None),
                ])

                for name, wants in FIXTURE["invalidWants"].items():
                    for operation in (ask, read_context):
                        with self.subTest(case=name, operation=operation.__name__):
                            with self.assertRaises(CaseworkClientError) as caught:
                                operation()
                            self.assertEqual(caught.exception.kind, "protocol")
                            self.assertEqual(caught.exception.protocol_failure, "body")
            finally:
                server.shutdown()
                thread.join()

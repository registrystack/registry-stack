"""Run with the default wheel installed in a clean environment. See crates/CLIENTS.md."""

from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib.util import find_spec
import json
from threading import Thread
import unittest

import registry_client
from registry_client import booking, notifications


class InstalledClientTests(unittest.TestCase):
    def test_document_generation_is_absent_from_default_wheel(self):
        for name in ("document_generation", "document-generation", "documentGeneration"):
            self.assertNotIn(name, registry_client.__all__)
            self.assertFalse(hasattr(registry_client, name))
            self.assertIsNone(find_spec(f"registry_client.{name}"))

    def test_booking_and_notifications(self):
        message_id = "0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d"
        path = f"/v1/messages/{message_id}"
        project = {"projectId": "clinic", "policyRevision": 3, "policyDigest": "sha256:abc"}
        receipt = {"id": message_id, "status": "queued", "links": {"self": path, "cancel": f"{path}/cancel"}}
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def answer(self, status, body):
                seen.append((self.command, self.path, self.headers.get("idempotency-key")))
                self.send_response(status)
                if status == 429:
                    self.send_header("Content-Type", "application/problem+json")
                    self.send_header("Retry-After", "2")
                else:
                    self.send_header("Content-Type", "application/json")
                self.send_header("traceparent", "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())

            def do_GET(self):
                self.answer(200, project)

            def do_POST(self):
                self.rfile.read(int(self.headers["content-length"]))
                if self.headers.get("idempotency-key") == "notice-2":
                    self.answer(429, {
                        "type": "https://id.registrystack.org/problems/registry-notifications/rate-limit/exceeded",
                        "code": "rate-limit.exceeded",
                        "status": 429,
                        "title": "Request rate exceeded",
                        "detail": "Try again after the time in Retry-After.",
                        "traceId": "0123456789abcdef0123456789abcdef",
                    })
                    return
                self.answer(202, receipt)

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = Thread(target=server.serve_forever)
            thread.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/"
                appointments = booking.BookingClient(url)
                notices = notifications.NotificationsClient(url)
                self.assertEqual(appointments.get_booking("fixture")["value"], project)
                request = {
                    "senderProfile": "reminders-sms",
                    "to": {"phone": "+15550100"},
                    "content": {"text": "Appointment tomorrow"},
                }
                self.assertEqual(notices.submit("fixture", "notice-1", request)["value"], receipt)
                with self.assertRaises(notifications.NotificationsClientError) as refusal:
                    notices.submit("fixture", "notice-2", request)
                error = refusal.exception
                self.assertEqual(error.kind, "problem")
                self.assertEqual(error.status, 429)
                self.assertEqual(error.code, "rate-limit.exceeded")
                self.assertEqual(error.retry_after_seconds, 2)
                self.assertEqual(seen, [
                    ("GET", "/v1/booking", None),
                    ("POST", "/v1/messages", "notice-1"),
                    ("POST", "/v1/messages", "notice-2"),
                ])
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()

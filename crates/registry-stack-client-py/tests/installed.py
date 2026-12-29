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
        self.assertNotIn("document_generation", registry_client.__all__)
        self.assertFalse(hasattr(registry_client, "document_generation"))
        self.assertIsNone(find_spec("registry_client.document_generation"))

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
                self.send_header("Content-Type", "application/json")
                self.send_header("traceparent", "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())

            def do_GET(self):
                self.answer(200, project)

            def do_POST(self):
                self.rfile.read(int(self.headers["content-length"]))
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
                self.assertEqual(seen, [("GET", "/v1/booking", None), ("POST", "/v1/messages", "notice-1")])
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()

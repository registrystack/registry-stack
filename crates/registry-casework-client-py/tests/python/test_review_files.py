from __future__ import annotations

import hashlib
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from bootstrap import ensure_built

ensure_built()

from registry_casework_client import CaseworkClient, CaseworkClientError  # noqa: E402

TRACEPARENT = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
ITEM_ID = "00000000-0000-4000-8000-000000000001"
REPORT = b"%PDF\x00\xff\n"


def digest(content: bytes) -> str:
    return f"sha256:{hashlib.sha256(content).hexdigest()}"


FILE = {
    "documentId": ITEM_ID,
    "versionId": "00000000-0000-4000-8000-000000000002",
    "digest": digest(REPORT),
    "mediaType": "application/pdf",
    "byteSize": len(REPORT),
}


class _Handler(BaseHTTPRequestHandler):
    uploads: list[tuple[str, bytes]] = []

    def _answer(self, status: int, media_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("traceparent", TRACEPARENT)
        if body:
            self.send_header("content-type", media_type)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _task_file(self) -> None:
        self._answer(200, "application/json", json.dumps({"file": FILE, "status": "ready"}).encode())

    def do_GET(self) -> None:  # noqa: N802
        if any(path in self.path for path in ("/file/content", "/context/file", "/result/file")):
            self._answer(200, "application/pdf", REPORT)
        else:
            self._task_file()

    def do_PUT(self) -> None:  # noqa: N802
        body = self.rfile.read(int(self.headers["content-length"]))
        self.uploads.append((self.headers["registry-content-digest"], body))
        self._task_file()

    def do_DELETE(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("traceparent", TRACEPARENT)
        self.end_headers()

    def log_message(self, *_: object) -> None:
        pass


class ReviewFileTests(unittest.TestCase):
    def setUp(self) -> None:
        _Handler.uploads.clear()
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.client = CaseworkClient(f"http://127.0.0.1:{self.server.server_port}/tenant")

    def tearDown(self) -> None:
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()

    def test_a_held_task_file_is_attached_read_opened_and_removed(self) -> None:
        attached = self.client.attach_review_task_file(
            "staff-token", "staff", ITEM_ID, "application/pdf", REPORT
        )
        self.assertEqual(attached["value"], {"file": FILE, "status": "ready"})
        self.assertEqual(_Handler.uploads, [(digest(REPORT), REPORT)])
        self.assertEqual(
            self.client.review_task_file("staff-token", "staff", ITEM_ID)["value"]["file"], FILE
        )
        opened = self.client.open_review_task_file("staff-token", "staff", ITEM_ID, FILE)
        self.assertIsInstance(opened["value"], bytes)
        self.assertEqual(opened["value"], REPORT)
        shown = self.client.open_review_task_context_file("staff-token", "staff", ITEM_ID, FILE)
        self.assertEqual(shown["value"], REPORT)
        self.assertIsNone(
            self.client.remove_review_task_file("staff-token", "staff", ITEM_ID)["value"]
        )

    def test_a_producer_opens_only_the_version_its_result_names(self) -> None:
        opened = self.client.open_review_result_file("producer-token", "requester", ITEM_ID, FILE)
        self.assertEqual(opened["value"], REPORT)
        with self.assertRaises(CaseworkClientError) as raised:
            self.client.open_review_result_file(
                "producer-token", "requester", ITEM_ID, {**FILE, "digest": digest(b"other")}
            )
        self.assertEqual(raised.exception.kind, "protocol")


if __name__ == "__main__":
    unittest.main()

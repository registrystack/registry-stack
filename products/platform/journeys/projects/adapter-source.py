"""Loopback Basic-Auth HTTP source for the Adapter facade-recovery journey."""

import base64
import hmac
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


def expected_authorization(username_path, password_path):
    username = Path(username_path).read_text(encoding="utf-8")
    password = Path(password_path).read_text(encoding="utf-8")
    encoded = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {encoded}"


def authorized(header_value, expected):
    return isinstance(header_value, str) and hmac.compare_digest(header_value, expected)


def main(port, username_path, password_path):
    expected = expected_authorization(username_path, password_path)
    replies = {
        "/drafts": {"sourceId": "source-17"},
        "/finalizations?source_id=source-17": {"name": "Example Person"},
    }

    class Source(BaseHTTPRequestHandler):
        def log_message(self, _format, *_args):
            return

        def reply(self, status, body=b""):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/ready":
                self.reply(200, b'{"status":"ready"}')
                return
            self.reply(404)

        def do_POST(self):
            raw_length = self.headers.get("Content-Length", "0")
            if not raw_length.isdecimal():
                self.reply(400)
                return
            length = int(raw_length)
            if not 0 <= length <= 65536:
                self.reply(400)
                return
            if length > 0:
                self.rfile.read(length)
            if not authorized(self.headers.get("Authorization", ""), expected):
                self.reply(401)
                return
            body = replies.get(self.path)
            if body is None:
                self.reply(404)
                return
            self.reply(200, json.dumps(body).encode("utf-8"))

    with HTTPServer(("127.0.0.1", int(port)), Source) as server:
        server.serve_forever()


if __name__ == "__main__":
    main(*sys.argv[1:])

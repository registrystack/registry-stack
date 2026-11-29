"""Loopback verifier and signed observer for the Documents acceptance journey."""

import base64
import hashlib
import hmac
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


def valid_signature(headers, body, key):
    identity = headers["webhook-id"]
    timestamp = headers["webhook-timestamp"]
    if not identity or not timestamp or not timestamp.isascii() or not timestamp.isdecimal():
        return False
    if abs(int(time.time()) - int(timestamp)) > 300:
        return False
    signed = f"{identity}.{timestamp}.".encode() + body
    signature = "v1," + base64.b64encode(hmac.digest(key, signed, "sha256")).decode()
    return any(hmac.compare_digest(value, signature)
               for value in headers.get("webhook-signature", "").split())


def main(port, fixture, authorization_path, key_path, receipt):
    expected = Path(fixture).read_bytes()
    digest = hashlib.sha256(expected).hexdigest()
    authorization = "Bearer " + Path(authorization_path).read_text()
    key = Path(key_path).read_bytes()
    path = Path(receipt)

    class Receiver(BaseHTTPRequestHandler):
        def reply(self, status, body=b""):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            if not 0 < length <= 65536:
                self.reply(400)
                return
            body = self.rfile.read(length)
            if self.path == "/verify":
                if (body != expected or self.headers["x-content-sha256"] != digest
                        or self.headers["Content-Type"] != "application/pdf"
                        or not hmac.compare_digest(self.headers.get("Authorization", ""), authorization)):
                    self.reply(403)
                    return
                self.reply(200, b'{"verdict":"rejected"}')
                return
            if self.path != "/document-events" or not valid_signature(self.headers, body, key):
                self.reply(403)
                return
            event = json.loads(body)
            if event["id"] != self.headers["webhook-id"] or event["type"] != "document-version-rejected":
                self.reply(422)
                return
            pending = path.with_suffix(".pending")
            pending.write_bytes(body)
            pending.replace(path)
            self.reply(204)

    with HTTPServer(("127.0.0.1", int(port)), Receiver) as server:
        server.serve_forever()


if __name__ == "__main__":
    main(*sys.argv[1:])

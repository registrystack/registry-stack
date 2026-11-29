"""Loopback verifier and signed observer for the Documents acceptance journey."""

import base64
import hashlib
import hmac
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


FORBIDDEN_CREDENTIAL_HEADERS = frozenset({
    "authorization",
    "registry-source-authorization",
    "proxy-authorization",
    "cookie",
})


def has_credential_header(headers):
    return any(name.lower() in FORBIDDEN_CREDENTIAL_HEADERS for name in headers.keys())


def header_names(headers):
    return sorted({name.lower() for name in headers.keys()})


def valid_signature(headers, body, key):
    identity = headers.get("webhook-id", "")
    timestamp = headers.get("webhook-timestamp", "")
    if not identity or not timestamp or not timestamp.isascii() or not timestamp.isdecimal():
        return False
    if abs(int(time.time()) - int(timestamp)) > 300:
        return False
    signed = f"{identity}.{timestamp}.".encode() + body
    signature = "v1," + base64.b64encode(hmac.digest(key, signed, "sha256")).decode()
    return any(hmac.compare_digest(value, signature)
               for value in headers.get("webhook-signature", "").split())


def verify_signed_event(path, headers, body, key):
    if path != "/document-events" or has_credential_header(headers) or not valid_signature(headers, body, key):
        return 403, None
    try:
        event = json.loads(body)
    except json.JSONDecodeError:
        return 400, None
    if event.get("id") != headers.get("webhook-id") or event.get("type") != "document-version-rejected":
        return 422, None
    record = {
        "event": "signed-hook-accepted",
        "path": path,
        "eventType": "document-version-rejected",
        "eventId": event["id"],
        "signatureVerified": True,
        "receiverAuthority": "standard-webhooks-hmac-sha256",
        "inboundCredentialHeaders": False,
        "headerNames": header_names(headers),
    }
    return 204, record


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
            status, record = verify_signed_event(self.path, self.headers, body, key)
            if status != 204:
                self.reply(status)
                return
            print(json.dumps(record, sort_keys=True), flush=True)
            pending = path.with_suffix(".pending")
            pending.write_bytes(body)
            pending.replace(path)
            self.reply(204)

    with HTTPServer(("127.0.0.1", int(port)), Receiver) as server:
        server.serve_forever()


if __name__ == "__main__":
    main(*sys.argv[1:])

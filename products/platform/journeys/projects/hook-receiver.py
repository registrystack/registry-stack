"""Loopback Standard Webhooks HMAC-SHA256 receiver for acceptance journeys."""

import base64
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
    return any(
        hmac.compare_digest(value, signature)
        for value in headers.get("webhook-signature", "").split()
    )


def verify_signed_delivery(path, expected_path, headers, body, key, expected_type):
    if path != expected_path or has_credential_header(headers) or not valid_signature(headers, body, key):
        return 403, None
    try:
        event = json.loads(body)
    except json.JSONDecodeError:
        return 400, None
    if event.get("id") != headers.get("webhook-id") or event.get("type") != expected_type:
        return 422, None
    record = {
        "event": "signed-hook-accepted",
        "path": path,
        "eventType": expected_type,
        "eventId": event["id"],
        "signatureVerified": True,
        "receiverAuthority": "standard-webhooks-hmac-sha256",
        "inboundCredentialHeaders": False,
        "headerNames": header_names(headers),
    }
    return 204, record


def main(port, expected_path, expected_type, key_path, receipt, bind_address="127.0.0.1"):
    if bind_address not in ("127.0.0.1", "0.0.0.0"):
        raise SystemExit("receiver must bind loopback or the Compose container interface")
    key = Path(key_path).read_bytes()
    path = Path(receipt)

    class Receiver(BaseHTTPRequestHandler):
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
            raw_length = self.headers.get("Content-Length", "")
            if not raw_length.isdecimal():
                self.reply(400)
                return
            length = int(raw_length)
            if not 0 < length <= 65536:
                self.reply(400)
                return
            body = self.rfile.read(length)
            status, record = verify_signed_delivery(
                self.path, expected_path, self.headers, body, key, expected_type
            )
            if status != 204:
                self.reply(status)
                return
            print(json.dumps(record, sort_keys=True), flush=True)
            pending = path.with_suffix(".pending")
            pending.write_bytes(body)
            pending.replace(path)
            self.reply(204)

    with HTTPServer((bind_address, int(port)), Receiver) as server:
        server.serve_forever()


if __name__ == "__main__":
    main(*sys.argv[1:])

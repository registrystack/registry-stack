# SPDX-License-Identifier: Apache-2.0
"""Loopback-only inspection.book v1 test partner. No business data in logs.

One server thread serializes mutations. Set INSPECTION_LEDGER to a private
disposable file to keep original receipts and tombstones across process death.
A committed request can lose its response and the first subsequent lookup.
"""
import hashlib
import hmac
import json
import os
import re
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

auth = os.environ["EXPECTED_AUTHORIZATION"]
if not auth:
    raise SystemExit("Synthetic authorization required")
# Only the server thread accesses this connection after startup. Commit the
# proof before answering or simulating a lost reply. Never retain the reference.
ledger = sqlite3.connect(os.getenv("INSPECTION_LEDGER", ":memory:"), check_same_thread=False)
ledger.execute("CREATE TABLE IF NOT EXISTS receipts (key TEXT PRIMARY KEY, proof TEXT, miss INTEGER)")
counts = dict(creates=0, lookups=0, settles=0, bookings=0, retired=0)
for (encoded,) in ledger.execute("SELECT proof FROM receipts"):
    saved = json.loads(encoded)
    counts["bookings"] += int("id" in saved)
    counts["retired"] += int(saved.get("code") == "key_retired")


def read(key, lookup=False):
    row = ledger.execute("SELECT proof, miss FROM receipts WHERE key = ?", (key,)).fetchone()
    if not row:
        return None
    if lookup and row[1]:
        with ledger:
            ledger.execute("UPDATE receipts SET miss = 0 WHERE key = ?", (key,))
        return None
    return json.loads(row[0])


def store(proof, miss=False):
    with ledger:
        ledger.execute("INSERT OR REPLACE INTO receipts VALUES (?, ?, ?)",
                       (proof["requestKey"], json.dumps(proof), miss))
    return proof


class Partner(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def authorized(self):
        values = self.headers.get_all("Authorization") or []
        return len(values) == 1 and hmac.compare_digest(values[0], auth)

    def do_GET(self):
        if not self.authorized():
            return self.reply(403, {})
        match = re.fullmatch(r"/visits/by-request/([^/]+)", unquote(self.path))
        if not match:
            return self.reply(400, {})
        # Adapter path segments carry the 64 hex digits of the original key.
        key = match[1]
        if re.fullmatch("[0-9a-f]{64}", key):
            key = "sha256:" + key
        counts["lookups"] += 1
        receipt = read(key, lookup=True)
        if receipt and "id" in receipt:
            return self.reply(200, receipt)
        return self.reply(404, dict(requestKey=key))

    def do_POST(self):
        if not self.authorized():
            return self.reply(403, {})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self.reply(400, {})
        if not 0 < n <= 8192:
            return self.reply(400, {})
        raw = self.rfile.read(n)
        try:
            request = json.loads(raw)
        except (ValueError, RecursionError):
            return self.reply(400, {})
        if not isinstance(request, dict):
            return self.reply(400, {})
        key = request.get("requestKey")
        if (not isinstance(key, str) or not re.fullmatch("sha256:[0-9a-f]{64}", key)
                or self.headers.get_all("Idempotency-Key") != [key]):
            return self.reply(400, {})
        path = unquote(self.path)
        create = path == "/visits"
        if create and set(request) == {"applicationRef", "requestKey"}:
            if not isinstance(request["applicationRef"], str) or not request["applicationRef"]:
                return self.reply(400, {})
            counts["creates"] += 1
            digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        elif path in (
            f"/visits/by-request/{key}/settle",
            f"/visits/by-request/{key.removeprefix('sha256:')}/settle",
        ) and set(request) == {"requestDigest", "requestKey"}:
            digest = request["requestDigest"]
            if not isinstance(digest, str) or not re.fullmatch("sha256:[0-9a-f]{64}", digest):
                return self.reply(400, {})
            counts["settles"] += 1
        else:
            return self.reply(400, {})

        proof = dict(requestKey=key, requestDigest=digest)
        prior = read(key)
        if prior:
            if prior["requestDigest"] != digest:
                return self.reply(422, dict(proof, code="key_mismatch"))
            if prior.get("code") == "key_retired":
                return self.reply(410, prior)
            if create:
                return self.reply(409, dict(proof, code="duplicate_key"))
            if "id" in prior:
                return self.reply(200, prior)
        if not create:
            counts["retired"] += 1
            return self.reply(410, store(dict(proof, code="key_retired")))

        ref = request["applicationRef"]
        if ref == "taken":
            return self.reply(409, store(dict(proof, code="slot_taken")))
        counts["bookings"] += 1
        receipt = store(dict(proof, id=f"visit-{counts['bookings']}"), miss=ref == "lost")
        if ref == "lost":
            self.close_connection = True
            return None
        return self.reply(201, receipt)


with HTTPServer(("127.0.0.1", 0), Partner) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"http://127.0.0.1:{server.server_port}", flush=True)
    for command in sys.stdin:
        if command.strip() == "counts":
            print(json.dumps(counts), flush=True)
    server.shutdown()
ledger.close()

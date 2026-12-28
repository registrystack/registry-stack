# SPDX-License-Identifier: Apache-2.0
"""A local notification office with durable business uniqueness and short-lived lookup."""

import hmac
import json
import multiprocessing
import os
import re
import sqlite3
import time
import uuid
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PATH = "/v1/notifications"
KEY = re.compile(r"[A-Za-z0-9._:-]{1,160}")


def wait_for(predicate, seconds=10):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        result = predicate()
        if result:
            return result
        time.sleep(0.05)
    raise TimeoutError("expected fixture state did not arrive")


def unique_fields(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate field")
    return dict(pairs)


def take(path):
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False


def serve(root, token, ttl, ready):
    os.umask(0o077)
    store = root / "inbox.db"

    with closing(sqlite3.connect(store)) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS notifications (
                event TEXT PRIMARY KEY, record TEXT NOT NULL, operation TEXT UNIQUE NOT NULL,
                acknowledgement TEXT UNIQUE NOT NULL, expiry REAL NOT NULL
            )
        """)

        connection.execute("CREATE TABLE IF NOT EXISTS attempts (method TEXT, operation TEXT)")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, status, result=None):
            body = json.dumps(result or {}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def authorized(self):
            values = self.headers.get_all("Authorization", [])
            return len(values) == 1 and hmac.compare_digest(
                values[0].encode(), b"Bearer " + token.encode()
            )

        def do_GET(self):
            if not self.authorized():
                self.respond(401)
                return
            if not self.path.startswith(PATH + "/"):
                self.respond(404)
                return
            operation = self.path[len(PATH) + 1:]
            with closing(sqlite3.connect(store)) as db, db:
                db.execute("INSERT INTO attempts VALUES ('GET', ?)", (operation,))
                row = db.execute(
                    "SELECT event, record, acknowledgement FROM notifications "
                    "WHERE operation = ? AND expiry > ?", (operation, time.time())
                ).fetchone()
            if not row:
                self.respond(404)
                return
            self.respond(200, dict(eventRef=row[0], record=row[1], acknowledgement=row[2]))

        def do_POST(self):
            if not self.authorized():
                self.respond(401)
                return
            if self.path != PATH:
                self.respond(404)
                return
            keys = self.headers.get_all("Idempotency-Key", [])
            lengths = self.headers.get_all("Content-Length", [])
            if (len(keys) != 1 or not KEY.fullmatch(keys[0]) or len(lengths) != 1
                    or "Transfer-Encoding" in self.headers
                    or self.headers.get_content_type() != "application/json"):
                self.respond(400)
                return
            try:
                size = int(lengths[0])
                if not 0 < size <= 4096:
                    self.respond(413)
                    return
                payload = json.loads(self.rfile.read(size), object_pairs_hook=unique_fields)
            except (ValueError, RecursionError):
                self.respond(400)
                return
            if (not isinstance(payload, dict) or set(payload) != {"eventRef", "record"}
                    or not all(isinstance(v, str) and KEY.fullmatch(v) for v in payload.values())):
                self.respond(422)
                return

            if take(root / "hold-next"):
                (root / "held").touch()
                wait_for((root / "release").exists, seconds=60)
            event, record = payload["eventRef"], payload["record"]
            # The unique event and original key survive lookup expiry. An earlier
            # attempt delayed before this transaction can never create another row.
            with closing(sqlite3.connect(store)) as db, db:
                db.execute("INSERT INTO attempts VALUES ('POST', ?)", (keys[0],))
                db.execute(
                    "INSERT INTO notifications VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                    (event, record, keys[0], uuid.uuid4().hex, time.time() + ttl)
                )
                match = db.execute(
                    "SELECT acknowledgement FROM notifications "
                    "WHERE operation = ? AND event = ? AND record = ?",
                    (keys[0], event, record)
                ).fetchone()
            if not match:
                self.respond(409)
                return
            if take(root / "lose-next-response"):
                self.close_connection = True
                return
            self.respond(200, {**payload, "acknowledgement": match[0]})

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.handle_error = lambda *args: None  # never log a request or credential
        ready.send(server.server_port)
        ready.close()
        server.serve_forever()


@contextmanager
def receiver(root, token, receipt_ttl=300):
    if not token or root.stat().st_mode & 0o077:
        raise ValueError("a private directory and a dedicated credential are required")
    context = multiprocessing.get_context("spawn")
    reader, writer = context.Pipe(duplex=False)
    process = context.Process(target=serve, args=(root, token, receipt_ttl, writer))
    process.start()
    writer.close()
    try:
        if not reader.poll(10):
            raise TimeoutError("recipient did not start")
        yield reader.recv()
    finally:
        reader.close()
        process.terminate()
        process.join(5)
        if process.is_alive():
            process.kill()
            process.join()

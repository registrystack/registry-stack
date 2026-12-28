# SPDX-License-Identifier: Apache-2.0
"""Exercise the local recipient over a socket and inspect its own business records."""

import http.client
import json
import secrets
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from receiver import receiver, wait_for


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.token = secrets.token_urlsafe(32)
        self.message = {"eventRef": "synthetic-1", "record": "opaque-record"}

    def send(self, port, payload=None, key="key-1", token=None, lookup=False):
        headers = {"Authorization": "Bearer " + (token or self.token)}
        client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            if lookup:
                client.request("GET", "/v1/notifications/" + key, headers=headers)
            else:
                headers.update({"Idempotency-Key": key, "Content-Type": "application/json"})
                body = json.dumps(self.message if payload is None else payload)
                client.request("POST", "/v1/notifications", body, headers)
            reply = client.getresponse()
            return reply.status, json.loads(reply.read())
        finally:
            client.close()

    def records(self):
        db = sqlite3.connect(f"file:{self.root}/inbox.db?mode=ro", uri=True)
        try:
            return db.execute("SELECT event, record FROM notifications").fetchall()
        finally:
            db.close()

    def test_loss_after_commit_and_restart(self):
        (self.root / "lose-next-response").touch()
        with receiver(self.root, self.token) as port:
            with self.assertRaises(http.client.RemoteDisconnected):
                self.send(port)
        with receiver(self.root, self.token) as port:
            status, received = self.send(port, lookup=True)
            self.assertEqual(status, 200)
            self.assertEqual(received, {**self.message, "acknowledgement": received["acknowledgement"]})
            self.assertEqual(self.send(port), (200, received))
            self.assertEqual(self.send(port, {**self.message, "record": "other"})[0], 409)
            self.assertEqual(self.send(port, key="other")[0], 409)
            with sqlite3.connect(f"file:{self.root}/inbox.db?mode=ro", uri=True) as db:
                counts = dict(db.execute("SELECT method, count(*) FROM attempts GROUP BY method"))
                self.assertEqual(counts, {"GET": 1, "POST": 4})
        self.assertEqual(self.records(), [("synthetic-1", "opaque-record")])

    def test_delayed_attempt_cannot_duplicate_after_receipt_expiry(self):
        (self.root / "hold-next").touch()
        with receiver(self.root, self.token, receipt_ttl=1) as port, ThreadPoolExecutor(1) as pool:
            delayed = pool.submit(self.send, port)
            try:
                wait_for(lambda: (self.root / "held").exists())
                success = self.send(port)
                self.assertEqual(success[0], 200)
                wait_for(lambda: self.send(port, lookup=True)[0] == 404)
            finally:
                (self.root / "release").touch()
            self.assertEqual(delayed.result(), success)
            self.assertEqual(self.send(port, lookup=True)[0], 404)
        self.assertEqual(self.records(), [("synthetic-1", "opaque-record")])

    def test_wrong_recipient_and_extra_fields_fail_closed(self):
        with receiver(self.root, self.token) as port:
            for lookup in [True, False]:
                self.assertEqual(self.send(port, token="elsewhere", lookup=lookup)[0], 401)
            for payload in [{**self.message, "street": "never disclose"}, {}, [], {"record": None}]:
                self.assertEqual(self.send(port, payload), (422, {}))
        self.assertEqual(self.records(), [])


if __name__ == "__main__":
    unittest.main()

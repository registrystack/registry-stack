# SPDX-License-Identifier: Apache-2.0
"""Lose replies from actual loopback owners after their durable effects.
Read-only evidence is counted separately and cannot mask a repeated mutation.
"""
import http.client
import re
import threading
from collections import Counter
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from owner_http import digest, loopback, owner_route

DOCUMENTS = {
    ("GET", r"/v1/document-reservation-settlements"): "settlement-read",
    ("POST", r"/v1/documents"): "reserve",
    ("POST", r"/v1/document-reservation-receipts"): "reserve-read",
    ("PUT", r"/v1/uploads/[a-f0-9-]+/content"): "upload",
    ("POST", r"/v1/documents/[a-f0-9-]+/grants"): "grant",
    ("POST", r"/v1/documents/[a-f0-9-]+/grant-receipts"): "grant-read",
    ("GET", r"/v1/documents/[a-f0-9-]+"): "document-read",
    ("GET", r"/v1/documents/[a-f0-9-]+/grants"): "access-read",
    ("GET", r"/v1/document-policies"): "policy-read",
}
NOTIFICATIONS = {
    ("POST", r"/v1/messages"): "send",
    ("POST", r"/v1/messages/receipt"): "send-read",
    ("GET", r"/v1/messages/[a-f0-9-]+"): "report-read",
}


class Evidence:
    def __init__(self):
        self.events = []
        self.interrupted = threading.Event()

    @staticmethod
    def classify(tag, body):
        return tag, body

    def drop_reply(self, tag, status, path, request, reply):
        return not tag.endswith("-read") and 200 <= status < 300

    @staticmethod
    def policy_reply(reply):
        return reply

    def verify(self, case):
        stored = 2 if case == "combined" else int(case in ("archive", "grant"))
        granted = 2 if case == "combined" else int(case == "grant")
        notified = int(case in ("sms", "mail", "combined"))
        counts = Counter(name for name, *_ in self.events)
        for name, expected in (("reserve", stored), ("upload", stored), ("grant", granted),
                               ("send", notified)):
            assert counts[name] == expected, counts
            seen = set()
            for index, (tag, key, body, status) in enumerate(self.events):
                if tag == name:
                    assert 200 <= status < 300
                    assert key and key not in seen
                    seen.add(key)
                    if name == "upload":
                        assert any(t == "document-read" and code == 200
                                   for t, _, _, code in self.events[index + 1:])
                    else:
                        assert (tag + "-read", key, body, 200) in self.events[index + 1:]
        print("Recovered", case, dict(counts), flush=True)


@contextmanager
def transport(origin, routes, evidence):
    owner = loopback(origin)

    class Relay(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            path = owner_route(self.path)
            if path is None:
                self.send_error(403)
                return
            tag = next((name for (method, route), name in routes.items()
                        if method == self.command and re.fullmatch(route, path.path)), None)
            if not tag:
                self.send_error(403)
                return
            length = self.headers.get("Content-Length", "0")
            if (not length.isdecimal() or int(length) > 16_777_216
                    or self.headers.get("Transfer-Encoding")):
                self.send_error(400)
                return
            data = self.rfile.read(int(length))
            skip = {"host", "connection", "content-length", "transfer-encoding"}
            headers = {k: v for k, v in self.headers.items() if k.lower() not in skip}
            conn = http.client.HTTPConnection(owner.hostname, owner.port, timeout=30)
            try:
                conn.request(self.command, path.geturl(), data or None, headers)
                result = conn.getresponse()
                reply = result.read()
            finally:
                conn.close()
            # Preserve only digests of the owner key and body. The upload path
            # carries an owner-generated id and serves as its operation key.
            key = path.path if tag == "upload" else self.headers.get("Idempotency-Key")
            tag, command = evidence.classify(tag, data)
            evidence.events.append((tag, digest(key.encode()) if key else None,
                                    digest(command), result.status))
            if evidence.drop_reply(tag, result.status, path, data, reply):
                self.close_connection = True
                evidence.interrupted.set()
                return
            if tag == "policy-read" and result.status == 200:
                reply = evidence.policy_reply(reply)
            self.send_response(result.status)
            for k, v in result.getheaders():
                if k.lower() not in skip:
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        do_GET = do_POST = do_PUT = forward

    with ThreadingHTTPServer(("127.0.0.1", 0), Relay) as relay:
        thread = threading.Thread(target=relay.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{relay.server_port}"
        finally:
            relay.shutdown()
            thread.join(timeout=5)


@contextmanager
def lose_replies(config):
    evidence = Evidence()
    with ExitStack() as stack:
        for alias, routes in (("custody", DOCUMENTS), ("outbox", NOTIFICATIONS)):
            provider = config["providers"].get(alias)
            if provider:
                provider["endpoint"] = stack.enter_context(transport(provider["endpoint"], routes,
                                                                     evidence))
        yield evidence

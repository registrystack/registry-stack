# SPDX-License-Identifier: Apache-2.0
"""Interrupt the real BReg HTTP transport at selected inventory boundaries."""

from contextlib import contextmanager
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading


def check_recovery(rows):
    expected = {"origin": ["missing", "absent", "committed"],
                "destination": ["committed", "observed"],
                "relabel": ["committed"], "move_unit": ["committed", "observed"]}
    assert {row[0] for row in rows} == set(expected)
    assert len({row[1] for row in rows}) == len(expected)
    for step, events in expected.items():
        selected = [row for row in rows if row[0] == step]
        assert selected[0][1] and len({row[1] for row in selected}) == 1
        assert len({row[3] for row in selected}) == 1
        assert selected[-1][4] and len({row[4] for row in selected if row[4]}) == 1
        if events[-1] == "observed":
            # Multiple receipt-only reads are safe after a restart.
            assert len(selected) >= 2
            assert all(row[2] == "observed" and row[4] == selected[0][4] for row in selected[1:])
        assert [row[2] for row in selected[:len(events)]] == events


def _digest(data):
    return hashlib.sha256(data).hexdigest()


@contextmanager
def interrupt(service, order, *, observing=False, inspect_read=None, loss=None):
    """No reply before first delivery, a lost second receipt and a restart after the transfer."""
    from owner_http import loopback, owner_route

    owner = loopback(service.origins["breg"])
    seen = []
    moved = threading.Event()
    release = threading.Event()
    actions = ("/v1/actions/create_slot", "/v1/actions/relabel", "/v1/actions/move_unit")
    allowed = {*actions, *(path + "/target-conditions" for path in actions[1:])}

    if loss:
        actions = ("/v1/actions/renew_licence",)
        allowed = {*actions, actions[0] + "/target-conditions"}
    if observing:
        allowed = set() if inspect_read else {"/v1/records/slots:get"}

    class Channel(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            path = owner_route(self.path)
            if path is None or self.command == "POST" and path.path not in allowed:
                self.send_error(403)
                return
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= 1024 * 1024 or self.headers.get("Transfer-Encoding"):
                self.send_error(400)
                return
            raw = self.rfile.read(length)
            writing = self.command == "POST" and path.path in actions
            if writing and loss:
                if loss.before(self.headers["Idempotency-Key"], raw):
                    self.close_connection = True
                    return
            elif writing:
                key = self.headers.get("Idempotency-Key")
                assert key
                payload = json.loads(raw)
                lookup = "observeReceipt" in payload
                if lookup:
                    prefix = b'{"observeReceipt":'
                    assert raw.startswith(prefix) and raw.endswith(b"}")
                    raw_command = raw[len(prefix):-1]
                    payload = payload["observeReceipt"]
                else:
                    raw_command = raw
                step = path.path.rsplit("/", 1)[1]
                if step == "create_slot":
                    serial = payload["input"]["serial"]
                    assert serial in (order["fromSerial"], order["intoSerial"])
                    step = "origin" if serial == order["fromSerial"] else "destination"
                if not seen and not lookup and step == "origin":
                    seen.append((step, key, "missing", _digest(raw_command), None))
                    self.close_connection = True
                    return
            ignore = {"host", "connection", "content-length", "transfer-encoding"}
            headers = {k: v for k, v in self.headers.items() if k.lower() not in ignore}
            peer = HTTPConnection(owner.hostname, owner.port, timeout=15)
            try:
                peer.request(self.command, path.geturl(), raw or None, headers)
                reply = peer.getresponse()
                data = reply.read(4 * 1024 * 1024 + 1)
                assert len(data) <= 4 * 1024 * 1024
            finally:
                peer.close()
            if observing and path.path != "/v1/registry":
                if reply.status == 200:
                    inspect = inspect_read or _read_fact
                    seen.append(inspect(path, json.loads(data), order))
                else:
                    seen.append(("failure", [reply.status], None))
            if writing and loss:
                if loss.after(raw, reply.status, data):
                    self.close_connection = True
                    return
            elif writing:
                if lookup and reply.status == 409 and json.loads(data)["code"] == "action.receipt-absent":
                    seen.append((step, key, "absent", _digest(raw_command), None))
                else:
                    assert reply.status == 200
                    seen.append((step, key, "observed" if lookup else "committed", _digest(raw_command),
                                 _digest(json.dumps(json.loads(data), sort_keys=True).encode())))
                    if not lookup and step in ("destination", "move_unit"):
                        if step == "move_unit":
                            moved.set()
                        self.close_connection = True
                        return
                    if lookup and step == "move_unit" and not release.is_set():
                        release.wait(25)
                        self.close_connection = True
                        return
            self.send_response(reply.status)
            for name, value in reply.getheaders():
                if name.lower() not in ignore:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = forward
        do_POST = forward

    with ThreadingHTTPServer(("127.0.0.1", 0), Channel) as transport:
        worker = threading.Thread(target=transport.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{transport.server_port}", seen, moved, release
        finally:
            release.set()
            transport.shutdown()
            worker.join(timeout=5)


def _read_fact(path, received, order):
    """Retain the minimum trace needed to verify the exact synthetic read page."""
    from urllib.parse import parse_qs

    args = parse_qs(path.query)
    route = path.path
    proposal = "/v1/proposals/" + order["proposal"]
    if route.startswith("/v1/records/"):
        assert args["accessProfile"] == ["inventory_read"]
    if route == "/v1/records/slots:get":
        ids = [row["id"] for row in received["items"]]
        return "pair", ids, None
    if route == "/v1/records/slots":
        assert args["$filter"] == ["label eq 'West'"]
        return "search", [item["recordId"] for item in received["items"]], None
    if route == "/v1/records/slots:snapshot":
        snapshot = received["snapshot"]
        assert snapshot and args.get("snapshot", [snapshot]) == [snapshot]
        return "snapshot", [item["recordId"] for item in received["items"]], snapshot
    if route == "/v1/records/aisles/" + order["aisle"] + "/members":
        return "linked", [item["recordId"] for item in received["items"]], None
    if route == "/v1/records/slots/" + order["first"]:
        assert received["data"]["revisionId"] == "2"
        return "current", [received["data"]["recordId"]], None
    if route == "/v1/records/slots/" + order["first"] + "/revisions/1":
        assert received["data"]["revisionId"] == "1"
        return "historic", [received["data"]["recordId"]], None
    if route == proposal:
        assert args["accessProfile"] == ["inventory_case"]
        assert received["submissionVersion"] == 2 and received["revision"] == order["observed"]
        assert received["input"] == dict(slotId=order["first"], label="Upper")
        return "proposal", [received["id"]], None
    if route == proposal + "/submissions/1":
        assert args["accessProfile"] == ["inventory_case"]
        assert received["submissionVersion"] == 1 and not received["current"]
        return "retained", [received["id"]], None
    assert route == "/v1/proposals"
    assert args["accessProfile"] == ["inventory_search"] and "include" not in args
    assert args["target"] == [order["first"]] and args["action"] == ["suggest"]
    assert all(item["input"] == dict(slotId=order["first"]) for item in received["items"])
    return "related", [item["id"] for item in received["items"]], None


def check_reads(rows, order):
    expected = ["current", "historic", "pair", "linked", "linked", "snapshot", "snapshot", "search",
                "proposal", "retained", "related", "related"]
    assert [row[0] for row in rows] == expected
    assert rows[0][1] == rows[1][1] == [order["first"]]
    assert rows[2][1] == [order["first"], order["other"]]
    assert rows[7][1] == [order["other"]]
    assert rows[8][1] == rows[9][1] == [order["proposal"]]
    assert rows[5][2] and rows[5][2] == rows[6][2]
    for index in (3, 5, 10):
        left, right = rows[index][1], rows[index + 1][1]
        assert len(left) == len(right) == 1 and left != right
        if index == 10:
            assert order["proposal"] in left + right
        else:
            assert set(rows[2][1]) == set(left + right)

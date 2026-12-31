# SPDX-License-Identifier: Apache-2.0
"""Ask the installed Casework once more for the proof of a return that it did not give.

The owners, the filings and the reviews are those of formal_return. A relay asks Casework for an
unknown request in place of the returned one, so the refusal is Casework's own answer.
"""
import argparse
import http.client
import re
import threading
from contextlib import ExitStack, contextmanager
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

import psycopg

import formal_return as returned
import hosted
import permit_loss
import renewal_sites
from owner_http import loopback, owner_route
from receiver import wait_for
from services import exchange

RESULT = re.compile(r"/v1/review-requests/[0-9a-f-]{36}/result")


class Hidden:
    """While it is set, Casework is asked for a request that it does not know."""

    def __init__(self):
        self.on = threading.Event()
        self.refusals = []


@contextmanager
def relay(origin, hidden):
    owner = loopback(origin)

    class Road(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            route = owner_route(self.path)
            if route is None:
                self.send_error(403)
                return
            target = route.geturl()
            changed = self.command == "GET" and hidden.on.is_set() and RESULT.fullmatch(route.path)
            if changed:
                target = f"/v1/review-requests/{uuid4()}/result"
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))) or None
            skip = {"host", "connection", "content-length", "transfer-encoding"}
            connection = http.client.HTTPConnection(owner.hostname, owner.port, timeout=15)
            try:
                connection.request(self.command, target, raw,
                                   {k: v for k, v in self.headers.items() if k.lower() not in skip})
                answer = connection.getresponse()
                data = answer.read()
            finally:
                connection.close()
            if changed:
                hidden.refusals.append(answer.status)
            self.send_response(answer.status)
            for name, value in answer.getheaders():
                if name.lower() not in skip:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = forward

    with ThreadingHTTPServer(("127.0.0.1", 0), Road) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join(timeout=5)


def behind(original, hidden):
    """Put the relay between formal_return's own transport and Casework. Direct reads stay direct."""
    @contextmanager
    def lose_replies(service, **options):
        direct = service.origins["casework"]
        with relay(direct, hidden) as origin, ExitStack() as stack:
            with patch.dict(service.origins, casework=origin):
                transport = stack.enter_context(original(service, **options))
            yield transport
    return lose_replies


def reconciling(original):
    def runtime(*args):
        config = original(*args)
        config["clients"]["supervisor"]["scopes"]["flow:reconcile"] = "reconcile"
        return config
    return runtime


def exercise(args):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    hidden, loss, channel = Hidden(), renewal_sites.LostVisit(), renewal_sites.Renewal()
    with TemporaryDirectory(prefix="return-proof-") as private, ExitStack() as stack:
        root = Path(private)
        with (patch.object(permit_loss, "lose_replies", behind(permit_loss.lose_replies, hidden)),
              patch.object(hosted, "operator", partial(hosted.operator, reconcile=True)),
              patch.object(hosted, "runtime", reconciling(hosted.runtime))):
            owners, _, host, pin, rules, record = returned.prepare(args, root, stack, channel, loss)
        ledger = stack.enter_context(psycopg.connect(
            host.env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"), autocommit=True,
            options="-c default_transaction_read_only=on"))
        stack.enter_context(hosted.serving(host.command, host.env, host.origin))
        journey(owners, host, ledger, pin, rules, record, hidden, loss)


def journey(owners, host, ledger, pin, rules, record, hidden, loss):
    def file(revision, previous, known):
        filed, display = returned.submit(owners, record, revision, previous)
        _, reference, _ = hosted.committed_record(owners, host.hook["eventType"], revision - 2)
        [admission] = wait_for(lambda: [r for r in host.lookup(reference) if r["run"] != known], 90)
        return filed, display, admission

    filed, display, first = file(2, None, None)
    held = returned.claim(owners, host, ledger, first, "licensing", "staff", pin, filed, display, None)
    returned.decide(held, rules, 1, 1)
    host.completed(first, returned.RETURN, None)
    assert len(loss.keys) == 1

    hidden.on.set()
    filed, display, second = file(3, filed, first["run"])

    def refused(times):
        """Casework gave no proof, so nothing was sent and no try was used up."""
        status = wait_for(lambda: len(hidden.refusals) >= times and (
            (seen := host.status(second))["state"] == "blocked"
            and seen["reason"] == "return-proof-unavailable" and seen), 90)
        assert status["nextAction"] == "operator-reconcile", status["nextAction"]
        assert hidden.refusals == [404] * times, hidden.refusals
        assert ledger.execute(
            "SELECT attempts,first_handed_at IS NULL FROM registry_flow.flow_effects "
            "WHERE run_id=%s AND kind='review'", (second["run"],)
        ).fetchall() == [(0, True)]
        assert len(loss.keys) == 1
        return status

    def reconcile(status):
        command = dict(action="reconcile", commandId=str(uuid4()), reasonCode="incident",
                       expectedRevision=status["revision"])
        headers = {"Authorization": "Bearer " + host.env["RECONCILER"]}
        exchange(host.origin, second["statusLink"] + "/commands", headers, method="POST", body=command,
                 expected=(200, 202))

    reconcile(refused(1))
    status = refused(2)
    print("Casework gave no proof twice. Flow sent nothing and used up no try", flush=True)
    hidden.on.clear()
    reconcile(status)
    wait_for(lambda: host.status(second)["state"] != "blocked", 30)
    held = returned.claim(owners, host, ledger, second, "licensing", "relief", pin, filed, display, None)
    returned.decide(held, rules, 2, 1)
    host.completed(second, "done", None)
    assert len(loss.keys) == len(set(loss.keys)) == 2
    assert ledger.execute("SELECT count(*) FROM registry_flow.flow_runs").fetchone() == (2,)
    print("With the proof, one reconcile sends the corrected request once", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--flow-bin-dir", required=True, type=Path)
    parser.add_argument("--postgres-bin-dir", required=True, type=Path)
    exercise(parser.parse_args())

# SPDX-License-Identifier: Apache-2.0
"""Force withdrawal before dispatch, then after losing two genuine BReg replies."""

import http.client
import json
import threading
import uuid
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import psycopg

from delivery import digest
from permit_runs import check_issued, inspection, pending, review
from permits import DAY, VENUE, counter_action
from receiver import wait_for
from reviews import staff_queue
from services import exchange, loopback


def observed(key, command, reply):
    assert key
    lookup = "lookupReceipt" in command
    data = [key, command["lookupReceipt"] if lookup else command, reply]
    return lookup, digest(json.dumps(data, sort_keys=True).encode()), reply["results"]["permit"]["recordId"]


def assert_recovery(observations, permit):
    assert len(observations) >= 3
    assert observations[0][0] is False and all(row[0] for row in observations[1:])
    assert all(row[1:] == (observations[0][1], permit) for row in observations)


@contextmanager
def lose_replies(service, *, review_ack=False):
    """Change only delivery of responses to the worker. Keep owner reads direct."""
    owner = loopback(service.origins["casework" if review_ack else "breg"])
    creates = ("/v1/review-requests", "/v1/review-requests/timed")
    seen = []
    keys, lookups = [], []
    release = threading.Event()

    class Transport(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def relay(self):
            path = urlsplit(self.path)
            if (path.netloc or path.scheme or not self.path.startswith("/") or
                    review_ack and not path.path.startswith("/v1/review-") or
                    not review_ack and self.command == "POST" and path.path not in (
                        "/v1/actions/issue_permit", "/v1/actions/issue_permit/target-conditions")):
                return self.send_error(403)
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 <= size <= 1024 * 1024 or self.headers.get("Transfer-Encoding"):
                return self.send_error(400)
            raw = self.rfile.read(size)
            ignore = {"host", "connection", "content-length", "transfer-encoding"}
            headers = {k: v for k, v in self.headers.items() if k.lower() not in ignore}
            connection = http.client.HTTPConnection(owner.hostname, owner.port, timeout=15)
            try:
                connection.request(self.command, self.path, raw or None, headers)
                response = connection.getresponse()
                data = response.read()
            finally:
                connection.close()
            if review_ack and path.path == "/v1/review-submissions/acceptance":
                reply = json.loads(data) if response.status == 200 else {}
                lookups.append((self.command, response.status, self.headers.get("Idempotency-Key"),
                                self.headers.get("Registry-Review-Submission-Digest"), bool(raw),
                                reply.get("accepted")))
            if review_ack and self.command == "POST" and path.path in creates:
                # A create replay would hide an unsafe recovery path, even if
                # the provider returned the first receipt for a duplicate.
                value = json.loads(data) if response.status == 201 else {}
                keys.append(self.headers.get("Idempotency-Key"))
                seen.append(value.get("accepted", value))
                self.close_connection = True
                return
            if self.command == "POST" and path.path == "/v1/actions/issue_permit" and response.status == 200:
                seen.append(observed(self.headers.get("Idempotency-Key"), json.loads(raw), json.loads(data)))
                if len(seen) <= 2:
                    # Drop the invocation reply. Let the initial receipt read
                    # time out at the worker while the owner's result is final.
                    if len(seen) == 2:
                        release.wait(timeout=30)
                    self.close_connection = True
                    return
            self.send_response(response.status)
            for name, value in response.getheaders():
                if name.lower() not in ignore:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = relay
        do_POST = relay

    with ThreadingHTTPServer(("127.0.0.1", 0), Transport) as server:
        server.handle_error = lambda *_: None
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", seen, (keys, lookups) if review_ack else release
        finally:
            release.set()
            server.shutdown()
            thread.join(timeout=5)


def withdraw(host, admission):
    path = admission["statusLink"] + "/commands"
    headers = {"Authorization": "Bearer " + host.env["WITHDRAWER"]}
    command = dict(action="withdraw", commandId=str(uuid.uuid4()), reasonCode="requested",
                   expectedRevision=host.status(admission)["revision"])
    exchange(host.origin, path, host.headers, method="POST", body=command, expected=(403,))
    result = exchange(host.origin, path, headers, method="POST", body=command)[1]
    assert result == exchange(host.origin, path, headers, method="POST", body=command)[1]
    return result


def submit(service, host, committed_record, index):
    form = dict(venue=VENUE, day=DAY)
    record = counter_action(service, "save_draft", form, f"draft-{index}")["recordId"]
    counter_action(service, "submit_application", dict(form, applicationId=record, socialLevel=3),
                   f"submit-{index}")
    _, reference, revision = committed_record(service, host.hook["eventType"], index)
    assert revision == 2
    return record, reference, host.admitted(reference)


def check_lookup(keys, lookups, accepted):
    assert len(keys) == 1 and keys[0] and lookups
    for method, code, key, submission, body, recovered in lookups:
        assert method == "GET" and code == 200 and not body
        assert key == keys[0] and submission == accepted["submissionDigest"]
        assert recovered == accepted


def check_review_recovery(observations, result):
    assert len(observations) == 1
    accepted = observations[0]
    for field in ("requestId", "submissionDigest", "policy", "subject"):
        assert accepted[field] == result[field]


def exercise_review_loss(host, service, loss, committed_record, policy, *, timed):
    staff_queue(service, "permits", "permit-office", ["staff"])
    _, seen, (keys, lookups) = loss
    record, reference, admission = submit(service, host, committed_record, 0)
    wait_for(lambda: seen, 90)
    assert len(seen) == 1 and seen[0]["subject"]["id"] == record
    print("Lost Casework creation reply", seen[0]["requestId"], flush=True)
    result = review(service, host, admission, record, "higher", None, policy, timed=timed)
    check_review_recovery(seen, result)
    status = host.completed(admission, "issued", reference)
    check_review_recovery(seen, result)
    check_lookup(keys, lookups, seen[0])
    rows = inspection(service)
    assert len(rows) == 1 and not pending(service)
    check_issued(rows, record, "higher", result, host.output(status)["permit"])
    print("One Casework creation, one recovered original approval and one matching permit")


def exercise_loss(host, service, db, loss, committed_record, policy):
    staff_queue(service, "permits", "permit-office", ["staff"])
    _, seen, release = loss

    record, reference, first = submit(service, host, committed_record, 0)
    [task] = wait_for(lambda: pending(service), 90)
    assert task["subject"]["id"] == record
    assert withdraw(host, first)["reason"] == "withdrawal-pending"
    host.completed(first, "withdrawn", reference)
    path = "/v1/review-requests/" + task["requestId"] + "/result"
    assert service.request("casework", path, "permit-worker")[1]["status"] == "cancelled"
    assert not inspection(service) and not pending(service) and not seen
    print("Withdrawal closed the active owner review before registration", flush=True)

    record, reference, second = submit(service, host, committed_record, 1)
    result = review(service, host, second, record, "higher", None, policy)
    wait_for(lambda: len(seen) == 2, 90)
    # The status API exposes uncertainty but not the internal retry phase.
    # Observe that exact race window on this fresh database, read-only.
    with psycopg.connect(db["RSTACK_DEV_DATABASE_URL"], sslmode="verify-full",
                         sslrootcert=db["RSTACK_DEV_DATABASE_CA"], autocommit=True,
                         options="-c default_transaction_read_only=on") as connection:
        def phase():
            return connection.execute("SELECT phase FROM registry_flow.flow_effects WHERE run_id=%s AND kind='exclusive'",
                                      (second["run"],)).fetchone()

        wait_for(lambda: phase() == ("retryable",), 20)
        response = withdraw(host, second)
        assert response["state"] != "cancelled" and response["reason"] != "withdrawal-pending"
        release.set()
        status = host.completed(second, "issued", reference)
        assert phase() == ("confirmed",)
    permit = host.output(status)["permit"]
    assert_recovery(seen, permit)
    rows = inspection(service)
    assert len(rows) == 1
    check_issued(rows, record, "higher", result, permit)
    assert withdraw(host, second)["receipt"] == status["receipt"]
    assert inspection(service) == rows
    print("Lost issuance response and first receipt read, then confirmed one original permit", flush=True)

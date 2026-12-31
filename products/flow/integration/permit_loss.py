# SPDX-License-Identifier: Apache-2.0
"""Force withdrawal before dispatch, then after losing two genuine BReg replies."""

import http.client
import json
import threading
import uuid
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg

from delivery import digest
from permit_runs import check_issued, inspection, pending, review
from permits import DAY, VENUE, counter_action, read_application
from receiver import wait_for
from reviews import staff_queue
from owner_http import loopback, owner_route
from services import exchange


def observed(key, command, reply):
    assert key
    envelopes = {"observeReceipt", "settleReceipt"}.intersection(command)
    if envelopes:
        assert len(command) == 1
        command = command[envelopes.pop()]
        lookup = True
    else:
        lookup = False
    data = [key, command, reply]
    return lookup, digest(json.dumps(data, sort_keys=True).encode()), reply["results"]["permit"]["recordId"]


def assert_recovery(observations, permit):
    assert len(observations) >= 3
    assert observations[0][0] is False and all(row[0] for row in observations[1:])
    assert all(row[1:] == (observations[0][1], permit) for row in observations)


@contextmanager
def lose_replies(service, *, review_ack=False, cancellations=None, review_delay=None, work_reply=None):
    """Change only delivery of responses to the worker. Keep owner reads direct."""
    owner = loopback(service.origins["casework" if review_ack else "breg"])
    create = "/v1/review-submissions/work"
    seen = []
    keys, lookups = [], []
    release = threading.Event()

    class Transport(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def relay(self):
            path = owner_route(self.path)
            if (path is None or
                    review_ack and not path.path.startswith("/v1/review-") or
                    not review_ack and self.command == "POST" and path.path not in (
                        "/v1/actions/issue_permit", "/v1/actions/issue_permit/target-conditions")):
                self.send_error(403)
                return
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 <= size <= 1024 * 1024 or self.headers.get("Transfer-Encoding"):
                self.send_error(400)
                return
            raw = self.rfile.read(size)
            ignore = {"host", "connection", "content-length", "transfer-encoding"}
            headers = {k: v for k, v in self.headers.items() if k.lower() not in ignore}
            version = None
            if review_delay and self.command == "POST" and path.path == create:
                version = review_delay.before(raw)
            connection = http.client.HTTPConnection(owner.hostname, owner.port, timeout=15)
            try:
                connection.request(self.command, path.geturl(), raw or None, headers)
                response = connection.getresponse()
                data = response.read()
            finally:
                connection.close()
            if version is not None:
                review_delay.after(version, response.status)
            if (cancellations is not None and self.command == "POST"
                    and path.path == "/v1/review-submissions/close" and response.status == 200):
                cancellations.append((path.path, self.headers.get("Idempotency-Key"),
                                      self.headers.get("Registry-Review-Submission-Digest"),
                                      json.loads(raw), json.loads(data)))
                if len(cancellations) == 1:
                    self.close_connection = True
                    return
            if (work_reply and self.command == "POST" and path.path == "/v1/review-submissions/work"
                    and work_reply.after(self.headers.get("Idempotency-Key"), response.status, json.loads(data))):
                self.close_connection = True
                return
            if review_ack and path.path == "/v1/review-submissions/acceptance":
                reply = json.loads(data) if response.status == 200 else {}
                lookups.append((self.command, response.status, self.headers.get("Idempotency-Key"),
                                self.headers.get("Registry-Review-Submission-Digest"), bool(raw),
                                reply.get("accepted")))
            if review_ack and not work_reply and not review_delay and self.command == "POST" and path.path == create:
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
                    # Lose the invocation and the first genuine receipt read.
                    self.close_connection = True
                    return
                # Hold the subsequent lookup so the withdrawal sees an
                # unresolved effect, even when the owner replies immediately.
                if not release.wait(timeout=60):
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
            if review_delay:
                review_delay.release.set()
            server.shutdown()
            thread.join(timeout=5)


def withdraw(host, admission, *, changing=False):
    # A check that brings nothing new must not refuse the order. `changing` is
    # for a run in which something can really happen between the two calls.
    path = admission["statusLink"] + "/commands"
    headers = {"Authorization": "Bearer " + host.env["WITHDRAWER"]}
    for _ in range(10):
        revision = host.status(admission)["revision"]
        command = dict(action="withdraw", commandId=str(uuid.uuid4()), reasonCode="requested",
                       expectedRevision=revision)
        exchange(host.origin, path, host.headers, method="POST", body=command, expected=(403,))
        code, result, _ = exchange(host.origin, path, headers, method="POST", body=command,
                                   expected=(200, 409))
        if code == 409:
            assert changing and result["code"] == "flow.run.changed", result["code"]
            assert host.status(admission)["revision"] > revision
            continue
        assert result == exchange(host.origin, path, headers, method="POST", body=command)[1]
        return result
    raise AssertionError("withdrawal never acquired the current revision")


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


def exercise_review_loss(host, service, loss, committed_record, policy, *, timed, cancellations):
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

    # Withdraw only at the register after Casework has accepted the next review.
    record, reference, admission = submit(service, host, committed_record, 1)
    [task] = wait_for(lambda: pending(service), 90)
    assert task["subject"]["id"] == record and task["subject"]["version"] == "2"
    base = "/v1/review-requests/" + task["requestId"]
    before = service.request("casework", base + "/acceptance", "permit-worker")[1]
    wait_for(lambda: host.status(admission)["occurrences"]["byState"].get("accepted") == 1, 90)
    prior = read_application(service, record)
    assert prior["status"] == "submitted" and prior.get("replacesRevision") is None
    receipt = counter_action(service, "withdraw_application", dict(applicationId=record), "withdraw")
    assert receipt["recordId"] == record and receipt["revision"] == 3
    assert read_application(service, record) == dict(prior, status="withdrawn")
    final = host.completed(admission, "withdrawn", reference)
    assert host.output(final) == {} and host.status(admission)["receipt"] == final["receipt"]
    after = service.request("casework", base + "/acceptance", "permit-worker")[1]
    for field in ("accepted", "createdAt", "dueAt", "recoveryDeadline"):
        assert before.get(field) == after.get(field)
    assert bool(after.get("dueAt")) == timed
    result = service.request("casework", base + "/result", "permit-worker")[1]
    check_review_recovery(seen[1:], result)
    assert result["status"] == "cancelled" and not result.get("outcome")
    assert len(cancellations) == 2 and cancellations[0] == cancellations[1]
    path, key, submission, command, response = cancellations[0]
    assert path == "/v1/review-submissions/close" and key and key == keys[1]
    assert submission == result["submissionDigest"] == response["submissionDigest"]
    assert command == dict(producer="registry", source="events", policy=policy)
    assert response["disposition"] == "cancelled" and response["result"] == result
    assert response["acceptance"]["accepted"] == before["accepted"]
    assert not pending(service) and inspection(service) == rows
    print("Register withdrawal closed the original review once after a lost cancellation reply")


def exercise_loss(host, service, db, loss, committed_record, policy):
    staff_queue(service, "permits", "permit-office", ["staff"])
    _, seen, release = loss

    record, reference, first = submit(service, host, committed_record, 0)
    [task] = wait_for(lambda: pending(service), 90)
    assert task["subject"]["id"] == record
    assert withdraw(host, first, changing=True)["reason"] == "withdrawal-pending"
    host.completed(first, "withdrawn", reference, terminal="cancelled")
    path = "/v1/review-requests/" + task["requestId"] + "/result"
    assert service.request("casework", path, "permit-worker")[1]["status"] == "cancelled"
    assert not inspection(service) and not pending(service) and not seen
    print("Withdrawal closed the active owner review before registration", flush=True)

    record, reference, second = submit(service, host, committed_record, 1)
    endpoint = "/v1/actions/withdraw_application"
    application = dict(applicationId=record)
    conditions = service.request("breg", endpoint + "/target-conditions", "counter",
                                 method="POST", body=dict(input=application))[1]
    result = review(service, host, second, record, "higher", None, policy)
    wait_for(lambda: len(seen) >= 3, 90)
    assert seen[0][0] is False and all(row[0] for row in seen[1:])
    # The register has committed issuance, but Flow has neither reply yet.
    command = dict(input=application, preconditions=conditions["preconditions"])
    for _ in range(2):
        service.request("breg", endpoint, "counter", method="POST", key="late-withdraw",
                        body=command, expected=(412,))
    assert read_application(service, record)["status"] == "issued"
    # The status API exposes uncertainty but not the internal retry phase.
    # Observe that exact race window on this fresh database, read-only.
    with psycopg.connect(db["RSTACK_DEV_DATABASE_URL"], sslmode="verify-full",
                         sslrootcert=db["RSTACK_DEV_DATABASE_CA"], autocommit=True,
                         options="-c default_transaction_read_only=on") as connection:
        def phase():
            return connection.execute("SELECT phase, disposition, evidence FROM registry_flow.flow_effects WHERE run_id=%s AND kind='exclusive'",
                                      (second["run"],)).fetchone()

        # A failed lookup grants no right to repeat the write. Only a
        # verified negative receipt could make the phase retryable.
        assert phase()[:2] == ("unknown", None)
        response = withdraw(host, second, changing=True)
        assert response["state"] != "cancelled" and response["reason"] == "withdrawal-pending"
        assert response["mayHaveArrived"] == dict(requests=1, steps=["issue"])
        release.set()
        status = host.completed(second, "withdrawn", reference, terminal="cancelled")
        assert host.output(status) == {}
        state, disposition, evidence = phase()
        assert (state, disposition) == ("confirmed", "committed")
    permit = evidence["results"]["permit"]["recordId"]
    assert_recovery(seen, permit)
    rows = inspection(service)
    assert len(rows) == 1
    check_issued(rows, record, "higher", result, permit)
    assert withdraw(host, second)["receipt"] == status["receipt"]
    assert inspection(service) == rows
    print("Lost issuance response and first receipt read, then confirmed one original permit", flush=True)

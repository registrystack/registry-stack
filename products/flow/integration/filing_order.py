# SPDX-License-Identifier: Apache-2.0
"""Delay a genuine older create after its read and let a newer filing reach the office."""
import json
from threading import Event

import human_runs as office
import register_runs as register
from projects import read, write
from receiver import wait_for


def amendable(root):
    """Only the human clerk can correct the proposal before settlement."""
    path = root / "breg/registry.yaml"
    model = read(path)
    original = model["actions"]["file_renewal"]
    model["actions"]["amend_renewal"] = register._immediate(
        original["inputs"],
        [register._effect("licence", dict(fromInput="licence"), "patch",
                          **{"proposed-expiry": "proposed-expiry"})],
        targets=[dict(input="licence", when=dict(field="status", equals="filed"))])
    grants = model["accessProfiles"]["licensing_clerk"]["permissions"]["actions"]
    grants.append(register._grant("amend_renewal", "licence"))
    write(path, model)


class Delay:
    def __init__(self):
        self.held = Event()
        self.release = Event()
        self.replies = []

    def before(self, raw):
        subject = json.loads(raw)["subject"]
        version = int(subject["version"])
        assert version in (2, 3)
        if version == 2:
            self.held.set()
            assert self.release.wait(120)
        return version

    def after(self, version, status):
        self.replies.append((version, status))


def exercise(host, service, committed_record, delay, policy):
    office.staff_office(service)
    number, category, initial = register.CASES[0]
    corrected = "2030-07-29"
    record = register.file_renewal(service, number, category, initial)
    _, reference, first = committed_record(service, host.hook["eventType"], 0)
    assert first == 2
    older = host.admitted(reference)

    def pending():
        return service.request("casework", "/v1/review-tasks?queue=licensing", "staff")[1]["items"]

    try:
        assert delay.held.wait(90)
        assert not pending()
        path = "/v1/actions/amend_renewal"
        target = dict(licenceId=record)
        terms = service.request("breg", path + "/target-conditions", "clerk", method="POST",
                                body=dict(input=target))[1]
        change = dict(input=dict(**target, proposedExpiry=corrected), preconditions=terms["preconditions"])
        receipt = service.request("breg", path, "clerk", method="POST", key="amend", body=change)[1]
        assert receipt["results"]["licence"]["revision"] == 3
        _, newer_reference, second = committed_record(service, host.hook["eventType"], 1)
        assert second == 3
        [current] = wait_for(lambda: [r for r in host.lookup(newer_reference) if r["run"] != older["run"]], 90)
        [task] = wait_for(pending, 90)
        assert task["subject"]["id"] == record and task["subject"]["version"] == "3"
    finally:
        delay.release.set()
    wait_for(lambda: any(v == 2 for v, _ in delay.replies), 60)
    assert (3, 201) in delay.replies
    assert all(code == 409 for v, code in delay.replies if v == 2)
    assert [task] == pending()
    result = office.decide(service, policy,
                           dict(registrationNumber=number, currentExpiry=register.CURRENT, newExpiry=corrected),
                           dict(type="approve", outcome="renew"))
    assert task["requestId"] == result["requestId"]
    host.completed(current, "done", None)
    row = register.inspect_licence(service, record)
    assert int(row["revisionId"]) == 4 and row["domainData"]["currentExpiry"] == corrected
    assert row["domainData"]["approvalRequestId"] == task["requestId"]
    assert row["domainData"]["approvalResultId"] == result["resultId"]
    assert not pending()
    status = host.status(older)
    assert not status["receipt"] and status["state"] in ("waiting", "blocked")
    print("Newer filing settled once. Casework refused the delayed request, retaining the current task.")

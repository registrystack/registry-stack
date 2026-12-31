# SPDX-License-Identifier: Apache-2.0
"""Delay the review request of an older filing until a newer one is in review and written."""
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
        subject = json.loads(raw)["request"]["subject"]
        version = int(subject["version"])
        assert version in (2, 3)
        if version == 2:
            self.held.set()
            assert self.release.wait(120)
        return version

    def after(self, version, status):
        self.replies.append((version, status))


def renewals(service):
    """The revision of each renewal that the register committed."""
    import hosted

    with hosted.register_observer(service) as registry:
        return [revision for revision, in registry.execute(
            "SELECT r.target_record_revision FROM registry_internal.registry_immediate_action_results r "
            "JOIN registry_internal.registry_immediate_action_applications a USING(key_reference, action_id) "
            "WHERE r.action_id='renew_licence'").fetchall()]


def check_outdated(status, writes):
    """An approval of an earlier revision holds its run, and the register gets no request for it."""
    assert (status["state"], status["reason"], status["nextAction"]) == (
        "blocked", "record-changed", "operator-cancel"), (status["state"], status["reason"], status["nextAction"])
    assert not status["receipt"] and not status["outcome"]
    # The renewal is reserved. Nothing was prepared or handed to the register.
    assert writes == [("record-changed", True, False, None)], writes


def outdated(host, db, admission):
    def stopped():
        status = host.status(admission)
        assert status["state"] not in ("completed", "failed", "cancelled"), status["state"]
        return status if status["state"] == "blocked" else None

    status = wait_for(stopped, 90)
    check_outdated(status, db.execute(
        "SELECT reason, first_handed_at IS NULL, request->'protected' ? 'prepared', disposition "
        "FROM registry_flow.flow_effects WHERE run_id=%s AND request #>> '{call,step}'='renew'",
        (admission["run"],)).fetchall())
    return status


def exercise(host, service, committed_record, delay, policy):
    from permit_runs import ledger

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
        [newer] = wait_for(pending, 90)
        assert newer["subject"]["id"] == record and newer["subject"]["version"] == "3"
    finally:
        delay.release.set()
    # The delayed request opens work of its own. A repeated send recovers that work.
    tasks = wait_for(lambda: found if len(found := pending()) == 2 else None, 60)
    delayed, = [task for task in tasks if task["requestId"] != newer["requestId"]]
    assert newer in tasks and delayed["taskId"] != newer["taskId"]
    # Both name the same record. Each digest covers the content of its own revision.
    assert delayed["subject"] == dict(newer["subject"], version="2", digest=delayed["subject"]["digest"])
    assert delayed["subject"]["digest"] != newer["subject"]["digest"]
    wait_for(lambda: {v for v, code in delay.replies if code == 201} == {2, 3}, 60)
    for version in (2, 3):
        codes = sorted(code for v, code in delay.replies if v == version)
        assert codes[-1] == 201 and set(codes[:-1]) <= {200}, (version, codes)

    display = dict(registrationNumber=number, currentExpiry=register.CURRENT)
    approve = dict(type="approve", outcome="renew")
    result = office.decide(service, policy, dict(display, newExpiry=corrected), approve,
                           request_id=newer["requestId"])
    host.completed(current, "done", None)

    def written():
        row = register.inspect_licence(service, record)
        data = row["domainData"]
        assert int(row["revisionId"]) == 4 and data["status"] == "renewed" and data["currentExpiry"] == corrected
        assert (data["approvalRequestId"], data["approvalResultId"]) == (newer["requestId"], result["resultId"])
        assert renewals(service) == [4]
        return row

    row = written()
    assert [delayed] == pending()
    late = office.decide(service, policy, dict(display, newExpiry=initial), approve, people=("relief",),
                         request_id=delayed["requestId"])
    assert late["resultId"] != result["resultId"]
    with ledger(host) as db:
        outdated(host, db, older)
    assert written() == row and not pending()
    print("Newer filing written once. The approval of the delayed older one reached no register.", flush=True)

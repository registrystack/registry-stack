# SPDX-License-Identifier: Apache-2.0
"""Drive the untimed permit from a counter submission to a real owner readback."""

import time

from delivery import PRIVATE, reject_leaks
from permits import DAY, VENUE, counter_action, read_application
from projects import read
from reviews import staff_queue


def check_context(snapshot, band):
    assert snapshot == dict(venue=VENUE, day=DAY, band=band)


def check_issued(rows, record, band, result, permit_id):
    matching = [row for row in rows if row["domainData"]["applicationId"] == record]
    assert len(matching) == 1
    assert matching[0]["recordId"] == permit_id
    assert matching[0]["domainData"] == dict(applicationId=record, band=band,
                                             approvalRequestId=result["requestId"],
                                             approvalResultId=result["resultId"])


def pending(service):
    return service.request("casework", "/v1/review-tasks?queue=permits", "staff")[1]["items"]


def inspection(service):
    items = service.request("breg", "/v1/records/permits?accessProfile=inspector", "inspector")[1]["items"]
    return [row.get("data", row) for row in items]


def review(service, host, admission, record, band, reason, policy):
    end = time.monotonic() + 90
    while not (tasks := pending(service)):
        if time.monotonic() >= end:
            raise TimeoutError("no review task")
        state = host.status(admission)
        if state["state"] in ("blocked", "failed", "completed"):
            raise AssertionError(f"run stopped before review ({state['reason']})")
        time.sleep(.5)
    [task] = tasks
    assert task["subject"]["id"] == record
    request = task["requestId"]
    path = "/v1/review-tasks/" + task["taskId"]
    key = task["taskId"]
    result_path = "/v1/review-requests/" + request + "/result"
    service.request("casework", result_path, "permit-worker", expected=(202,))
    claim = service.request("casework", path + "/claim", "staff", method="POST",
                            key="claim-" + key, revision=task["revision"])[1]
    evidence = service.request("casework", path + "/context", "staff")[1]
    assert evidence["policy"] == policy
    subject = evidence["subject"]
    assert (subject["id"], subject["source"], subject["type"], subject["version"]) == (
        record, "events", "application", "2")
    check_context(evidence["context"]["snapshot"], band)
    reject_leaks(evidence, "socialLevel", "submitterIssuer", "submitterSubject")
    decision = (dict(type="approve", outcome="approved") if reason is None else
                dict(type="reject", outcome="rejected", reason=PRIVATE, publicReason=reason))
    for _ in range(2):
        service.request("casework", path + "/decisions", "staff", method="POST",
                        key="decide-" + key, revision=claim["revision"], body={"decision": decision},
                        expected=(204,))
    result = service.request("casework", result_path, "permit-worker")[1]
    assert result == service.request("casework", result_path, "permit-worker")[1]
    assert result["subject"] == subject and result["policy"] == policy and result["requestId"] == request
    assert result["status"] == result["outcome"] == decision["outcome"]
    assert result.get("publicReason") == reason
    reject_leaks(result, PRIVATE)
    print("Casework readback", request, result["resultId"], result["submissionDigest"], flush=True)
    return result


def exercise_permits(host, service, committed_record, policy):
    assert read(service.source / "dev.yaml")["issuer"] == "https://identity.municipal.example.test"
    staff_queue(service, "permits", "permit-office", ["staff", "relief"])
    assert not inspection(service)
    total = 0
    for index, (level, band, reason, expected) in enumerate([
        (3, "higher", None, "issued"),
        (2, "lower", None, "issued"),
        (None, None, None, "needs_information"),
        (6, None, None, "unlisted"),
        (4, "higher", "a" * 129, "refused"),
        (5, "higher", "𐍈" * 500, "refused"),
    ]):
        form = dict(venue=VENUE, day=DAY)
        draft = counter_action(service, "save_draft", form, f"draft-{index}")
        record = draft["recordId"]
        assert draft["revision"] == 1
        form.update(applicationId=record)
        if level is not None:
            form["socialLevel"] = level
        submitted = counter_action(service, "submit_application", form, f"submit-{index}")
        assert submitted["revision"] == 2
        original = read_application(service, record)
        assert original["status"] == "submitted" and original["submitterSubject"] == "counter"
        assert original.get("replacesRevision") is None and original.get("socialLevel") == level
        event, reference, revision = committed_record(service, host.hook["eventType"], index)
        assert revision == 2
        print("Submitted application", record, "event", event, flush=True)
        admission = host.admitted(reference)
        result = None
        if band:
            result = review(service, host, admission, record, band, reason, policy)
        final = host.completed(admission, expected, reference)
        reject_leaks(final, VENUE, DAY, PRIVATE, "socialLevel")
        rows = inspection(service)
        status = read_application(service, record)["status"]
        if expected == "issued":
            total += 1
            assert status == "issued"
            output = host.output(final)
            check_issued(rows, record, band, result, output["permit"])
            print("Verified permit", output["permit"], band, flush=True)
        else:
            assert status == "submitted"
            assert all(row["domainData"]["applicationId"] != record for row in rows)
            if reason is not None:
                assert host.output(final) == {"reason": reason}
                print("Exact public reason bytes", len(reason.encode()), flush=True)
        assert len(rows) == total
        assert not pending(service)

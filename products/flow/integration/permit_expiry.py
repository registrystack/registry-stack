# SPDX-License-Identifier: Apache-2.0
"""Check a late decision against a real Casework guard while Flow is offline."""

import time
import uuid
from datetime import datetime

from delivery import reject_leaks
from permit_runs import check_context, check_issued, deadline, inspection, pending
from permits import DAY, VENUE, counter_action, read_application
from receiver import wait_for
from reviews import staff_queue
from services import exchange


def check_receipt(binding, result):
    assert result["resultId"]
    for key in ("requestId", "subject", "policy", "submissionDigest"):
        assert result[key] == binding["accepted"][key]


def check_expiry(binding, result):
    check_receipt(binding, result)
    assert result["status"] == "expired" and not result.get("outcome")
    assert datetime.fromisoformat(result["completedAt"]) >= datetime.fromisoformat(binding["dueAt"])


def check_approval(binding, result):
    check_receipt(binding, result)
    assert result["status"] == result["outcome"] == "approved"
    parse = datetime.fromisoformat
    assert parse(binding["createdAt"]) <= parse(result["completedAt"]) < parse(binding["dueAt"])


def shift(stamp, seconds):
    next_stamp = stamp.with_suffix(".new")
    next_stamp.write_text(f"{seconds:+d}\n")
    next_stamp.replace(stamp)


def recheck_command(blocked):
    assert blocked["state"] == "blocked" and blocked["reason"] == "execution-interrupted"
    assert blocked["nextAction"] == "operator-reconcile" and not blocked["receipt"]
    return dict(action="reconcile", commandId=str(uuid.uuid4()), reasonCode="incident",
                expectedRevision=blocked["revision"])


def recover(host, admission):
    def interrupted():
        state = host.status(admission)
        assert not state["receipt"]
        return state if state["state"] == "blocked" else None

    blocked = wait_for(interrupted, 40)
    command = recheck_command(blocked)
    path = admission["statusLink"] + "/commands"
    exchange(host.origin, path, host.headers, method="POST", body=command, expected=(403,))
    headers = {"Authorization": "Bearer " + host.env["RECONCILER"]}
    result = exchange(host.origin, path, headers, method="POST", body=command)[1]
    assert result["run"] == blocked["run"] and result["reason"] == "reconciling"
    assert exchange(host.origin, path, headers, method="POST", body=command)[1] == result
    print("Operator reconciled interrupted execution", blocked["run"], blocked["revision"], flush=True)


def exercise_expiry(host, owners, committed_record, policy, serve, stamp, *, delayed_wake=False, margin=None):
    with serve():
        staff_queue(owners, "permits", "permit-office", ["staff", "relief"] if delayed_wake else ["staff"])
        form = dict(venue=VENUE, day=DAY)
        record = counter_action(owners, "save_draft", form, "draft")["recordId"]
        submit = dict(form, applicationId=record, socialLevel=3)
        counter_action(owners, "submit_application", submit, "submit")
        _, reference, revision = committed_record(owners, host.hook["eventType"], 0)
        assert revision == 2
        admission = host.admitted(reference)
        [task] = wait_for(lambda: pending(owners), 90)
        request = task["requestId"]
        path = "/v1/review-tasks/" + task["taskId"]
        claim = owners.request("casework", path + "/claim", "staff", method="POST",
                               revision=task["revision"], key="claim")[1]
        context = owners.request("casework", path + "/context", "staff")[1]
        check_context(context["context"]["snapshot"], "higher")
        assert context["subject"]["id"] == record and context["subject"]["version"] == "2"
        assert context["policy"] == policy
        base = "/v1/review-requests/" + request

        def producer(suffix, **options):
            return owners.request("casework", base + suffix, "permit-worker", **options)[1]

        receipt = producer("/acceptance")
        binding = deadline(receipt, request, policy, context["subject"])
        producer("/expire", method="POST", body=binding, expected=(202,))
        producer("/result", expected=(202,))
        def waiting():
            state = host.status(admission)
            return state if state["state"] == "waiting" and state["checkExpectedAt"] else None

        pending_run = wait_for(waiting, 60)
        assert not inspection(owners)
    # A stopped worker cannot observe a decision or race the officer here.
    decision = dict(decision=dict(type="approve", outcome="approved"))
    if delayed_wake:
        released = owners.request("casework", path + "/release", "staff", method="POST",
                                  revision=claim["revision"], key="release")[1]
        relief = owners.request("casework", path + "/claim", "relief", method="POST",
                                revision=released["revision"], key="cover")[1]
        assert relief["requestId"] == request
        assert owners.request("casework", path + "/context", "relief")[1]["context"] == context["context"]
        owners.request("casework", path + "/decisions", "staff", method="POST", key="stale",
                       revision=claim["revision"], body=decision, expected=(403, 404, 409, 412))
        assert producer("/acceptance") == receipt
        producer("/result", expected=(202,))
        owners.request("casework", path + "/decisions", "relief", method="POST", key="on-time",
                       revision=relief["revision"], body=decision, expected=(204,))
        original = producer("/result")
        check_approval(binding, original)
    shift(stamp, 2592001)
    if not delayed_wake:
        owners.request("casework", path + "/decisions", "staff", method="POST", key="late",
                       revision=claim["revision"], body=decision, expected=(404,))
    result = producer("/result")
    if delayed_wake:
        assert result == original
    else:
        check_expiry(binding, result)
    assert producer("/expire", method="POST", body=binding) == result
    assert not pending(owners)
    print("Casework", result["status"], request, result["resultId"], binding["dueAt"],
          result["completedAt"], flush=True)
    if margin is not None:
        expected = datetime.fromisoformat(pending_run["checkExpectedAt"]).timestamp()
        time.sleep(max(0, expected + margin + 2 - time.time()))
    with serve():
        if margin is not None:
            recover(host, admission)
        final = host.completed(admission, "issued" if delayed_wake else "timed_out", reference)
        reject_leaks(final, VENUE, DAY, "socialLevel")
        assert producer("/result") == result
        if delayed_wake:
            rows = inspection(owners)
            assert len(rows) == 1
            check_issued(rows, record, "higher", result, host.output(final)["permit"])
            print("Original on-time approval survived reassignment and delayed observation")
        else:
            assert read_application(owners, record)["status"] == "submitted"
            assert not inspection(owners)
            print("Late decision refused, owner expiry survived a Flow outage, no permit")

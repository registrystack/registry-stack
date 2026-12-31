# SPDX-License-Identifier: Apache-2.0
"""Check a late decision against a real Casework guard while Flow is offline."""

import re
import time
from datetime import datetime, timedelta, timezone

from delivery import reject_leaks
from hosted import owner_observer
from permit_runs import (accepted_review, check_context, check_issued, check_review_kept, deadline,
                         inspection, ledger, pending)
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


def late_checks(host):
    """How many checks this worker started later than the permitted delay."""
    text = exchange(host.origin, "/metrics", host.headers)[1].decode()
    [count] = re.findall(r"^flow_late_checks_total (\d+)$", text, re.M)
    return int(count)


def between_looks(status, now):
    """A moment to stop Flow without cutting off a look at the office."""
    ready = accepted_review(status)
    if ready and datetime.fromisoformat(ready["checkExpectedAt"]) - now >= timedelta(seconds=1):
        return ready
    return None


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
        pending_run = wait_for(lambda: accepted_review(host.status(admission)), 60)
        assert datetime.fromisoformat(pending_run["checkExpectedAt"]) <= datetime.fromisoformat(binding["dueAt"])
        check_review_kept(host, admission, binding["dueAt"])
        assert not inspection(owners)
        if margin is not None:
            wait_for(lambda: between_looks(host.status(admission), datetime.now(timezone.utc)), 60)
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
        # Flow may have looked once more before it stopped. Its ledger has the last appointment.
        with ledger(host) as db:
            [(expected,)] = db.execute("SELECT check_expected_at FROM registry_flow.flow_runs WHERE run_id=%s",
                                       (admission["run"],)).fetchall()
        time.sleep(max(0, expected.timestamp() + margin + 2 - time.time()))
    with serve():
        final = host.completed(admission, "issued" if delayed_wake else "timed_out", reference)
        reject_leaks(final, VENUE, DAY, "socialLevel")
        assert producer("/result") == result and producer("/acceptance")["accepted"] == receipt["accepted"]
        # The run finished without a person, on the one request from before the outage.
        check_review_kept(host, admission, binding["dueAt"])
        with owner_observer(owners, "casework") as db:
            assert db.execute("SELECT request_id::text FROM casework_review_requests").fetchall() == [(request,)]
        if margin is not None:
            late = late_checks(host)
            assert late >= 1
            print("Run went on by itself after a pause beyond the permitted delay, late checks", late, flush=True)
        if delayed_wake:
            rows = inspection(owners)
            assert len(rows) == 1
            check_issued(rows, record, "higher", result, host.output(final)["permit"])
            print("Original on-time approval survived reassignment and delayed observation")
        else:
            assert read_application(owners, record)["status"] == "submitted"
            assert not inspection(owners)
            print("Late decision refused, owner expiry survived a Flow outage, no permit")

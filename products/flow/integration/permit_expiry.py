# SPDX-License-Identifier: Apache-2.0
"""Check a late decision against a real Casework guard while Flow is offline."""

from datetime import datetime

from delivery import reject_leaks
from permit_runs import check_context, deadline, inspection, pending
from permits import DAY, VENUE, counter_action, read_application
from receiver import wait_for
from reviews import staff_queue


def check_expiry(binding, result):
    assert result["status"] == "expired" and result["resultId"] and not result.get("outcome")
    for key in ("requestId", "subject", "policy", "submissionDigest"):
        assert result[key] == binding["accepted"][key]
    assert datetime.fromisoformat(result["completedAt"]) >= datetime.fromisoformat(binding["dueAt"])


def exercise_expiry(host, owners, committed_record, policy, serve, stamp):
    with serve():
        staff_queue(owners, "permits", "permit-office", ["staff"])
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

        binding = deadline(producer("/acceptance"), request, policy, context["subject"])
        producer("/expire", method="POST", body=binding, expected=(202,))
        producer("/result", expected=(202,))
        wait_for(lambda: host.status(admission)["state"] == "waiting", 60)
        assert not inspection(owners)
    # Only the disposable owner cluster uses this clock. Keep Flow offline
    # until Casework has refused the officer and recorded a terminal result.
    next_stamp = stamp.with_suffix(".new")
    next_stamp.write_text("+2592001\n")
    next_stamp.replace(stamp)
    owners.request("casework", path + "/decisions", "staff", method="POST", key="late",
                   revision=claim["revision"], body=dict(decision=dict(type="approve", outcome="approved")),
                   expected=(404,))
    result = producer("/result")
    check_expiry(binding, result)
    assert producer("/expire", method="POST", body=binding) == result
    assert not pending(owners)
    print("Casework expired", request, result["resultId"], binding["dueAt"], result["completedAt"],
          flush=True)
    with serve():
        final = host.completed(admission, "timed_out", reference)
        reject_leaks(final, VENUE, DAY, "socialLevel")
        assert producer("/result") == result
        assert read_application(owners, record)["status"] == "submitted"
        assert not inspection(owners)
        print("Late decision refused, owner expiry survived a Flow outage, no permit")

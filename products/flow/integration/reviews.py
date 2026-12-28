# SPDX-License-Identifier: Apache-2.0
"""Read Casework as the requester and reviewer using distinct, scoped credentials."""

import json
import uuid

from delivery import NAME, PHONE, PRIVATE, PUBLIC, digest, reject_leaks
from projects import read


def staff_queue(service, queue, team, people, *, revision=0):
    issuer = read(service.source / "dev.yaml")["issuer"]
    return service.request("casework", "/v1/directory/bootstrap", "administrator",
                           method="POST", key="staff-" + queue, revision=revision, body={
                               "teamId": team, "queueId": queue, "supervisors": [],
                               "staff": [dict(issuer=issuer, subject=person) for person in people],
                           })[1]["revision"]


def review(service, outcome):
    worker, staff = "certificate-worker", "staff"
    snapshot = {"name": NAME}
    reference = "certificate-" + outcome
    subject = dict(source="counter", type="application", id=reference, version=str(uuid.uuid4()),
                   digest=digest(json.dumps(snapshot, separators=(",", ":")).encode()))
    request = dict(policy={"id": "certificate"}, subject=subject, requesterReference=reference,
                   context=dict(mode="submitted", snapshot=snapshot))

    def call(path, person, **options):
        return service.request("casework", "/v1/" + path, person, **options)[1]

    def create(status):
        return call("review-requests", worker, method="POST", key=reference, expected=(status,),
                    body=request)

    accepted = create(201)
    assert accepted == create(200)
    assert accepted["subject"] == subject
    assert accepted["policy"] == dict(
        id="certificate", version="1",
        digest="sha256:a0767c5df180a84708569851b415d0c3fb231880c601a88ac940aa0b71300b88",
    )
    request_id = accepted["requestId"]
    result = f"review-requests/{request_id}/result"
    call(result, worker, expected=(202,))
    items = call("review-tasks?queue=certificates", staff)["items"]
    [task] = [entry for entry in items if entry["requestId"] == request_id]
    path = "review-tasks/" + task["taskId"]
    claim = call(path + "/claim", staff, method="POST", key="claim-" + outcome,
                 revision=task["revision"])
    evidence = call(path + "/context", staff)
    assert evidence["context"]["snapshot"] == snapshot
    assert evidence["subject"] == subject
    assert evidence["policy"] == accepted["policy"]
    reject_leaks(evidence, PHONE, PRIVATE)
    decision = dict(type="approve", outcome=outcome)
    if outcome == "rejected":
        decision.update(type="reject", reason=PRIVATE, publicReason=PUBLIC)
    call(path + "/decisions", staff, method="POST", key="decide-" + outcome,
         revision=claim["revision"], body=dict(decision=decision), expected=(204,))
    answer = call(result, worker)
    assert all(answer[key] == accepted[key] for key in (
        "requestId", "policy", "subject", "submissionDigest"))
    assert answer["outcome"] == answer["status"] == outcome
    assert answer.get("publicReason") == (PUBLIC if outcome == "rejected" else None)
    assert call(result, worker) == answer
    reject_leaks(answer, PRIVATE, PHONE, NAME)
    return answer


def exercise(service):
    staff_queue(service, "certificates", "certificate-office", ["staff"])
    approved = review(service, "approved")
    rejected = review(service, "rejected")
    assert approved["resultId"] != rejected["resultId"]
    assert approved["policy"] == rejected["policy"]
    print("Casework approval, refusal and producer readback passed", flush=True)

# SPDX-License-Identifier: Apache-2.0
"""Verify exactly which office answers the checked review consumed."""

import json
import shutil
from copy import deepcopy
from datetime import datetime, timedelta
from pathlib import Path

import psycopg

from delivery import check_pdf, digest, reject_leaks, store
from permit_runs import inspection
from permits import DAY, VENUE, counter_action, read_application
from projects import read, write
from receiver import wait_for
from reviews import staff_queue

PINS = {
    "breg.events": "679a55b9d5098fd9ff4e38ea11d70ed86691a46c174eb22dd7115630b53a35cb",
    "casework.municipal": "f284425210f7056bbe1cd845f063c52ca42b2cde35e0afc9e7e4717395a45e6a",
}
PACKAGE = "sha256:89e2ffbabe4c67fa9f1e133fa821e7b536541d68967f3c44369a3cf5f8e6e4da"
REVIEW = dict(id="street_event", version="2",
              digest="sha256:174947b1aeaf5451ba812f58fdc9fdcbb09233a33aa192d38c833526ddd5352a")
ANSWERS = {
    "places": dict(id="public_places", version="1",
                   digest="sha256:d61edbf661695dc8100e231dc363263e28f564e2b6db22461c2c5fd1c6040ee3"),
    "fire": dict(id="fire_safety", version="1",
                 digest="sha256:d88936ccf8b6ec6ed2b3061fd6095422a923741b25f022934dab6a8c45c33400"),
}


def office_project(root, resources):
    """Keep the original provider bytes, decision table and two connections."""
    project = root / "offices"
    base = resources.parent / "permit"
    manifest = read(base / "flow.yaml")
    manifest["project"]["version"] = "2"
    manifest["processes"]["request"] = manifest["processes"].pop("permit_issue")
    manifest["scripts"] = dict(capacity=dict(
        runtime="rhai", file="scripts/capacity.rhai",
        inputs=dict(attendance=dict(type="integer", minimum=1, maximum=10000, basis="confirmed"),
                    capacity=dict(type="integer", minimum=0, maximum=10000, basis="confirmed")),
        outputs=dict(status=dict(type="code", codes=["safe", "exceeded"]))))
    write(project / "flow.yaml", manifest)
    shutil.copytree(resources / "scripts", project / "scripts")
    shutil.copytree(resources / "examples", project / "examples")
    shutil.copytree(base / "decisions", project / "decisions")
    (project / "processes").mkdir()
    shutil.copyfile(Path(__file__).with_name("offices.bpmn"), project / "processes/issue.bpmn")
    providers = project / "contracts/providers"
    providers.mkdir(parents=True)
    for identity in manifest["connections"].values():
        name = identity + ".json"
        shutil.copyfile(resources / "contracts/providers" / name, providers / name)
    return project


def decide(service, host, run, record, queue, person, policy, display, decision, days=None):
    def pending():
        tasks = service.request("casework", "/v1/review-tasks?queue=" + queue, person)[1]["items"]
        if not tasks:
            status = host.status(run)
            assert status["state"] not in ("blocked", "failed", "completed"), (queue, status["reason"])
        return tasks

    [task] = wait_for(pending, 90)
    path = "/v1/review-tasks/" + task["taskId"]
    request = "/v1/review-requests/" + task["requestId"]
    claim = service.request("casework", path + "/claim", person, method="POST",
                            key="claim-" + task["taskId"], revision=task["revision"])[1]
    context = service.request("casework", path + "/context", person)[1]
    receipt = service.request("casework", request + "/acceptance", "permit-worker")[1]
    accepted = receipt["accepted"]
    assert accepted["requestId"] == task["requestId"]
    assert accepted["policy"] == context["policy"] == policy
    subject = accepted["subject"]
    assert subject == context["subject"] == task["subject"]
    assert (subject["source"], subject["type"], subject["id"], subject["version"]) == (
        "events", "application", record, "2")
    assert context["context"]["snapshot"] == display
    reject_leaks(context, "socialLevel", "submitterSubject", "submissionDigest", "resultId")
    if days:
        start, due = (datetime.fromisoformat(receipt[k]) for k in ("createdAt", "dueAt"))
        assert due - start == timedelta(days=days)
    else:
        assert receipt.get("dueAt") is None
    service.request("casework", path + "/decisions", person, method="POST",
                    key="decide-" + task["taskId"], revision=claim["revision"],
                    body=dict(decision=decision), expected=(204,))
    result = service.request("casework", request + "/result", "permit-worker")[1]
    for field in ("policy", "requestId", "subject", "submissionDigest"):
        assert result[field] == accepted[field]
    assert result["outcome"] == decision["outcome"]
    if days:
        assert result["status"] == "answered" and result["result"] == decision["result"]
        assert start <= datetime.fromisoformat(result["completedAt"]) < due
    else:
        assert result["status"] == "approved"
    return result


def check_answers(actual, places, fire):
    assert actual == {
        answer["policy"]["id"]: {key: answer[key] for key in ("requestId", "resultId", "submissionDigest")}
        for answer in (places, fire)
    }


def check_receipts(db, run, places, fire, other, review):
    # Read only the protected submission, work identities and committed
    # publication projection. None is available to the status-only caller.
    with psycopg.connect(db["RSTACK_DEV_DATABASE_URL"], sslmode="verify-full",
                         sslrootcert=db["RSTACK_DEV_DATABASE_CA"],
                         options="-c default_transaction_read_only=on") as conn:
        assert conn.pgconn.ssl_in_use
        questions = conn.execute(
            "SELECT request #>> '{call,step}' AS local_step, evidence #>> '{result,requestId}', evidence #> '{request,request,work}' "
            "FROM registry_flow.flow_effects WHERE run_id=%s AND kind='answer' AND phase='confirmed' ORDER BY local_step",
            (run["run"],)).fetchall()
        assert questions == [
            ("fire", fire["requestId"], dict(procedure="request", step="fire", round=1)),
            ("places", places["requestId"], dict(procedure="request", step="places", round=1)),
            ("second", other["requestId"], dict(procedure="request", step="second", round=1)),
        ]
        [submission] = conn.execute(
            "SELECT evidence->'request' "
            "FROM registry_flow.flow_effects WHERE run_id=%s AND request #>> '{call,step}'='review' AND phase='confirmed'",
            (run["run"],)).fetchone()
        check_answers(submission["request"]["context"]["snapshot"]["answers"], places, fire)
        identity = dict(producer="registry", sourceNamespace="events", request=submission)
        encoded = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        assert digest(encoded) == review["submissionDigest"]
        return submission, conn.execute(
            "SELECT phase, output, evidence FROM registry_flow.flow_effects WHERE run_id=%s AND kind='exclusive'",
            (run["run"],)).fetchall()


def check_register_refusals(service, record, submission, review, other, permits):
    # Flow stopped at the capacity check. The approved filing is still current,
    # so these independent register calls can change just the answer references.
    def application():
        path = f"/v1/records/applications/{record}?accessProfile=permit_review_attendance"
        return service.request("breg", path, "read-worker")[1]["data"]

    def post(suffix, body, **options):
        path = "/v1/actions/issue_permit" + suffix + "?accessProfile=permit_issuer"
        return service.request("breg", path, "issue-worker", method="POST", body=body, **options)[1]

    original = application()
    assert original["revisionId"] == review["subject"]["version"] == "2"
    assert original["domainData"]["status"] == "submitted"
    target = dict(applicationId=record)
    conditions = post("/target-conditions", dict(input=target))
    snapshot = submission["request"]["context"]["snapshot"]
    fields = {k: snapshot["display"][k] for k in ("band", "site", "access", "capacity", "conditions")}
    places = snapshot["answers"]["public_places"]
    second = {k: other[k] for k in ("requestId", "resultId", "submissionDigest")}
    # The second Fire answer has the same policy and values. Only the original
    # envelope matches the digest confirmed by the approval authority.
    for name, answers, status, code in (
        ("missing", dict(public_places=places), 412, "precondition.failed"),
        ("duplicate", dict(public_places=places, fire_safety=places), 412, "precondition.failed"),
        ("substituted", dict(public_places=places, fire_safety=second), 503, "service.unavailable"),
    ):
        changed = deepcopy(submission)
        changed["request"]["context"]["snapshot"]["answers"] = answers
        inputs = dict(**target, **fields, approvalRequestId=review["requestId"],
                      approvalResultId=review["resultId"], approvalSubmission=json.dumps(changed))
        command = dict(input=inputs, preconditions=conditions["preconditions"])
        key = "refuse-" + name
        assert post("", command, key=key, expected=(status,))["code"] == code
        absent = post("", dict(observeReceipt=command), key=key, expected=(409,))
        assert absent["code"] == "action.receipt-absent"
        assert application() == original and inspection(service) == permits
    result = f"/v1/review-requests/{review['requestId']}/result"
    assert service.request("casework", result, "permit-worker")[1] == review
    print("Register refused missing, duplicate and substituted answers without a write", flush=True)


def check_document(service, output):
    # Independent owner probes using the existing fixture identities. Flow's
    # two connections do not include Document Generation or document custody.
    data = {field: output[field] for field in ("permit", "capacity", "conditions")}
    _, pdf, headers = service.request("document-generation", "/v1/render/permit", "document-generation-reader", method="POST",
                                      body=dict(locale="en", issuedAt=output["issuedAt"], data=data))
    assert headers["X-Registry-Pdf-Digest"] == digest(pdf)
    check_pdf(pdf, data["permit"], str(data["capacity"]), data["conditions"])
    store(service, pdf)  # Requires a matching grant and byte-for-byte authorised download.


def exercise_offices(host, service, db, committed_record, *, recovery=None):
    revision = 0
    for queue, team, person in (("places", "places-office", "places"), ("fire", "fire-office", "fire"),
                                ("permits", "permit-office", "staff")):
        revision = staff_queue(service, queue, team, [person], revision=revision)
    question = dict(venue=VENUE, day=DAY)
    site = dict(site="free")
    safety = dict(access="clear", capacity=240, conditions="Keep the east exit open")
    assert not inspection(service)
    for index, attendance in enumerate((240, 500)):
        before = inspection(service)
        record = counter_action(service, "save_draft", question, f"draft-{index}")["recordId"]
        inputs = dict(question, applicationId=record, socialLevel=3, attendance=attendance)
        submitted = counter_action(service, "submit_application", inputs, f"submit-{index}")
        _, reference, revision = committed_record(service, host.hook["eventType"], index)
        assert submitted["revision"] == revision == 2
        run = host.admitted(reference)

        def answer(office, days, fields):
            return decide(service, host, run, record, office, office, ANSWERS[office], question,
                          dict(type="answer", outcome="found", result=fields), days)

        places = answer("places", 2, site)
        fire = answer("fire", 3, safety)
        other = answer("fire", 3, safety)
        assert other["requestId"] != fire["requestId"] and other["resultId"] != fire["resultId"]
        assert other["submissionDigest"] != fire["submissionDigest"]
        display = dict(question, attendance=attendance, band="higher", **site, **safety)
        review = decide(service, host, run, record, "permits", "staff", REVIEW, display,
                        dict(type="approve", outcome="approved"))
        assert all(item["subject"] == review["subject"] for item in (places, fire, other))
        if index == 0:
            final = host.completed(run, "issued", reference)
            _, [(phase, output, evidence)] = check_receipts(db, run, places, fire, other, review)
            assert phase == "confirmed" and output["status"] == "committed"
            [row] = inspection(service)
            assert row["recordId"] == output["permit"] == host.output(final)["permit"]
            assert row["domainData"] == dict(applicationId=record, band="higher", **site, **safety,
                                              approvalRequestId=review["requestId"],
                                              approvalResultId=review["resultId"])
            assert evidence["results"] == dict(
                application=dict(recordType="application", recordId=record, revision=3),
                permit=dict(recordType="permit", recordId=row["recordId"], revision=1))
            original = service.request("breg", f"/v1/records/permits/{row['recordId']}/revisions/1"
                                       "?accessProfile=permit_readback", "readback-worker")[1]["data"]
            assert original["recordId"] == row["recordId"] and original["revisionId"] == "1"
            assert original["mutationKind"] == "create"
            assert original["domainData"] == dict(applicationId=record, band="higher", **site, **safety)
            check_document(service, dict(output, issuedAt=original["createdAt"], **safety))
            print("Original answers, permit, creation revision, PDF and granted download matched", flush=True)
        else:
            final = host.completed(run, "exceeds_limit", reference)
            assert attendance > safety["capacity"] and host.output(final) == {}
            submission, writes = check_receipts(db, run, places, fire, other, review)
            assert writes == []
            assert inspection(service) == before
            assert read_application(service, record, profile="permit_review_attendance")["status"] == "submitted"
            print("Over-capacity approval stopped before issuance with no reservation", flush=True)
            check_register_refusals(service, record, submission, review, other, before)
        reject_leaks(final, VENUE, DAY, safety["conditions"], "socialLevel", "attendance", "capacity")
        if recovery:
            from permit_loss import check_lookup, check_review_recovery
            _, seen, (keys, lookups) = recovery
            assert len(seen) == len(keys) == len(set(keys)) == 4 * (index + 1)
            for key, accepted, result in zip(keys[-4:], seen[-4:], (places, fire, other, review), strict=True):
                check_review_recovery([accepted], result)
                check_lookup([key], [row for row in lookups if row[2] == key], accepted)

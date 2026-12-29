# SPDX-License-Identifier: Apache-2.0
"""Verify exactly which office answers the checked review consumed."""

import shutil
from datetime import datetime, timedelta
from pathlib import Path

import psycopg

from delivery import check_pdf, digest, reject_leaks, store
from permit_runs import inspection
from permits import DAY, VENUE, counter_action, read_application
from projects import read, write
from receiver import wait_for
from reviews import staff_queue

PACKAGE = "sha256:c7b86ddb5bd219efc23b98b871b7ed7ddf0304d46cba4257ef18d00a1acb10a6"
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
    write(project / "flow.yaml", manifest)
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


def check_receipts(db, run, places, fire, other):
    # Read only the protected references, work identities and committed
    # publication projection. None is available to the status-only caller.
    with psycopg.connect(db["RSTACK_DEV_DATABASE_URL"], sslmode="verify-full",
                         sslrootcert=db["RSTACK_DEV_DATABASE_CA"],
                         options="-c default_transaction_read_only=on") as conn:
        assert conn.pgconn.ssl_in_use
        questions = conn.execute(
            "SELECT step, evidence #>> '{result,requestId}', evidence #> '{round,submission,request,work}' "
            "FROM registry_flow.flow_effects WHERE run_id=%s AND kind='answer' AND phase='confirmed' ORDER BY step",
            (run["run"],)).fetchall()
        assert questions == [
            ("fire", fire["requestId"], None),
            ("places", places["requestId"], None),
            ("second", other["requestId"], dict(procedure="request", step="second", round=1)),
        ]
        [answers] = conn.execute(
            "SELECT evidence #> '{round,submission,context,snapshot,answers}' "
            "FROM registry_flow.flow_effects WHERE run_id=%s AND step='review' AND phase='confirmed'",
            (run["run"],)).fetchone()
        check_answers(answers, places, fire)
        return conn.execute(
            "SELECT phase, output FROM registry_flow.flow_effects WHERE run_id=%s AND kind='exclusive'",
            (run["run"],)).fetchall()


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
            [(phase, output)] = check_receipts(db, run, places, fire, other)
            assert phase == "confirmed" and output["status"] == "committed"
            [row] = inspection(service)
            assert row["recordId"] == output["permit"] == host.output(final)["permit"]
            assert row["domainData"] == dict(applicationId=record, band="higher", **site, **safety,
                                              approvalRequestId=review["requestId"],
                                              approvalResultId=review["resultId"])
            assert output["capacity"] == safety["capacity"] and output["conditions"] == safety["conditions"]
            check_document(service, output)
            print("Original answers, permit, creation revision, PDF and granted download matched", flush=True)
        else:
            wait_for(lambda: host.status(run)["state"] == "blocked", 90)
            final = host.status(run)
            # The actors still have access. Attendance above the confirmed
            # capacity fails the binding before an effect can be reserved.
            assert attendance > safety["capacity"]
            assert final["reason"] == "binding-invalid", final["reason"]
            assert check_receipts(db, run, places, fire, other) == []
            assert inspection(service) == before
            assert read_application(service, record, profile="permit_review_attendance")["status"] == "submitted"
            print("Over-capacity approval stopped before issuance with binding-invalid and no reservation", flush=True)
        reject_leaks(final, VENUE, DAY, safety["conditions"], "socialLevel", "attendance", "capacity")
        if recovery:
            from permit_loss import check_lookup, check_review_recovery
            _, seen, (keys, lookups) = recovery
            assert len(seen) == len(keys) == len(set(keys)) == 4 * (index + 1)
            for key, accepted, result in zip(keys[-4:], seen[-4:], (places, fire, other, review), strict=True):
                check_review_recovery([accepted], result)
                check_lookup([key], [row for row in lookups if row[2] == key], accepted)

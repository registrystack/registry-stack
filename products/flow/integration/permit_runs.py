# SPDX-License-Identifier: Apache-2.0
"""Drive the permit from a counter submission to a real owner readback."""

import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timedelta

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


def accepted_review(status):
    """Wait for the recorded owner deadline, even when a register recheck is pending."""
    assert status["state"] in ("running", "waiting") and not status["receipt"]
    if (status["state"] == "waiting" and status["waitingFor"] == "office"
            and status["checkExpectedAt"] and status["dueAt"]
            and status["occurrences"]["byState"].get("accepted") == 1):
        assert status["nextAction"] == "await-owner"
        return status
    return None


def deadline(receipt, request, policy, subject):
    accepted = receipt["accepted"]
    assert accepted["requestId"] == request and accepted["subject"] == subject
    assert accepted["policy"] == policy and accepted["submissionDigest"]
    start, due = (datetime.fromisoformat(receipt[k]) for k in ("createdAt", "dueAt"))
    assert start.tzinfo and due.tzinfo and due - start == timedelta(hours=720)
    return {key: receipt[key] for key in ("accepted", "createdAt", "dueAt")}


@contextmanager
def ledger(host):
    """Read only the disposable Flow database."""
    import psycopg

    with tempfile.NamedTemporaryFile("w", suffix=".pem") as authority:
        authority.write(host.env["CA"])
        authority.flush()
        with psycopg.connect(host.env["DATABASE"], sslmode="verify-full", sslrootcert=authority.name,
                             options="-c default_transaction_read_only=on") as db:
            assert db.pgconn.ssl_in_use
            yield db


def check_kept(rows, due):
    [(attempts, acceptance)] = rows
    assert attempts == 1, attempts
    assert datetime.fromisoformat(acceptance["dueAt"]) == datetime.fromisoformat(due)


def check_review_kept(host, admission, due):
    """Flow sent one review request and keeps the limit that the office set."""
    with ledger(host) as db:
        check_kept(db.execute("SELECT attempts,acceptance FROM registry_flow.flow_effects "
                              "WHERE run_id=%s AND kind='review'", (admission["run"],)).fetchall(), due)


def review(service, host, admission, record, band, reason, policy, *, timed=False):
    end = time.monotonic() + 90
    while not (tasks := pending(service)):
        if time.monotonic() >= end:
            raise TimeoutError("no review task")
        state = host.status(admission)
        if state["state"] in ("blocked", "failed", "completed"):
            raise AssertionError(f"run stopped before review ({state['reason']})")
        time.sleep(.5)
    return decide(service, tasks, record, band, reason, policy, timed=timed)


def decide(service, tasks, record, band, reason, policy, *, timed=False):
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
    if timed:
        base = "/v1/review-requests/" + request
        receipt = service.request("casework", base + "/acceptance", "permit-worker")[1]
        binding = deadline(receipt, request, policy, subject)
        service.request("casework", base + "/expire", "permit-worker", method="POST",
                        body=binding, expected=(202,))
        service.request("casework", result_path, "permit-worker", expected=(202,))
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
    if timed:
        again = service.request("casework", base + "/acceptance", "permit-worker")[1]
        assert binding == deadline(again, request, policy, subject)
        assert result["submissionDigest"] == binding["accepted"]["submissionDigest"]
        parse = datetime.fromisoformat
        assert parse(binding["createdAt"]) <= parse(result["completedAt"]) < parse(binding["dueAt"])
        assert service.request("casework", base + "/expire", "permit-worker", method="POST",
                               body=binding)[1] == result
        print("Owner interval", binding["createdAt"], binding["dueAt"], result["completedAt"])
    reject_leaks(result, PRIVATE)
    print("Casework readback", request, result["resultId"], result["submissionDigest"], flush=True)
    return result


def exercise_permits(host, service, committed_record, policy, *, timed=False):
    if timed:
        _, _, headers = service.request("casework", "/v1/review-policies/" + policy["id"], "permit-worker")
        assert headers.get_all("registry-review-expiry") == ["registry.review.expiry.v1"]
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
            result = review(service, host, admission, record, band, reason, policy, timed=timed)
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


def variants(registry, definition, issuer, policy, *, cross=False):
    """Bind the submitted revision, its officer decision and the conditional write."""
    common = dict(source="events", registryRevision=registry)
    record = dict(recordType="application", route="applications", dataset="events")
    subject = ["venue", "day"] + (["attendance"] if cross else [])
    context = ["band"] + (["site", "access", "capacity", "conditions"] if cross else [])
    filing = dict(subject="application", initiator="initiator", issuer=issuer, principalClaim="sub",
                  issuerField="submitterIssuer", claimField="submitterClaim", subjectField="submitterSubject",
                  firstSubmittedAt="firstSubmittedAt", subjectFields=subject)
    lookup = dict(**record, recordId="recordId", revision="revision", identity="record", status="current",
                  fields={key: key for key in [*subject, "socialLevel"]}, filing=filing)
    guard = dict(authority="municipal", producer="registry", policy=policy, subject="application",
                 receipt="approval", target="applicationId", request="approvalRequestId",
                 result="approvalResultId", submission="approvalSubmission", subjectFields=subject,
                 contextFields=subject, contextInputs=context)
    action = dict(name="issue_permit", definitionRevision=definition, approval=guard,
                  inputs=dict(applicationId="record", **{key: key for key in context}),
                  targets=dict(applicationId=dict(**record, field="venue")),
                  effects=dict(application=dict(recordType="application", target="applicationId"),
                               permit=dict(recordType="permit", recordId="permit")))
    human = dict(producerId="registry", source="events", subjectType="application", policy=policy,
                 subject="subject", initiatorIssuer=issuer, initiatorClaim="sub",
                 display={key: key for key in subject + context},
                 outcomes={code: dict(settlement=code, code=code) for code in ("approved", "rejected")},
                 completedAt="completedAt", receipt="receipt", publicReason="publicReason")
    if cross:
        guard["answers"] = human["answers"] = {name: name for name in ("public_places", "fire_safety")}
    return (dict(settings=dict(projection="permit_review_current" if cross else "permit_review"),
                 register=dict(**common, read=lookup)),
            dict(settings=dict(action="issue_permit"), register=dict(**common, action=action)),
            dict(settings=dict(policy=policy["id"], office="permits", version=policy["version"]), human=human))


def configure(service, env, provider, grant, role, policy, *, cross=False):
    from licensing import report
    from office_runs import ANSWERS, REVIEW

    dev = read(service.source / "dev.yaml")
    registry = report(service.bin_dir / "bregctl", "check", service.source / "breg")
    actions = report(service.bin_dir / "bregctl", "explain", "actions", service.source / "breg")
    [issue] = [op for op in actions["explanation"]["actions"] if op["id"] == "issue_permit"]
    lookup, action, review = variants(registry["registryRevision"], issue["revision"], dev["issuer"],
                                      REVIEW if cross else policy, cross=cross)
    profile = "permit_review_attendance" if cross else "permit_review"
    for person, ref in [("read-worker", "READ_TOKEN"), ("issue-worker", "ISSUE_TOKEN"),
                        ("permit-worker", "OFFICE_TOKEN")]:
        env[ref] = service.token(person)["Authorization"].split(" ", 1)[1]

    def pin(name, token, *selections):
        return dict(grant(name, "permit-worker", token), variants=list(selections))

    records = dict(read=pin(profile, "READ_TOKEN", lookup), action=pin("permit_issuer", "ISSUE_TOKEN", action))
    offices = dict(review=pin("producer", "OFFICE_TOKEN", review))
    lookup["register"]["read"]["changed"] = "changed"
    state = dict(recordType="application", route="applications", dataset="events",
                 recordId="recordId", fields=dict(status="status"))
    records["read"]["variants"].append(dict(settings=dict(projection="state"),
                                           register=dict(source="events", registryRevision=registry["registryRevision"],
                                                         read=state)))
    if cross:
        questions = []
        for office, fields in (("places", ["site"]), ("fire", ["access", "capacity", "conditions"])):
            binding = ANSWERS[office]
            human = dict(producerId="registry", source="events", subjectType="application", policy=binding,
                         subject="subject", initiatorIssuer=dev["issuer"], initiatorClaim="sub",
                         display=dict(venue="venue", day="day"), results={field: field for field in fields},
                         outcomes=dict(found=dict(settlement="answered", code="answered"),
                                       unable=dict(settlement="answered", code="unable")))
            questions.append(dict(settings=dict(policy=binding["id"], office=office, version="1"), human=human))
        offices["ask"] = pin("producer", "OFFICE_TOKEN", *questions)
    provider("register", "breg.events", endpoint=service.origins["breg"],
             audience=dev["audiences"]["breg"], operations=records)
    provider("offices", "casework.municipal", endpoint=service.origins["casework"],
             audience=dev["audiences"]["casework"], operations=offices)
    return role(breg=[profile, "permit_issuer"], casework=["producer"])


def watched(root, base):
    """Add the hosted register watch to the checked permit example or timed starter.

    A later revision stops the review. Only the current registration state
    distinguishes withdrawal from a replacement filing.
    """
    import json
    import shutil

    project = root / "watched"
    shutil.copytree(base, project)
    provider = project / "contracts/providers/breg.events.json"
    contract = json.loads(provider.read_text())
    [lookup] = contract["operations"]["read"]
    lookup["outputs"]["status"]["codes"].append("changed")
    for name, output in lookup["outputs"].items():
        if name != "status":
            output["on"] = ["current"]
    contract["operations"]["read"].append(dict(
        activity="read-record", recipient="events", purpose="permit-review", settings=dict(projection="state"),
        inputs=dict(recordId=lookup["inputs"]["recordId"]), origins=dict(recordId=lookup["origins"]["recordId"]),
        outputs=dict(status=dict(type="code", basis="confirmed", codes=["draft", "submitted", "withdrawn", "issued"])),
        recovery=lookup["recovery"]))
    provider.write_text(json.dumps(contract, indent=2) + "\n")

    drawing = project / "processes/issue.bpmn"
    graph = drawing.read_text().replace('    <sequenceFlow id="s1" sourceRef="read" targetRef="fee"/>', """
    <exclusiveGateway id="submitted" gatewayDirection="Diverging"/>
    <sequenceFlow id="s1" sourceRef="read" targetRef="submitted"/>
    <sequenceFlow id="current" sourceRef="submitted" targetRef="fee">
      <conditionExpression xsi:type="bpmn:tFormalExpression">read.status = "current"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="before" sourceRef="submitted" targetRef="check_state">
      <conditionExpression xsi:type="bpmn:tFormalExpression">read.status = "changed"</conditionExpression>
    </sequenceFlow>
    <boundaryEvent id="changed_during_review" attachedToRef="review">
      <extensionElements><flow:recheck every="PT5S"/></extensionElements>
      <conditionalEventDefinition>
        <condition xsi:type="bpmn:tFormalExpression">read.status = "changed"</condition>
      </conditionalEventDefinition>
    </boundaryEvent>
    <sequenceFlow id="during" sourceRef="changed_during_review" targetRef="check_state"/>
    <exclusiveGateway id="check_state" gatewayDirection="Converging"/>
    <sequenceFlow id="lookup" sourceRef="check_state" targetRef="state"/>
    <serviceTask id="state" name="Check for withdrawal">
      <extensionElements>
        <flow:call ref="register.read" projection="state">
          <flow:input name="recordId" from="start.recordId"/>
        </flow:call>
      </extensionElements>
    </serviceTask>
    <sequenceFlow id="checked" sourceRef="state" targetRef="outcome"/>
    <exclusiveGateway id="outcome" gatewayDirection="Diverging" default="otherwise"/>
    <sequenceFlow id="removed" sourceRef="outcome" targetRef="withdrawn">
      <conditionExpression xsi:type="bpmn:tFormalExpression">state.status = "withdrawn"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="otherwise" sourceRef="outcome" targetRef="replaced"/>
    <endEvent id="withdrawn" name="Application withdrawn"/>""")
    graph = graph.replace('sourceRef="registration" targetRef="replaced"',
                          'sourceRef="registration" targetRef="check_state"')
    drawing.write_text(graph)
    sample = json.loads((project / "examples/approved.json").read_text())
    read_call, review_call, issue_call = sample["expect"]["calls"]
    state_call = dict(step="state", operation="register.read", values=dict(recordId=sample["input"]["recordId"]))
    withdrawn = dict(step="state", response=dict(status="withdrawn"))
    sample["events"][2:] = [dict(step="issue", response=dict(status="conflict")), withdrawn]
    sample["expect"].update(end="withdrawn", output={}, calls=[read_call, review_call, issue_call, state_call])
    (project / "examples/withdrawn_after_review.json").write_text(json.dumps(sample, indent=2) + "\n")
    sample["events"][1:] = [dict(step="review/read", response=dict(status="changed")), withdrawn]
    sample["expect"]["calls"] = [read_call, review_call, state_call]
    (project / "examples/withdrawn.json").write_text(json.dumps(sample, indent=2) + "\n")
    sample["events"] = [dict(step="read", response=dict(status="changed")),
                        dict(step="state", response=dict(status="submitted"))]
    sample["expect"] = dict(end="application_changed", output={}, calls=[read_call, state_call])
    (project / "examples/replaced.json").write_text(json.dumps(sample, indent=2) + "\n")
    conflict = project / "examples/conflict.json"
    if conflict.is_file():
        sample = json.loads(conflict.read_text())
        sample["events"].append(dict(step="state", response=dict(status="submitted")))
        sample["expect"]["calls"].append(dict(step="state", operation="register.read",
                                               values=dict(recordId=sample["input"]["recordId"])))
        conflict.write_text(json.dumps(sample, indent=2) + "\n")
    return project

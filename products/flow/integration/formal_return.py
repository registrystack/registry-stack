# SPDX-License-Identifier: Apache-2.0
"""Return a real filed licence, deliver Casework's corrections and renew only after approval."""

import argparse
import json
import re
import shutil
import subprocess
import tempfile
from contextlib import ExitStack
from copy import deepcopy
from datetime import datetime
from functools import partial
from itertools import pairwise
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import psycopg
from psycopg.types.json import Jsonb

import delivery
import delivery_runs
import group_runs
import hosted
import human_runs as office
import issuance_runs
import licensing
import occurrences
import permit_loss
import register_loss
import register_runs as register
import renewal_sites
import rich_reviews
import signed_runs
from projects import PRODUCTS, closed, read, write
from receiver import wait_for
from reviews import staff_queue
from services import launch

POLICY = "licence_renewal"
# Signed event values use the registry field ID. The record API exposes replacesRevision.
PREDECESSOR = "replaces-revision"
RETURN = "changes-requested"
REASON = "Please correct your filing."
NOTICE = dict(sender="counter", template="corrections", version="1", locale="en",
              selector="initiator", evidence="delivered")


def office_policy(root):
    """Use the Casework formal-return contract on the existing licensing office."""
    office.licensing_office(root)
    source = read(PRODUCTS / "casework/fixtures/formal-return/casework.yaml")
    path = root / "casework/casework.yaml"
    model = read(path)
    policy = model["reviewPolicies"][POLICY]
    model["reviewPolicies"] = {POLICY: policy}
    model["accessProfiles"]["initiator"] = dict(source["accessProfiles"]["initiator"], principalClaim="sub")
    model["trustedProducers"]["flow"].update(issuer=signed_runs.ISSUER, trustedInitiatorIssuer=signed_runs.ISSUER,
                                             initiatorProfile="initiator", reviewPolicies=[POLICY])
    model["queues"]["escalation"] = source["queues"]["escalation"]
    model["teams"]["escalation-office"] = dict(model["teams"]["licensing-office"],
                                                 label="Escalation staff", serves=["escalation"])
    original = source["reviewPolicies"]["application"]
    policy["outcomes"]["revise"] = dict(original["outcomes"]["revise"], publicReason="required",
                                         maximumPublicReasonLength=128)
    controls = original["displaySchema"]["x-registry-office"]["formalReturn"]
    controls.update(limit=dict(maximumReturns=2, escalationQueue="escalation"), codes=dict(
        expiry=dict(input="proposedExpiry", kind="field", instruction="Correct the expiry date.", example="2029-01-31"),
        category=dict(input="category", kind="field", instruction="Confirm the category.")))
    policy["displaySchema"] = closed(registrationNumber=office.REGISTRATION, currentExpiry=office.DATE,
                                     proposedExpiry=office.DATE, category=dict(type="string", enum=["retail", "professional"]))
    policy["displaySchema"]["x-registry-office"] = dict(procedure="renewal", step="decide", formalReturn=controls)
    write(path, model)
    return policy


def registry(pin):
    model = register.licensing_project(pin)
    licence = model["recordTypes"]["licence"]
    pointer = PREDECESSOR
    licence["fields"].append(register._field(pointer, "int64", api="replacesRevision", required=False))
    licence["hooks"][0]["projection"] = [pointer]
    actions = model["actions"]
    amend = deepcopy(actions["file_renewal"])
    actions["amend_renewal"] = amend
    amend["inputs"].append(next(f for f in licence["fields"] if f["id"] == "category"))
    amend["commitGuards"]["targets"][0]["when"]["equals"] = "filed"
    writes = amend["plan"]["effects"][0]["set"]
    del writes["first-submitted-at"]
    writes[pointer] = dict(fromSystem="previous-revision")
    writes["category"] = dict(fromInput="category")
    renewal = actions["renew_licence"]
    renewal["commitGuards"]["approval"]["contextFields"].append("category")
    next(f for f in renewal["inputs"] if f["id"] == "new-expiry")["apiName"] = "proposedExpiry"
    profiles = model["accessProfiles"]
    profiles["licensing_clerk"]["permissions"]["actions"].append(register._grant("amend_renewal", "licence"))
    [filing] = profiles["licensing_read"]["permissions"]["records"]
    filing["readableFields"].append(pointer)
    profiles["licensing_membership"] = dict(register._profile("service", "membership", records=[filing]),
                                              requesterClients=["licensing-membership"])
    return model


def definitions(root, binaries, origin):
    owners = root / "owners"
    office_policy(owners)
    pin = licensing.policies(owners, binaries)[POLICY]
    # The grouped launcher provisions the independent Casework reader. Stage
    # only the native projects and the register's ordinary empty-list check.
    register.licensing(owners, origin, {"products": {}, "roles": {}},
                       {"audiences": {}, "people": {}}, pin["digest"])
    write(owners / "breg/registry.yaml", registry(pin["digest"]))
    return pin


def changes(rules, names):
    assert names and len(set(names)) == len(names)
    items = []
    for code in names:
        rule = rules["codes"][code]
        item = dict(code=code, instruction=rule["instruction"])
        if "example" in rule:
            item["example"] = rule["example"]
        items.append(item)
    return dict(type=RETURN, outcome="revise", reason=delivery.PRIVATE, publicReason=REASON,
                result=dict(version=1, corrections=items))


def notice(decision):
    words = [decision["publicReason"]]
    for item in decision["result"]["corrections"]:
        words.append(item["instruction"])
        if "example" in item:
            words.append(item["example"])
    return " ".join(words)


def marker(previous):
    binding = dict(version=1)
    if previous:
        assert previous["status"] == RETURN
        binding["previous"] = {k: previous[k] for k in ("requestId", "resultId", "subject", "submissionDigest")}
    return binding


def check_release(decision, result):
    assert result["status"] == decision["type"] == RETURN and result["outcome"] == decision["outcome"]
    assert result["publicReason"] == decision["publicReason"] and result.get("result") == decision["result"]
    delivery.reject_leaks(result, decision["reason"], "submitterSubject", "replacesRevision")


def identity(row, revision, previous=None):
    """Reconstruct the owner subject from its selected facts and the actual filing revision."""
    assert row["revisionId"] == str(revision)
    data = row["domainData"]
    assert "replacesRevision" in data
    assert data["replacesRevision"] == (int(previous["subject"]["version"]) if previous else None)
    facts = {k: data[k] for k in register.FILED}
    digest = group_runs.digest_of(dict(facts, recordId=row["recordId"], revision=revision))
    subject = dict(source="licensing", type="licence", id=row["recordId"], version=str(revision), digest=digest)
    applicant = dict(issuer=data["submitterIssuer"], principalClaim=data["submitterClaim"],
                     subject=data["submitterSubject"])
    assert applicant == dict(issuer=signed_runs.ISSUER, principalClaim="sub", subject="licensing-clerk")
    first = group_runs.work_time(data["firstSubmittedAt"])
    if previous:
        assert previous["subject"]["id"] == subject["id"] and previous["subject"]["digest"] != digest
        assert previous["initiator"] == applicant and previous["firstSubmittedAt"] == first
    return dict(subject=subject, initiator=applicant, firstSubmittedAt=first)


def notifications(root, _binaries, _scenario):
    """Provision one approved SMS template on the existing disposable Notifications owner."""
    source = root / "service"
    starter = PRODUCTS / "notifications/examples/starter"
    model = read(starter / "notifications.yaml")
    model["providers"].pop("mail-relay")
    model["senderProfiles"] = dict(counter=model["senderProfiles"]["reminders-sms"])
    model["templates"] = [dict(id="corrections", version="1")]
    model["accessProfiles"]["case-notices"].update(senderProfiles=["counter"], templates=["corrections"])
    shutil.copytree(starter / "providers", source / "providers")
    template = source / "templates/corrections/1"
    shutil.copytree(starter / "templates/appointment-reminder-sms/1", template)
    write(template / "schema.json", closed(instructions=dict(type="string", minLength=1, maxLength=256)))
    write(template / "sample.json", dict(instructions=REASON))
    (template / "en/text.j2").write_text("{{ instructions }}")
    write(source / "notifications.yaml", model)
    dev = read(starter / "dev.yaml")
    dev["people"]["notifications-case-system"] = dev["people"].pop("case-system")
    journeys = read(starter / "dev-journeys.yaml")
    journeys["journeys"] = journeys["journeys"][:1]  # The starter's read-only availability probe.
    write(source / "dev-journeys.yaml", journeys)
    write(source / "service.yaml", read(starter / "service.yaml"))
    write(source / "dev.yaml", dev)
    return source


def sources(root, owners=None, flow=None):
    """Reuse the checked renewal, author the return, then add a separate notification contract."""
    project = occurrences.sources(root, conditional=True)
    mappings = root / "mappings/renewal"
    casework, breg = (read(mappings / name) for name in ("casework.json", "breg.json"))
    [review] = casework["operations"]["review"]
    review["inputs"].update(newExpiry="proposedExpiry", category="category")
    origins = review["contract"]["origins"]
    origins["category"] = dict(origins["currentExpiry"], field="category")
    outputs = review["contract"]["outputs"]
    outputs["status"]["codes"].append(RETURN)
    outputs["outcome"]["codes"].append("revise")
    for field in ("outcome", "completedAt"):
        outputs[field]["on"].append(RETURN)
    reason = dict(type="string", maximumLength=128, basis="confirmed")
    outputs["publicReason"] = dict(reason, on=[RETURN])
    [action] = breg["operations"]["action"]
    action["inputs"]["newExpiry"] = "proposedExpiry"
    approval = action["contract"]["origins"]["approval"]
    approval["inputs"] = origins
    write(mappings / "casework.json", casework)
    write(mappings / "breg.json", breg)
    path = project / "processes/service.bpmn"
    graph = path.read_text().replace('id="review"', 'id="decide"').replace('Ref="review"', 'Ref="decide"')
    graph = graph.replace("review.status", "decide.status").replace("review.receipt", "decide.receipt")
    graph = graph.replace('<flow:input name="registrationNumber"',
                          '<flow:input name="category" from="read.category"/>\n          <flow:input name="registrationNumber"')
    graph = graph.replace("</process>", '''<endEvent id="changes-requested"/>
    <sequenceFlow id="return_filing" sourceRef="review_route" targetRef="changes-requested">
      <conditionExpression xsi:type="bpmn:tFormalExpression">decide.status = "changes-requested"</conditionExpression>
    </sequenceFlow>
  </process>''')
    path.write_text(graph)
    for path in (project / "examples").glob("*.json"):
        example = read(path)
        example["events"][1]["step"] = "decide"
        call = example["expect"]["calls"][1]
        call["step"] = "decide"
        call["values"]["category"] = example["events"][0]["response"]["category"]
        write(path, example)
    if owners:
        project = licensing.authored(root, project, owners, flow)
    returned = dict(approval, group="returned", field="publicReason")
    notification = delivery_runs.capability("send-message", NOTICE,
        dict(application=dict(delivery_runs.REF, basis="confirmed"), reason=reason),
        dict(message=delivery_runs.REF), delivery_runs.DELIVERY_STATUSES,
        dict(application=action["contract"]["origins"]["licence"], reason=returned))
    notification.update(purpose="correction", recipient="initiator")
    notification["recovery"].update(settlement="by-key", protection="business-key", maximumAttempts=3)
    provider = delivery_runs.provider("messaging.licensing", operations=dict(deliver=[notification]))
    provider["apiVersion"] = provider["apiVersion"].replace("/v1alpha1", "/v1alpha2")
    del provider["capabilityVersion"]
    write(project / "contracts/providers/messaging.licensing.json", provider)
    manifest = read(project / "flow.yaml")
    manifest["connections"]["outbox"] = provider["provider"]
    manifest["processes"]["renewal"]["asService"]["products"].append("outbox")
    write(project / "flow.yaml", manifest)
    graph = graph.replace('targetRef="changes-requested"', 'targetRef="notify"')
    settings = " ".join(f'{key}="{value}"' for key, value in NOTICE.items())
    notice_task = f'''<serviceTask id="notify">
      <extensionElements>
        <flow:call ref="outbox.deliver" {settings}>
          <flow:input name="application" from="read.licence"/>
          <flow:input name="reason" from="decide.publicReason"/>
        </flow:call>
      </extensionElements>
    </serviceTask>
    <exclusiveGateway id="delivery" gatewayDirection="Diverging"/>
    <sequenceFlow id="reported" sourceRef="notify" targetRef="delivery"/>'''
    rejected = read(project / "examples/declined.json")
    for status in delivery_runs.DELIVERY_STATUSES:
        end = RETURN if status == "delivered" else "notice_" + status
        if end != RETURN:
            notice_task += f'\n    <endEvent id="{end}"/>'
        notice_task += f'''
    <sequenceFlow id="receipt_{status}" sourceRef="delivery" targetRef="{end}">
      <conditionExpression xsi:type="bpmn:tFormalExpression">notify.status = "{status}"</conditionExpression>
    </sequenceFlow>'''
        returned_case = deepcopy(rejected)
        events = returned_case["events"]
        events[1]["response"].update(status=RETURN, outcome="revise", publicReason=REASON)
        events.append(dict(step="notify", response=dict(status=status, message="fixture:message")))
        expected = returned_case["expect"]
        expected["calls"].append(dict(step="notify", operation="outbox.deliver",
                                       values=dict(application=returned_case["input"]["recordId"], reason=REASON)))
        expected["end"] = end
        write(project / "examples" / (("returned" if end == RETURN else end) + ".json"), returned_case)
    (project / "processes/service.bpmn").write_text(graph.replace("</process>", notice_task + "\n  </process>"))
    return project


def check_marker(operations, profile):
    [get] = [op for op in operations if op["operation"] == "get" and op["accessProfile"] == profile
             and op.get("sourceRecordType") == "licence"]
    original = dict(version=1, fields=["submitterIssuer", "submitterClaim", "submitterSubject", "firstSubmittedAt"])
    for descriptor in (original, dict(original, previousRevision="replacesRevision")):
        assert group_runs.digest_of(descriptor) in get["trustedFilingDigests"]


def check_private(view, decision):
    forbidden = [delivery.PHONE, delivery.PRIVATE, "licensing-clerk", "returnReview", "returnPredecessor",
                 "requesterReference", "replacesRevision"]
    if decision["type"] == RETURN:
        forbidden.append(decision["publicReason"])
        for entry in decision["result"]["corrections"]:
            forbidden.extend(entry[k] for k in ("instruction", "example") if k in entry)
    delivery.reject_leaks(view, *forbidden)


def configure(owners, sms, project, env, pin, record):
    config, roles, hook = hosted.installation("renewal-files", owners, project, env, None)
    config["apiVersion"] = config["apiVersion"].replace("/v1alpha1", "/v1alpha2")
    hook["predecessorField"] = PREDECESSOR
    assert "actionId" not in hook
    config["hooks"] = dict(renewal=hook)
    breg = config["providers"]["register"]["operations"]
    [write_variant] = breg["action"]["variants"]
    action = write_variant["register"]["action"]
    guard = action["approval"]
    del guard["resultFields"], guard["resultFiles"]
    guard["contextFields"].append("category")
    guard["contextInputs"] = ["proposedExpiry"]
    action["inputs"] = {"licenceId": "licence", "proposedExpiry": "newExpiry"}
    assert guard["policy"] == pin
    selection = office.human_variant(pin)
    human = selection["human"]
    human["initiatorIssuer"] = signed_runs.ISSUER
    human["publicReason"] = "publicReason"
    human["display"].pop("newExpiry")
    human["display"].update(category="category", proposedExpiry="newExpiry")
    human["outcomes"]["revise"] = dict(settlement=RETURN, code=RETURN)
    config["providers"]["offices"]["operations"]["review"]["variants"] = [selection]

    # The contact is installed against this one signed source and one existing
    # draft. Neither the claimant nor the workflow can supply the number.
    contact = dict(process="renewal", source=hook["source"], objectType="licence", application=record,
                   selector="initiator", recipient="licensing-clerk", address=dict(phone=delivery.PHONE))
    directory = delivery_runs.prepare_directory(env, "ENTRY_SMS", [contact])
    binding = dict(type="message", data=dict(instructions="reason"), directory=directory, transport="sms-reports")
    raw = (project / "contracts/providers/messaging.licensing.json").read_bytes()
    env["OUTBOX_EXPORT"] = raw.decode()
    env["OUTBOX_TOKEN"] = sms.token("notifications-case-system")["Authorization"].split(" ", 1)[1]
    grant = dict(hosted.grant("case-notices", office.WORKER, "OUTBOX_TOKEN"),
                 variants=[dict(settings=NOTICE, delivery=binding)])
    roles[office.WORKER]["accessProfiles"]["outbox"] = ["case-notices"]
    config["providers"]["outbox"] = dict(
        provider="messaging.licensing", expectedDigest=delivery.digest(raw), contractRef="secret:env/OUTBOX_EXPORT",
        endpoint=sms.origins["notifications"], audience=read(sms.source / "dev.yaml")["audiences"]["notifications"],
        operations=dict(deliver=grant))
    return config, roles, hook


def check_return_preflight(host, owners):
    """A reviewer cannot supply the producer's authority to read the pinned policy."""
    staff = owners.token("staff")["Authorization"].split(" ", 1)[1]
    attempt = subprocess.run(host.command + ["plan"], env=dict(host.env, OFFICE_TOKEN=staff),
                             capture_output=True, timeout=30, check=False)
    assert attempt.returncode == 1 and not attempt.stdout
    problem = json.loads(attempt.stderr)
    assert problem["code"] == "flow.access.denied"
    diagnostic = problem["diagnostic"]
    assert diagnostic["code"] == "flow.review.return-unavailable"
    assert diagnostic["path"] == "/providers/offices/operations/review"
    assert "Casework" in diagnostic["suggestedAction"] and "retention" in diagnostic["suggestedAction"]
    delivery.reject_leaks(problem, staff, POLICY)


def prepare(args, root, stack, channel, loss, *, capture=False, sms=None):
    address, origin, env = issuance_runs.host_environment(args, root, stack)
    pin = definitions(root, args.bin_dir, origin)
    if sms is None:
        sms = stack.enter_context(delivery_runs.owners(args.bin_dir, args.postgres_bin_dir, prepare=notifications))
    # Add this human only to the private fixture issuer's reviewer roster.
    # The signed BReg clerk remains a distinct credential for that same subject.
    with patch.dict(signed_runs.STAFF, {"licensing-clerk": "casework:staff"}):
        owners = stack.enter_context(launch("grouped", args.bin_dir, args.postgres_bin_dir,
                                            hook_origin=None if capture else origin, candidate=root))
    for role, worker in (("licensing_read", "read-worker"), ("licensing_membership", "membership-worker")):
        meta = owners.request("breg", "/v1/registry?accessProfile=" + role, worker)[1]
        check_marker(meta["operations"], role)
    _, policy, headers = owners.request("casework", "/v1/review-policies/" + POLICY, office.WORKER)
    assert policy["identity"] == pin
    for name in ("work", "return"):
        assert headers.get_all("registry-review-" + name) == ["registry.review." + name + ".v1"]
    controls = policy["displaySchema"]["x-registry-office"]
    rules = controls["formalReturn"]
    assert controls["procedure"] == "renewal" and controls["step"] == "decide"
    assert rules["recipient"] == "initiator" and rules["replacementField"] == "replacesRevision"
    staff = ["staff", "relief", "licensing-clerk"]
    revision = staff_queue(owners, "licensing", "licensing-office", staff)
    staff_queue(owners, "escalation", "escalation-office", staff, revision=revision)
    print("Both authorized BReg filing proofs and Casework return policy", pin["digest"], flush=True)
    flow = args.flow_bin_dir / "flow"
    project = sources(root, owners, flow)
    tested = licensing.report(flow, "test", project)
    simulation = tested["simulation"]
    assert simulation["discovered"] == simulation["passed"] == simulation["run"] == 6
    assert not (simulation["failed"] or simulation["skipped"] or simulation["liveCalls"])
    digest = tested["digest"]
    assert not getattr(args, "expected_digest", None) or args.expected_digest == digest
    package = root / "package"
    built = licensing.report(flow, "build", project, "--output", package)
    assert built["digest"] == licensing.report(flow, "verify", package, "--digest", digest)["digest"] == digest
    print("Verified package", digest, "offline examples", simulation["passed"], flush=True)

    number, category, _ = register.CASES[0]
    draft = dict(input=dict(registrationNumber=number, category=category, currentExpiry=register.CURRENT))
    record = owners.request("breg", "/v1/actions/create_licence", "clerk", method="POST",
                            body=draft, key="draft")[1]["results"]["licence"]["recordId"]
    config, roles, hook = configure(owners, sms, project, env, pin, record)
    endpoint, *_ = stack.enter_context(register_loss.interrupt(owners, None, loss=channel))
    config["providers"]["register"]["endpoint"] = endpoint
    endpoint, _, (_, loss.lookups) = stack.enter_context(
        permit_loss.lose_replies(owners, review_ack=True, work_reply=loss))
    config["providers"]["offices"]["endpoint"] = endpoint
    write(root / "installation.yaml", config)
    host = issuance_runs.create_host(args, root, env, address, origin, hook, roles, digest)
    runtime = read(root / "runtime.yaml")
    runtime["retention"]["historySeconds"] = policy["retention"]["terminalRetentionDays"] * 86400
    write(root / "runtime.yaml", runtime)
    host.cli("migrate")
    if capture:
        check_return_preflight(host, owners)
    plan = host.cli("plan")
    assert plan["reviewReturns"]["offices.review"]["owner"] == "Casework"
    assert plan["packageDigest"] == digest and plan["interpreterVersion"] == "2.1.0"
    assert set(plan["operations"]) == {"register.read", "offices.review", "register.action", "outbox.deliver"}
    steps = plan["processes"]["renewal"]["steps"]
    checked = tested["plan"]
    for step in ("read", "decide", "renew"):
        expected = checked["processes"]["renewal"]["steps"][step]
        alias = expected["reference"].split(".")[0]
        renewal_sites.check_step(steps[step], expected, checked["contracts"][alias],
                                 checked["providerDigests"][alias], {POLICY: pin})
    assert steps["notify"]["settings"] == NOTICE
    assert steps["notify"]["providerDigest"] == checked["providerDigests"]["outbox"]
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    print("Activated protected corrections", plan["planDigest"], flush=True)
    return owners, sms, host, pin, rules, record


def submit(owners, record, revision, previous):
    action = "amend_renewal" if previous else "file_renewal"
    route = "/v1/actions/" + action
    target = dict(licenceId=record)
    conditions = owners.request("breg", route + "/target-conditions", "clerk", method="POST",
                                body=dict(input=target))[1]["preconditions"]
    expiry = {2: register.CASES[0][2], 3: "2029-01-31", 4: "2030-01-31"}[revision]
    fields = dict(target, proposedExpiry=expiry)
    if previous:
        fields["category"] = "professional"
    command = dict(input=fields, preconditions=conditions)
    key = f"file-revision-{revision}"
    receipt = owners.request("breg", route, "clerk", method="POST", key=key, body=command)[1]
    assert receipt == owners.request("breg", route, "clerk", method="POST", key=key,
                                     body=dict(lookupReceipt=command))[1]
    filed = receipt["results"]["licence"]
    assert (filed["recordId"], filed["revision"]) == (record, revision)
    selected = f"/v1/records/licences/{record}?accessProfile=licensing_read"
    row = owners.request("breg", selected, "read-worker")[1]["data"]
    assert row["recordId"] == record
    binding = identity(row, revision, previous)
    display = {name: row["domainData"][name] for name in register.FILED}
    assert display == dict(registrationNumber=register.CASES[0][0], currentExpiry=register.CURRENT,
                           category=fields.get("category", register.CASES[0][1]), proposedExpiry=expiry)
    print("BReg confirmed filing revision", revision, "with original applicant and filing time", flush=True)
    return binding, display


def check_submission(body, proof, result, filed, display, number, previous, work, requester):
    assert body["workId"] == proof["workId"] == work and UUID(work).int
    assert renewal_sites.submission_digest(body) == result["submissionDigest"]
    request = body["request"]
    assert request["subject"] == result["subject"] == filed["subject"]
    assert request["initiator"] == filed["initiator"]
    assert datetime.fromisoformat(request["firstSubmittedAt"]) == datetime.fromisoformat(filed["firstSubmittedAt"])
    assert request["work"] == dict(procedure="renewal", step="decide", round=number)
    assert proof["round"] == number
    assert proof["requesterReference"] == request["requesterReference"] == requester
    assert proof["returnReview"] == marker(previous)
    snapshot = dict(display=display, returnReview=marker(previous))
    assert request["context"] == dict(mode="submitted", snapshot=snapshot)


def check_projection(output, result):
    expected = {key: result[key] for key in ("status", "completedAt", "outcome")}
    if result["status"] == RETURN:
        expected["publicReason"] = result["publicReason"]
    else:
        assert result["status"] == "approved"
        expected["receipt"] = result["resultId"]
    assert output == expected


def recover_acceptance(loss, ledger, run, stop, start):
    """Stop after the live owner accepted the successor and before recording its reply."""
    assert loss.accepted.wait(70)
    stop()
    assert not loss.lookups
    [(phase, attempts, missing)] = ledger.execute(
        "SELECT phase,attempts,acceptance IS NULL FROM registry_flow.flow_effects "
        "WHERE run_id=%s AND operation_key=%s", (run, loss.key)).fetchall()
    assert phase in ("unknown", "reserved") and attempts == 1 and missing
    print("Casework accepted the correction. Flow stopped without its acknowledgement.", flush=True)
    start()


def check_holder(context, display, requester, pin):
    # The holder is entitled to the original requester reference and the
    # policy that names the replacement field. The value stays off the form.
    assert requester and context["requesterReference"] == requester
    assert context["policyClosure"]["identity"] == pin
    assert context["context"]["snapshot"] == display
    delivery.reject_leaks(context, "returnReview", "returnPredecessor", "submitterSubject", delivery.PRIVATE)


def claim(owners, host, ledger, admission, queue, person, pin, filed, display, lost):
    def pending():
        status = host.status(admission)
        assert status["state"] not in ("failed", "cancelled", "completed")
        if status["state"] == "blocked":
            assert lost and status["reason"] == "unknown", status["reason"]
            return False
        return owners.request("casework", "/v1/review-tasks?queue=" + queue, person)[1]["items"]

    [task] = wait_for(pending, 75)
    assert task["subject"] == filed["subject"]
    # The same human is deliberately rostered, but has no right to decide
    # their own submission. Only an independent officer can claim this task.
    path = "/v1/review-tasks/" + task["taskId"] + "/claim"
    refusal = owners.request("casework", path, "licensing-clerk", method="POST",
                             key="self-" + task["taskId"], revision=task["revision"], expected=(403,))[1]
    assert refusal["code"] == "review.initiator-excluded"
    held = rich_reviews.Held(owners, person, task, pin)
    def accepted():
        return ledger.execute(
            "SELECT acceptance #> '{binding,receipt,accepted}',request #>> '{protected,requesterReference}' "
            "FROM registry_flow.flow_effects "
            "WHERE run_id=%s AND kind='review' AND phase='accepted'", (admission["run"],)).fetchall()

    [(receipt, requester)] = wait_for(accepted, 75)
    assert receipt == held.accepted
    check_holder(held.context, display, requester, pin)
    if lost:
        lost.verified(held.accepted, lost.lookups)
        print("Recovered one acceptance by its original key and digest, with no second submission.", flush=True)
    print("Independent reviewer claimed", queue, "task. Self-review excluded.", flush=True)
    return held


def decide(held, rules, number, returns):
    if number <= returns:
        decision = changes(rules, ("expiry", "category") if number == 1 else ("expiry",))
        if number == 1:
            altered = deepcopy(decision)
            altered["result"]["corrections"][0]["instruction"] += " Extra wording."
            held.settle(altered, refusal="altered-instruction")
        result = held.settle(decision)
        check_release(decision, result)
    else:
        if number > rules["limit"]["maximumReturns"]:
            task = held.call("")
            refusal = held.call("/decisions", method="POST", key="exhausted-" + task["taskId"],
                                revision=task["revision"], body=dict(decision=changes(rules, ("expiry",))),
                                expected=(409,))
            assert refusal["code"] == "review.submission-conflict"
            held.producer("/result", expected=(202,))
            print("Escalation queue refused a third return, leaving the decision pending.", flush=True)
        decision = dict(type="approve", outcome="renew")
        result = held.settle(decision)
        assert result["status"] == "approved"
    return decision, result


def effects(ledger, run, returned):
    rows = ledger.execute(
        "SELECT request->>'operation',operation_key,attempts,phase,disposition,request->'protected',"
        "acceptance #> '{binding,receipt,accepted}',output,evidence FROM registry_flow.flow_effects "
        "WHERE run_id=%s", (run,)).fetchall()
    assert len(rows) == 3
    assert {row[0] for row in rows} == {
        "register.read", "offices.review", "outbox.deliver" if returned else "register.action"}
    assert all((attempts, phase, disposition) == (1, "confirmed", "committed")
               for _, _, attempts, phase, disposition, *_ in rows)
    return {op: (key, proof, accepted, output, evidence)
            for op, key, _, _, _, proof, accepted, output, evidence in rows}


def check_registry(owners, before, result, channel, action):
    record = before["recordId"]
    assert before["revisionId"] == result["subject"]["version"] and before["domainData"]["status"] == "filed"
    after = register.inspect_licence(owners, record)
    with hosted.register_observer(owners) as db:
        rows = db.execute(
            "SELECT a.application_id::text,r.target_record_id::text,r.target_record_revision,r.mutation_kind,a.result_count "
            "FROM registry_internal.registry_immediate_action_results r JOIN "
            "registry_internal.registry_immediate_action_applications a USING(key_reference, action_id) "
            "WHERE r.action_id='renew_licence'").fetchall()
        assert db.execute("SELECT count(*) FROM registry_internal.registry_immediate_action_applications "
                          "WHERE action_id='renew_licence'").fetchone() == (int(bool(action)),)
    if result["status"] == RETURN:
        assert action is None and not rows and channel.key is None and not channel.replies
        assert after == before
        print("No renewal request, application, receipt or licence change on return.", flush=True)
        return
    assert result["status"] == "approved"
    key, _, _, _, evidence = action
    assert key == channel.key and len(channel.replies) == 2
    status, receipt = channel.replies[0]
    assert status == 200 and receipt["action"] == "renew_licence" and channel.replies[1] == (status, receipt)
    assert receipt["applicationId"] == evidence["applicationId"]
    inputs = channel.command["input"]
    assert inputs["approvalRequestId"] == result["requestId"] and inputs["approvalResultId"] == result["resultId"]
    assert inputs["licenceId"] == record and inputs["proposedExpiry"] == before["domainData"]["proposedExpiry"]
    assert renewal_sites.submission_digest(json.loads(inputs["approvalSubmission"])) == result["submissionDigest"]
    path = "/v1/actions/renew_licence?accessProfile=licensing_write"
    assert owners.request("breg", path, "write-worker", method="POST", key=key,
                          body=dict(lookupReceipt=channel.command))[1] == receipt
    revision = int(before["revisionId"]) + 1
    assert rows == [(receipt["applicationId"], record, revision, "patch", 1)]
    assert after["recordId"] == record and after["revisionId"] == str(revision)
    assert after["domainData"] == dict(before["domainData"], status="renewed", currentExpiry=inputs["proposedExpiry"],
                                      approvalRequestId=result["requestId"], approvalResultId=result["resultId"])
    print("BReg confirmed one guarded patch of the original licence at revision", revision, flush=True)


def check_office(owners, record, work, requester, results):
    """Match the retained owner case, decisions and exact predecessor proofs in the isolated office."""
    name = read(owners.source.parent / "casework/runtime.yaml")["identity"]["databaseId"]
    assert re.fullmatch(r"group-[0-9a-f]{12}", name)
    case = group_runs.digest_of(["registry.review.return.v1", "licensing", "licence", record, POLICY])
    with psycopg.connect(owners.env["RSTACK_DEV_DATABASE_URL"], dbname="cw_" + name[6:],
                         sslmode="verify-full", sslrootcert=owners.env["RSTACK_DEV_DATABASE_CA"],
                         options="-c default_transaction_read_only=on") as db:
        assert db.pgconn.ssl_in_use and db.execute("SHOW transaction_read_only").fetchone() == ("on",)
        assert db.execute("SELECT (SELECT count(*) FROM casework_review_requests), "
                          "(SELECT count(*) FROM casework_review_tasks), (SELECT count(*) FROM casework_review_decisions), "
                          "(SELECT count(*) FROM casework_review_results)").fetchone() == (len(results),) * 4
        slots = db.execute("SELECT return_case,return_round FROM casework_review_work_keys ORDER BY return_round")
        assert slots.fetchall() == [(case, i + 1) for i in range(len(results))]
        rows = db.execute(
            "SELECT r.request_id::text,r.work_id::text,r.requester_reference,r.work_round,r.return_replaces,"
            "r.lifecycle,t.queue_id,t.state,d.actor_issuer,d.actor_subject,d.profile_id,s.result_id::text,s.status "
            "FROM casework_review_requests r JOIN casework_review_tasks t USING(request_id) "
            "JOIN casework_review_decisions d USING(request_id) JOIN casework_review_results s USING(request_id) "
            "WHERE r.subject_id=%s ORDER BY r.work_round", (record,)).fetchall()
        successors = db.execute(
            "SELECT previous_request_id::text,previous_result_id::text,previous_digest,request_id::text "
            "FROM casework_review_successors").fetchall()
    assert rows == [(r["requestId"], work, requester, n, n if n > 1 else None, r["status"], queue, "decided",
                     signed_runs.ISSUER, staff, "licensing_reviewer", r["resultId"], r["status"])
                    for n, (r, queue, staff) in enumerate(results, 1)]
    assert set(successors) == {(prev["requestId"], prev["resultId"], prev["submissionDigest"], new["requestId"])
                               for (prev, *_), (new, *_) in pairwise(results)}
    print("Casework confirmed one case and work ID,", len(results), "decisions,", len(successors),
          "verified replacements.", flush=True)


def verify_notice(sms, delivered, decision, output):
    assert output["status"] == "delivered"
    receipt = delivery.message(sms, output["message"])
    assert receipt["status"] == receipt["report"] == "delivered" and receipt["dispatch"] == "submitted"
    delivered.append(notice(decision))
    print("Notifications delivered", len(decision["result"]["corrections"]), "approved corrections together.", flush=True)


def age_return(control, run):
    """Make only the completed run due for the disposable host's normal payload sweep."""
    assert control.execute(
        "UPDATE registry_flow.flow_runs SET ended_at=ended_at-interval '2 days',"
        "checked_at=checked_at-interval '2 days' WHERE run_id=%s AND ended_at IS NOT NULL "
        "AND payload_erased_at IS NULL", (run,)).rowcount == 1


def erased(ledger, run):
    wait_for(lambda: ledger.execute(
        "SELECT 1 FROM registry_flow.flow_runs WHERE run_id=%s AND payload_erased_at IS NOT NULL",
        (run,)).fetchone(), 30)
    assert ledger.execute(
        "SELECT input,producer,reference_key,output FROM registry_flow.flow_runs WHERE run_id=%s",
        (run,)).fetchone() == ({}, None, None, None)
    assert not ledger.execute("SELECT 1 FROM registry_flow.flow_execution WHERE run_id=%s", (run,)).fetchone()
    rows = ledger.execute(
        "SELECT request,acceptance,output,evidence FROM registry_flow.flow_effects WHERE run_id=%s",
        (run,)).fetchall()
    assert len(rows) == 3 and all((request, acceptance, output) == ({}, None, None) and set(evidence) == {"digest"}
                                  for request, acceptance, output, evidence in rows)
    proof, = ledger.execute("SELECT proof FROM registry_flow.flow_review_returns WHERE run_id=%s",
                            (run,)).fetchone()
    assert proof
    delivery.reject_leaks(proof, "display", "instruction", "corrections", "attachments",
                          "licensing-clerk", REASON, delivery.PRIVATE)
    return proof


def replay_filing(host, owners, ledger, connect, event, number, prior, predecessor):
    """Submit exact signed owner bytes twice and check the same durable receipt."""
    hosted.check_delivery(owners)
    path, body, original = next(row for row in owners.events if json.loads(row[1])["id"] == event)
    headers = {key: original[key] for key in ("Content-Type", "webhook-id", "webhook-timestamp", "webhook-signature")}

    def send(expected=202):
        return hosted.exchange(host.origin, path, headers=headers, method="POST", body=body, expected=(expected,))[1]

    if number == 2:
        # Model a legacy erased filing lacking a verifiable predecessor. Restore
        # only this fixture's original protected lookup before the valid replay.
        with connect(autocommit=True) as control:
            assert control.execute("UPDATE registry_flow.flow_review_returns SET proof=NULL WHERE run_id=%s",
                                   (prior,)).rowcount == 1
            assert send(409)["code"] == "flow.request.conflict"
            assert ledger.execute("SELECT count(*) FROM registry_flow.flow_runs").fetchone() == (1,)
            missing = host.cli("plan")["unavailableReviewReturns"]
            assert missing["runs"] == [prior] and missing["owner"] == "Casework" and missing["remedy"]
            assert control.execute("UPDATE registry_flow.flow_review_returns SET proof=%s WHERE run_id=%s "
                                   "AND successor IS NULL", (Jsonb(predecessor), prior)).rowcount == 1
        print("Missing predecessor proof refused without creating another run.", flush=True)
    if number == 3:
        # Hold the first worker turn while admission and maintenance use
        # separate connections. No business effect can start during the sweep.
        with connect() as gate, connect(autocommit=True) as control:
            gate.execute("LOCK TABLE registry_flow.flow_activity_receipts IN ACCESS EXCLUSIVE MODE")
            receipt = send()
            age_return(control, prior)
            erased(ledger, prior)
            assert not ledger.execute("SELECT 1 FROM registry_flow.flow_effects WHERE run_id=%s",
                                      (receipt["run"],)).fetchone()
    else:
        receipt = send()
    assert send() == receipt
    if prior:
        assert ledger.execute("SELECT successor::text FROM registry_flow.flow_review_returns WHERE run_id=%s",
                              (prior,)).fetchone() == (receipt["run"],)
        print("Signed redelivery preserved the same successor after payload cleanup.", flush=True)
    return receipt


def exercise(args):
    returns = 2 if args.scenario == "exhausted" else 1
    rounds = 1 if args.scenario == "first" else returns + 1
    channel = renewal_sites.Renewal(lose=True)
    loss = renewal_sites.LostVisit()
    with tempfile.TemporaryDirectory(prefix="flow-return-") as private, ExitStack() as stack:
        root = Path(private)
        cleanup = args.scenario == "exhausted"
        owners, sms, host, pin, rules, record = prepare(args, root, stack, channel, loss, capture=cleanup)
        connect = partial(psycopg.connect, host.env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"))
        ledger = stack.enter_context(connect(autocommit=True, options="-c default_transaction_read_only=on"))
        assert ledger.pgconn.ssl_in_use and ledger.execute("SHOW transaction_read_only").fetchone() == ("on",)
        running = stack.enter_context(ExitStack())

        def start():
            running.enter_context(hosted.serving(host.command, host.env, host.origin))

        start()
        runs, results, delivered = set(), [], []
        filed = work = requester = run = None
        delivery.assert_inbox(delivery.inbox(sms), [])
        for number in range(1, rounds + 1):
            predecessor = None
            if cleanup and number == 2:
                running.close()
                with connect() as control:
                    age_return(control, run)
                start()
                predecessor = erased(ledger, run)
            lost = loss if number == 2 else None
            if lost:
                lost.armed = True
                lost.release.set()
            filed, display = submit(owners, record, number + 1, filed)
            event, reference, revision = hosted.committed_record(owners, host.hook["eventType"], number - 1)
            assert revision == number + 1
            if cleanup:
                receipt = replay_filing(host, owners, ledger, connect, event, number, run, predecessor)
            [admission] = wait_for(lambda: [r for r in host.lookup(reference) if r["run"] not in runs], 90)
            run = admission["run"]
            if cleanup:
                assert receipt["run"] == run
            runs.add(run)
            if lost:
                recover_acceptance(lost, ledger, run, running.close, start)
            before = register.inspect_licence(owners, record)
            limit = rules["limit"]
            queue = limit["escalationQueue"] if number > limit["maximumReturns"] else "licensing"
            person = "relief" if number % 2 == 0 else "staff"
            held = claim(owners, host, ledger, admission, queue, person, pin, filed, display, lost)
            assert held.accepted["requestId"] not in {r["requestId"] for r, *_ in results}
            decision, result = decide(held, rules, number, returns)
            returned = result["status"] == RETURN
            if not returned:
                renewal_sites.recover_receipt(channel, ledger, host, admission, running.close, start)
            final = host.completed(admission, RETURN if returned else "done", None)
            assert host.output(final) == {}
            check_private(final, decision)
            if not cleanup:
                hosted.check_delivery(owners)
            rows = effects(ledger, run, returned)
            key, proof, accepted, output, evidence = rows["offices.review"]
            assert key == loss.keys[number - 1] and loss.keys.count(key) == 1
            assert accepted == held.accepted and evidence["result"] == result
            producer = proof["producer"]
            assert (producer["eventId"], producer["source"], producer["reference"], producer["revision"]) == (
                event, host.hook["source"], reference, revision)
            assert producer["objectType"] == "licence" and "actionId" not in producer
            assert producer["predecessor"] == ("firstSubmission" if number == 1 else {"revision": revision - 1})
            if number == 1:
                work, requester = proof["workId"], key
            previous = results[-1][0] if results else None
            check_submission(evidence["request"], proof, result, filed, display, number, previous, work, requester)
            check_projection(output, result)
            results.append((result, queue, person))
            check_office(owners, record, work, requester, results)
            check_registry(owners, before, result, channel, rows.get("register.action"))
            if returned:
                verify_notice(sms, delivered, decision, rows["outbox.deliver"][3])
            delivery.assert_inbox(delivery.inbox(sms), delivered)
            assert {r["run"] for r in host.lookup(reference)} == ({run} if cleanup else runs)
            for retained, *_ in results:
                route = "/v1/review-requests/" + retained["requestId"] + "/result"
                assert owners.request("casework", route, office.WORKER)[1] == retained
        assert len(delivered) == returns and len(runs) == len(loss.keys) == rounds
        assert len(loss.lookups) == int(rounds > 1)
        if cleanup:
            wait_for(lambda: ledger.execute(
                "SELECT count(*) FROM registry_flow.flow_review_returns "
                "WHERE successor IS NOT NULL AND successor_step IS NOT NULL AND proof IS NULL"
            ).fetchone() == (returns,), 30)
    print("Formal return", args.scenario, "passed with", rounds, "reviews and", returns,
          "recipient deliveries. Disposable owners stopped.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--postgres-bin-dir", required=True, type=Path)
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--expected-digest")
    parser.add_argument("--scenario", choices=["first", "successor", "exhausted"], default="exhausted")
    args = parser.parse_args()
    args.flow_bin_dir = (args.flow_bin_dir or args.bin_dir).resolve()
    args.bin_dir, args.postgres_bin_dir = args.bin_dir.resolve(), args.postgres_bin_dir.resolve()
    exercise(args)


if __name__ == "__main__":
    main()

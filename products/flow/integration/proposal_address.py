# SPDX-License-Identifier: Apache-2.0
"""A BReg-reviewed address change. See proposal_address/README.md for the live checks."""

import argparse
from contextlib import contextmanager, ExitStack
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid

import psycopg

import delivery
import delivery_runs
import hosted
import issuance_runs
import licensing
import upgrade
from admission import check_admission, replay_event
from issuance_evidence import replay_listener
from projects import PRODUCTS, bind_hook, closed, read, write
from receiver import wait_for

CASES = ("automatic", "manual", "read-only")
PROCESS = "address_change"
ACTION = "change-address"
REGISTER = "breg.registry"
WORKER = "address-worker"
FIXTURE = PRODUCTS / "breg/acceptance/reviewed-evidence-journey"
OLD, NEW = "1 First Lane", "27 Market Road"
ANSWER = "The new address is my primary residence."
SETTINGS = dict(action=ACTION, version="R2")
SMS = dict(sender="counter", template="address", version="1", selector="resident",
           locale="en", evidence="delivered")
REVISION = dict(type="integer", minimum=1, maximum=9007199254740991)


def owner_project(root, binaries, case, origin):
    """Pair a current-source Casework policy with BReg's actual generated context."""
    source = root / "source"
    source.mkdir(mode=0o700)
    registry = read(Path(__file__).with_name("proposal_address") / "registry.yaml")
    profiles = registry["accessProfiles"]
    dev = read(FIXTURE / "dev.yaml")
    service = read(FIXTURE / "service.yaml")
    people, roles = dev["people"], service["roles"]
    people.pop("source")
    roles.pop("evidence-source")
    people["other"] = dict(people["operator"], subject="another-resident")
    dev["bindings"]["caseworkContextProvider"]["action"] = ACTION
    if case == "automatic":
        registry["actions"][ACTION]["execution"]["proposal"].pop("application")
    if case != "read-only":
        for mapping in (profiles, people, roles):
            mapping.pop("applier")
    if case == "manual":
        executor = profiles["executor"] = deepcopy(profiles["observer"])
        executor.update(requesterClients=["executor"], requiredScopes=["registry:execute"])
        executor["permissions"]["proposals"][0]["operations"].append("apply")
    for name in ("observer", "executor"):
        if name in profiles:
            roles[name] = dict(actorKind="service", claims=["registry_principal"], accessProfiles=dict(breg=[name]))
            people[name] = dict(subject=name, client=name, roles=[name])
    bind_hook(source, dev, "submissions", origin, PROCESS)
    dev["externalBreg"]["hooks"]["submissions"]["path"] = f"/v1/triggers/{PROCESS}/events"
    registry_dir = source / "registry"
    write(registry_dir / "registry.yaml", registry)
    tests = read(FIXTURE / "registry/tests/journeys.yaml")
    first = tests["journeys"][0]["steps"][0]
    first.update(recordType="resident", request=dict(type="create", data=dict(address=OLD)),
                 expect=dict(outcome="success", status=201, fields=dict(address=OLD)))
    first.pop("capture")
    first["claims"]["actorKind"] = "human"
    tests["journeys"] = [dict(id="create-resident", steps=[first])]
    write(registry_dir / "tests/journeys.yaml", tests)

    generated = root / "contracts"
    licensing.report(binaries / "bregctl", "generate", "schemas", registry_dir, "--output", generated)
    pin = read(generated / "generated/review-context-schemas/index.json")[ACTION]
    office = read(FIXTURE / "casework/casework.yaml")
    office["queues"]["reviews"]["label"] = "Changes of address"
    policy = office["reviewPolicies"].pop("status-review")
    policy["context"]["contract"] = dict(id=pin["id"], revision=pin["revision"], schemaDigest=pin["digest"])
    policy["displaySchema"]["$ref"] = "schemas/address.schema.json"
    office["reviewPolicies"]["address-review"] = policy
    office["trustedProducers"]["registry"]["reviewPolicies"] = ["address-review"]
    write(source / "casework/casework.yaml", office)
    (source / "casework/schemas").mkdir()
    shutil.copyfile(generated / pin["path"], source / "casework/schemas/address.schema.json")

    starter = PRODUCTS / "notifications/examples/starter"
    dev["products"]["notifications"] = dict(path="notifications")
    notifications = read(starter / "dev.yaml")
    dev["audiences"].update(notifications["audiences"])
    roles.update(read(starter / "service.yaml")["roles"])
    people.update({"notifications-" + key: value for key, value in notifications["people"].items()})
    model = read(starter / "notifications.yaml")
    model["providers"].pop("mail-relay")
    model["senderProfiles"] = dict(counter=model["senderProfiles"]["reminders-sms"])
    model["templates"] = [dict(id="address", version="1")]
    model["accessProfiles"]["case-notices"].update(senderProfiles=["counter"], templates=["address"])
    write(source / "notifications/notifications.yaml", model)
    shutil.copytree(starter / "providers", source / "notifications/providers")
    template = source / "notifications/templates/address/1"
    shutil.copytree(starter / "templates/appointment-reminder-sms/1", template)
    write(template / "schema.json", closed(revision=REVISION))
    write(template / "sample.json", dict(revision=5))
    (template / "en/text.j2").write_text("Address change applied. Revision {{ revision }}.")
    write(source / "service.yaml", service)
    write(source / "dev.yaml", dev)
    journeys = read(FIXTURE / "dev-journeys.yaml")
    # Only bootstrap the real review queue. File and decide through the live APIs.
    journeys["journeys"] = [dict(id="directory", steps=journeys["journeys"][0]["steps"][:1])]
    write(source / "dev-journeys.yaml", journeys)
    return source


@contextmanager
def owners(args, case):
    with ExitStack() as stack:
        listener = replay_listener(stack)
        origin = f"http://127.0.0.1:{listener.server_port}"

        def prepare(root, binaries, variant):
            source = owner_project(root, binaries, variant, origin)
            key = (source / "fixture/submissions-key").read_bytes()
            listener.binding = (f"/v1/triggers/{PROCESS}/events", key)
            return source

        service = stack.enter_context(delivery_runs.owners(
            args.bin_dir, args.postgres_bin_dir, case, prepare=prepare))
        service.events = listener.events
        yield service


def check_submission(submitted, actual):
    for name in ("id", "submissionVersion", "effectDigest", "actionId", "actionRevision"):
        assert submitted[name] == actual[name], name
    assert actual["revision"] >= submitted["revision"]


def file_change(service):
    resident = service.request("breg", "/v1/records/residents", "operator", key="resident",
                               method="POST", body=dict(data=dict(address=OLD)), expected=(201,))[1]["data"]
    assert resident["revisionId"] == "1"
    identifier = resident["recordId"]
    body = dict(input=dict(subjectId=identifier, address=NEW))
    _, draft, headers = service.request("breg", f"/v1/actions/{ACTION}/proposals", "operator",
                                        method="POST", key="start", body=body, expected=(201,))
    submitted = service.request("breg", "/v1/proposals/" + draft["id"] + "/submit", "operator",
                                method="POST", key="submit", body={}, headers={"If-Match": headers["etag"]})[1]
    assert submitted["state"] == "submitted" and submitted["input"] == body["input"]
    assert submitted["submissionVersion"] == 1 and submitted["revision"] == draft["revision"] + 1
    assert submitted["actionId"] == ACTION and submitted["effectDigest"]
    return submitted


def observe(service, submitted, person="observer"):
    path = f"/v1/proposals/{submitted['id']}/submissions/{submitted['submissionVersion']}"
    proof = service.request("breg", path, person, headers={"Registry-Proposal-Status": "submission-v1"})[1]
    check_submission(submitted, proof)
    return proof


def review(service, submitted):
    """Only Casework staff can ask and decide. Answer is a human party operation."""
    def staff(path, **options):
        return service.request("casework", "/v1/review-tasks" + path, "reviewer",
                               headers={"Registry-Source-Profile": "reviewer",
                                        "Registry-Source-Authorization": service.token("reviewer", "breg")["Authorization"]},
                               **options)[1]

    task, = wait_for(lambda: staff("?queue=reviews")["items"], 75)
    subject = task["subject"]
    assert subject["id"] == submitted["id"] and subject["version"] == str(submitted["submissionVersion"])
    assert subject["digest"] == submitted["effectDigest"] and subject["type"] == "proposal"
    path = "/" + task["taskId"]
    display = staff(path + "/context")["context"]["projection"]["display"]
    assert display == dict(subjectId=submitted["input"]["subjectId"], currentAddress=OLD, proposedAddress=NEW)
    claimed = staff(path + "/claim", method="POST", revision=task["revision"], key="claim")
    asked = staff(path + "/asks", method="POST", key="ask", revision=claimed["revision"],
                  body=dict(text="Is this your primary residence?", wants=[dict(kind="answer")]))
    assert asked["ask"]["state"] == "open"
    ask = asked["ask"]["askId"]
    proposal = "/v1/proposals/" + submitted["id"]

    def current():
        return service.request("breg", proposal, "operator")[1]

    item = wait_for(lambda: p if (p := current()).get("turn") == "party" and p.get("asks") else None, 75)
    check_submission(submitted, item)
    opened, = item["asks"]
    assert opened["id"] == ask and opened["state"] == "open"
    proof = observe(service, submitted, "operator")
    assert proof["disposition"] == "open-ask" and proof["askId"] == ask and proof["revision"] == item["revision"]
    assert observe(service, submitted)["disposition"] == "pending"
    link = opened["links"]["answer"]

    def answer(actor, identifier, key, expected=(200,)):
        return service.request("breg", f"{proposal}/asks/{identifier}/answer", actor,
                               method="POST", key=key, headers={"If-Match": link["ifMatch"]},
                               body=dict(text=ANSWER), expected=expected)[1]

    answer("other", ask, "other-subject", (403, 404))
    answer("operator", str(uuid.uuid4()), "wrong-ask", (404, 409, 422))
    untouched = current()
    assert untouched["revision"] == item["revision"] and untouched["asks"] == item["asks"]
    reply = answer("operator", ask, "answer")
    check_submission(submitted, reply)
    assert reply["revision"] == item["revision"] + 1
    assert answer("operator", ask, "answer") == reply
    answered = wait_for(lambda: t if (t := staff(path))["marker"] == "answered" else None, 75)
    mirrored, = staff(path + "/context")["asks"]
    assert mirrored["askId"] == ask and mirrored["taskId"] == task["taskId"]
    assert mirrored["answer"]["text"] == ANSWER
    assert not delivery.inbox(service)
    staff(path + "/decisions", method="POST", revision=answered["revision"], key="decision",
          body=dict(decision=dict(type="approve", outcome="approved")), expected=(204,))
    result = service.request("casework", f"/v1/review-requests/{task['requestId']}/result", "producer")[1]
    assert result["subject"] == subject and result["status"] == "approved"
    return task["requestId"], ask


def eligible(service, submitted, person):
    """A real manual caller must have the fresh promoted link and owner disposition."""
    def ready():
        proof = observe(service, submitted, person)
        return proof if proof["disposition"] == "ready-to-apply" else None

    proof = wait_for(ready, 75)
    path = "/v1/proposals/" + submitted["id"]
    current = service.request("breg", path, person)[1]
    assert current["revision"] == proof["revision"]
    assert current["decision"]["status"] == "approved" and not delivery.inbox(service)
    link = current["links"]["apply"]
    assert link["availability"]["available"] and link["availability"]["observedRevision"] == proof["revision"]
    # Another caller's eligibility never gives the installed observer a write grant.
    observer = service.request("breg", path, "observer")[1]
    assert "apply" not in observer["links"]
    assert observe(service, submitted)["disposition"] == "pending"
    return current


def manual_application(service, ready, person, key="apply", *, lookup=False):
    path = "/v1/proposals/" + ready["id"] + "/apply"
    body = {field: ready[field] for field in ("submissionVersion", "effectDigest")}
    if lookup:
        original = {field: ready[field] for field in ("actionId", "actionRevision", "revision", "submissionVersion")}
        body = dict(observeReceipt=dict(original, command=body))
    result = service.request("breg", path, person, method="POST", key=key,
                             headers={"If-Match": ready["links"]["apply"]["ifMatch"]}, body=body)[1]
    check_submission(ready, result)
    assert result["state"] == "applied" and result["revision"] == ready["revision"] + 1
    return result["application"]["applicationId"]


def applied(service, submitted, request, ask):
    path = "/v1/proposals/" + submitted["id"]
    item = wait_for(lambda: p if (p := service.request("breg", path, "operator")[1])["state"] == "applied"
                    else None, 90)
    check_submission(submitted, item)
    proof = observe(service, submitted)
    assert proof["revision"] == item["revision"] and proof["disposition"] == "applied"
    # Capture the genuine applied hook but never forward it to Flow.
    def missing():
        events = (json.loads(raw) for _, raw, _ in service.events)
        return [event["data"] for event in events if event["type"] == "proposal.applied"]

    event, = wait_for(missing, 60)
    assert event["proposalId"] == item["id"] and event["revision"] == item["revision"]
    assert event["effectDigest"] == submitted["effectDigest"] and event["state"] == "applied"
    assert event["submissionVersion"] == submitted["submissionVersion"]
    application = item["application"]
    assert application["effectDigest"] == submitted["effectDigest"]
    assert application["submissionVersion"] == submitted["submissionVersion"]
    resident = submitted["input"]["subjectId"]
    row = service.request("breg", "/v1/records/residents/" + resident, "operator")[1]["data"]
    assert row["revisionId"] == "2" and row["domainData"] == dict(address=NEW)
    with hosted.register_observer(service) as db:
        assert db.execute("SELECT count(*) FROM registry_internal.registry_proposal_applications").fetchone() == (1,)
        changes = db.execute(
            "SELECT application_id::text, proposal_id::text, submission_version, effect_digest, "
            "target_record_id::text, target_revision FROM registry_internal.registry_proposal_applications "
            "JOIN registry_internal.registry_proposal_results USING(action_id,proposal_id,submission_version)"
        ).fetchall()
        assert changes == [(application["applicationId"], submitted["id"], submitted["submissionVersion"],
                            submitted["effectDigest"], resident, 2)]
        assert db.execute(
            "SELECT review_request_id::text, ask_id::text, proposal_id::text, delivery_state "
            "FROM registry_internal.registry_proposal_review_ask_answers"
        ).fetchall() == [(request, ask, submitted["id"], "delivered")]
    with hosted.owner_observer(service, "casework") as db:
        requests = db.execute(
            "SELECT request_id::text, subject_id, subject_digest FROM casework_review_requests"
        ).fetchall()
        assert requests == [(request, submitted["id"], submitted["effectDigest"])]
        assert db.execute("SELECT count(*) FROM casework_review_tasks").fetchone() == (1,)
    return item


def notice_body(item, key):
    return dict(senderProfile=SMS["sender"], to=dict(phone=delivery.PHONE), locale=SMS["locale"],
                template=dict(id=SMS["template"], version=SMS["version"]), data=dict(revision=item["revision"]),
                correlationId=key)


def verify_notice(service, item, message, key):
    submitted = service.request("notifications", "/v1/messages/receipt", "notifications-case-system",
                                method="POST", key=key, body=notice_body(item, key))[1]
    assert submitted["id"] == message
    receipt = wait_for(lambda: r if (r := delivery.message(service, message)).get("report") == "delivered"
                       else None, 60)
    assert receipt["status"] == "delivered" and receipt["dispatch"] == "submitted"
    delivery.assert_inbox(delivery.inbox(service), [f"Address change applied. Revision {item['revision']}."])


def owner_control(service, case, submitted):
    """Independent control through the owners. No Flow acceptance is implied."""
    request, ask = review(service, submitted)
    application = None
    if case != "automatic":
        person = "applier" if case == "read-only" else "executor"
        ready = eligible(service, submitted, person)
        application = manual_application(service, ready, person)
        assert manual_application(service, ready, person, lookup=True) == application
    item = applied(service, submitted, request, ask)
    if case != "automatic":
        assert application is not None and application == item["application"]["applicationId"]
    receipt = service.request("notifications", "/v1/messages", "notifications-case-system",
                              method="POST", key="notify", body=notice_body(item, "notify"),
                              expected=(201, 202))[1]
    verify_notice(service, item, receipt["id"], "notify")
    print(case, "owner control only. One review, one answered ask, one change and one delivered SMS.")


HANDLE = dict(proposalId=dict(type="reference", basis="confirmed",
                             resource=dict(source=REGISTER, kind="proposal", name=ACTION)),
              revision=dict(REVISION, basis="confirmed"),
              submissionVersion=dict(type="integer", minimum=1, maximum=4294967295, basis="confirmed"))
ENDS = ["rejected", "cancelled", "changes-requested", "needs-resubmission", "superseded"]
FORMAT = "id.registrystack.org/formats/flow"


def project(root, case, *, control=False):
    """Build editable v2 sources. Never infer a review decision or fabricate a readiness edge."""
    journey = delivery_runs.Journey(PROCESS)
    journey.nodes[0] = ('<startEvent id="start" name="Address change submitted"><extensionElements>'
                        '<flow:event ref="register.submitted" version="1"/></extensionElements>'
                        '<messageEventDefinition messageRef="submitted"/></startEvent>')
    projection = dict(projection="current")
    recovery = dict(method="read", protection="none", maximumAttempts=1, retryDelaySeconds=2,
                    windowSeconds=86400, evidenceSeconds=86400)

    def code(*values):
        return dict(type="code", basis="confirmed", codes=list(values))

    def origin(step, key):
        return dict(group="handle", provider=REGISTER, operation=step, field=key,
                    settings=projection if step == "current" else SETTINGS)

    trigger = dict(provider=REGISTER, event="submitted", version="1")
    fields = {key: HANDLE[key] for key in ("proposalId", "revision")}
    current = dict(activity="read-record", recipient="registry", purpose="address", settings=projection,
                   inputs=fields, outputs=dict(HANDLE, status=code("loaded"), state=code("submitted")),
                   origins={k: dict(group="event", start=True, trigger=trigger, field=k) for k in fields},
                   recovery=recovery)
    journey.call("current", "register", "current", current)

    def transition(name, previous, statuses, **selection):
        writing = name == "apply"
        operation = dict(activity="proposal-operation" if writing else "await-proposal",
                         recipient="registry", purpose="address", settings=SETTINGS, inputs=HANDLE,
                         origins={k: origin(previous, k) for k in HANDLE}, recovery=recovery,
                         outputs=dict(HANDLE, status=code(*statuses)), **selection)
        if writing:
            operation["decision"] = "none"
            operation["recovery"] = dict(recovery, method="lookup", settlement="by-key")
            for k, field in HANDLE.items():
                operation["outputs"][k] = dict(field, on=["committed"])
        else:
            operation["correlates"] = {k: k for k in ("proposalId", "submissionVersion")}
        journey.call(name, "register", name, operation, {k: f"{previous}.{k}" for k in HANDLE})

    if control:
        journey.end("observed")
    else:
        wait = dict(applicationMode="automatic" if case == "automatic" else "manual",
                    reconciliationIntervalSeconds=3, maximumProposalWaitSeconds=86400)
        if case == "manual":
            transition("eligible", "current", ["ready-to-apply", "applied", *ENDS], wait=dict(wait, until="resolution"))
            transition("apply", "eligible", ["committed", "refused", "conflict"], proposal=dict(command="apply"))
        transition("settle", "apply" if case == "manual" else "current", ["applied", *ENDS],
                   wait=dict(wait, until="settlement"))

        notice = delivery_runs.capability(
            "send-message", SMS, dict(application=HANDLE["proposalId"], revision=HANDLE["revision"]),
            dict(message=dict(type="reference", publish=True)), delivery_runs.DELIVERY_STATUSES,
            dict(application=origin("settle", "proposalId"), revision=origin("settle", "revision")))
        notice.update(recipient="resident", purpose="address")
        notice["recovery"]["settlement"] = "by-key"
        journey.call("notify", "outbox", "notify", notice,
                     dict(application="settle.proposalId", revision="settle.revision"))
        journey.end("completed", message="notify.message")
    providers = root / "contracts/providers"
    connections = dict(register=REGISTER)
    if not control:
        connections["outbox"] = "messaging.address"
    for alias, name in connections.items():
        contract = dict(apiVersion=FORMAT + "/provider/v1alpha2", kind="FlowProvider", provider=name,
                        version="2", operations=journey.providers[alias])
        if alias == "register":
            contract["events"] = dict(submitted=dict(version="1", fields=HANDLE))
        write(providers / (name + ".json"), contract)
    model = """<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:address"
    expressionLanguage="urn:registry:flow:condition:1">
  <message id="submitted" name="Address change submitted"/>
  <process id="address_change" isExecutable="true">
    """ + "\n    ".join(journey.nodes + journey.edges) + """
  </process>
</definitions>
"""
    path = "processes/change.bpmn"
    (root / "processes").mkdir()
    (root / path).write_text(model)
    process = dict(file=path, asService=dict(role=WORKER, products=list(connections)))
    write(root / "flow.yaml", dict(apiVersion=FORMAT + "/project/v1alpha2", kind="FlowProject",
                                   project=dict(id=PROCESS, version="1"),
                                   processes={PROCESS: process}, connections=connections))


def installation(service, source, env, submitted):
    """Select one live product credential per operation. Never install a person's token."""
    _, hook = hosted.hook_binding("submission", service.run)
    hook.update(actionId=ACTION, provider="register",
                source=f"urn:registrystack:registry:registry:instance:dev-{service.run}-breg")
    env["EVENT_KEY"] = (service.source / "fixture/submissions-key").read_text()
    dev = read(service.source / "dev.yaml")
    meta = service.request("breg", "/v1/registry?accessProfile=observer", "observer")[1]
    definition, = [action["revision"] for action in meta["actions"] if action["id"] == ACTION]
    assert meta["id"] == "registry" and definition == submitted["actionRevision"]
    common = dict(source=meta["id"], registryRevision=meta["revision"])
    action = dict(action=ACTION, definitionRevision=definition, maximumBytes=65536)
    profiles, providers = {}, {}

    def variant(name):
        if name == "current":
            request = dict(type="current", proposalId="proposalId", revision="revision",
                           version="revision", state="state", fields={})
            proposal = dict(action, request=request, status="loaded", identity="proposalId",
                            submission="submissionVersion")
            return dict(register=dict(common, proposal=proposal))
        if name == "notify":
            entry = dict(source=hook["source"], objectType="proposal", process=PROCESS,
                         selector=SMS["selector"], application=submitted["id"], recipient="resident",
                         address=dict(phone=delivery.PHONE))
            return dict(delivery=dict(type="message", data=dict(revision="revision"), transport="sms-reports",
                                      directory=delivery_runs.prepare_directory(env, "CONTACTS", [entry])))
        assert name in ("eligible", "apply", "settle")
        return dict(commands=dict(common, **action, version=SETTINGS["version"],
                                  operation="apply" if name == "apply" else "wait"))

    for alias, identity in read(source / "flow.yaml")["connections"].items():
        raw = (source / "contracts/providers" / (identity + ".json")).read_bytes()
        product = "notifications" if identity == "messaging.address" else identity.partition(".")[0]
        ref = alias.upper() + "_EXPORT"
        env[ref] = raw.decode()
        grants = {}
        profiles[alias] = []
        for name, (contract,) in json.loads(raw)["operations"].items():
            profile = "executor" if name in ("eligible", "apply") else "observer"
            person = profile
            if name == "notify":
                profile, person = "case-notices", "notifications-case-system"
            if profile not in profiles[alias]:
                profiles[alias].append(profile)
            token = name.upper() + "_TOKEN"
            env[token] = service.token(person, product)["Authorization"].split(" ", 1)[1]
            chosen = dict(settings=contract["settings"], **variant(name))
            grants[name] = dict(hosted.grant(profile, WORKER, token), variants=[chosen])
        providers[alias] = dict(provider=identity, contractRef="secret:env/" + ref,
                                expectedDigest=delivery.digest(raw), endpoint=service.origins[product],
                                audience=dev["audiences"][product], operations=grants)
    roles = {"flow-operator": hosted.role(flow=["inspect"]), WORKER: hosted.role(**profiles)}
    settings = dict(apiVersion=FORMAT + "/installation/v1alpha2", kind="FlowInstallation",
                    secretProviders=dict(environment={}),
                    providers=providers, hooks={PROCESS: hook})
    return settings, roles, hook


def installed(args, root, stack, source, digest, service, submitted):
    address, origin, env = issuance_runs.host_environment(args, root, stack)
    config, roles, hook = installation(service, source, env, submitted)
    write(root / "installation.yaml", config)
    host = issuance_runs.create_host(args, root, env, address, origin, hook, roles, digest)
    host.cli("capabilities")
    host.cli("migrate")
    plan = host.cli("plan")
    assert plan["packageDigest"] == digest
    assert set(plan["operations"]) == {f"{alias}.{name}" for alias, provider in config["providers"].items()
                                      for name in provider["operations"]}
    host.cli("apply", "--operator", "supervisor", "--approved-plan", "different", denied=True)
    activation = host.cli("apply", "--operator", "supervisor", "--approved-plan", plan["planDigest"])
    ledger = stack.enter_context(psycopg.connect(
        host.env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
        autocommit=True, options="-c default_transaction_read_only=on"))
    assert ledger.pgconn.ssl_in_use and ledger.execute("SHOW transaction_read_only").fetchone() == ("on",)
    return host, ledger, plan, activation["activation"]


def effects(db, admission, plan, activation):
    run = admission["run"]
    pin, = db.execute(
        "SELECT r.activation_id::text, a.package_digest, p.binding_revision, p.version "
        "FROM registry_flow.flow_runs r JOIN registry_flow.flow_packages p USING(activation_id) "
        "JOIN registry_flow.flow_activations a USING(activation_id) WHERE r.run_id=%s", (run,)
    ).fetchall()
    assert pin == (activation, plan["packageDigest"], plan["bindingRevision"], admission["version"])
    rows = db.execute(
        "SELECT request #>> '{call,step}', operation_key, request->>'operationKey', "
        "request->>'bindingRevision', request #> '{call,values}', output, evidence, phase "
        "FROM registry_flow.flow_effects WHERE run_id=%s", (run,)
    ).fetchall()
    assert len({row[0] for row in rows}) == len({row[1] for row in rows}) == len(rows)
    result = {}
    for step, key, original, binding, values, output, proof, phase in rows:
        assert key and key == original and binding == plan["bindingRevision"]
        result[step] = dict(key=key, values=values, output=output, proof=proof, phase=phase)
    return result


def check_projection(effect, submitted):
    assert effect["phase"] == "confirmed"
    assert effect["output"] == dict(status="loaded", state="submitted", proposalId=submitted["id"],
                                    revision=submitted["revision"], submissionVersion=submitted["submissionVersion"])
    proof = effect["proof"]
    assert proof["proposalId"] == submitted["id"] and proof["source"] == "registry"
    assert proof["action"] == ACTION and proof["actionRevision"] == submitted["actionRevision"]
    for name in ("revision", "submissionVersion", "effectDigest"):
        assert proof[name] == submitted[name]


def awaiting(host, ledger, admission, plan, activation, step, *, after=None):
    """Observe a persisted wait, with no open transaction across a worker restart."""
    def pending():
        status = host.status(admission)
        assert status["state"] in ("accepted", "running", "waiting"), status["reason"]
        if status["state"] != "waiting" or not status["checkExpectedAt"]:
            return None
        if after is not None and status["checkExpectedAt"] == after:
            return None
        rows = effects(ledger, admission, plan, activation)
        if step not in rows:
            return None
        assert set(rows) == {"current", step} and not rows[step]["output"]
        return rows, status["checkExpectedAt"]

    return wait_for(pending, 60)


def check_outcome(service, case, submitted, ready, item, rows, binding, message, ledger):
    expected = {"current", "settle", "notify"}
    if case == "manual":
        expected.update(("eligible", "apply"))
    assert set(rows) == expected and all(row["phase"] == "confirmed" for row in rows.values())
    check_projection(rows["current"], submitted)
    application = item["application"]["applicationId"]
    previous = rows["current"]["output"]
    steps = [("settle", "applied", item)]
    if case == "manual":
        assert manual_application(service, ready, "executor", rows["apply"]["key"], lookup=True) == application
        steps = [("eligible", "ready-to-apply", ready), ("apply", "committed", item), *steps]
    for name, status, owner in steps:
        effect = rows[name]
        assert effect["values"] == {key: previous[key] for key in HANDLE}
        output, proof = effect["output"], effect["proof"]
        assert output == dict(status=status, proposalId=submitted["id"], revision=owner["revision"],
                              submissionVersion=submitted["submissionVersion"])
        assert proof["operationKey"] == effect["key"] and proof["bindingRevision"] == binding
        assert all(proof[key] == output[key] for key in HANDLE)
        assert proof["actionRevision"] == submitted["actionRevision"]
        assert proof["effectDigest"] == submitted["effectDigest"]
        if name != "eligible":
            assert proof["applicationId"] == application
        previous = output
    notify = rows["notify"]
    assert notify["proof"]["trace"]["key"] == notify["key"]
    assert notify["values"] == dict(application=submitted["id"], revision=item["revision"])
    assert notify["output"] == dict(status="delivered", message=message)
    (key,), = ledger.execute(
        "SELECT child_key FROM registry_flow.flow_delivery_children WHERE parent_key=%s AND child_key<>parent_key",
        (notify["key"],)
    ).fetchall()
    verify_notice(service, item, message, key)


def hosted_change(service, case, submitted, host, ledger, plan, activation, admission, reference, prior, held):
    # The service is stopped here. Only a person can answer an ask. Only
    # BReg can commission the review, confirm eligibility and change the record.
    ready = None
    if case == "read-only":
        request, ask, ready = held
        manual_application(service, ready, "applier")
    else:
        request, ask = review(service, submitted)
    if case == "manual":
        ready = eligible(service, submitted, "executor")
        with upgrade.worker(host, plan):
            wait_for(lambda: observe(service, submitted)["disposition"] == "applied", 90)
    item = applied(service, submitted, request, ask)
    if case != "manual":
        assert not delivery.inbox(service)
    # The signed applied hook stays in the receiver. The worker must
    # recover on the original keys and consult the retained submission.
    with upgrade.worker(host, plan):
        terminal = host.completed(admission, "completed", reference)
        message = host.output(terminal)["message"]
        rows = effects(ledger, admission, plan, activation)
        assert all(rows[step]["key"] == effect["key"] for step, effect in prior.items())
        replay_event(service, host, reference, admission)
        assert host.status(admission)["receipt"] == terminal["receipt"]
        assert effects(ledger, admission, plan, activation) == rows
        check_outcome(service, case, submitted, ready, item, rows, plan["bindingRevision"], message, ledger)
    print(case, "installed. One review, one answered ask, one change and one delivered SMS.")


def exercise(args, case):
    with tempfile.TemporaryDirectory(prefix="address-") as private, ExitStack() as stack:
        root = Path(private)
        source = root / "source"
        project(source, case, control=args.owner_control)
        flow = args.flow_bin_dir / "flow"
        checked = subprocess.run([flow, "check", source, "--format", "json"], capture_output=True, timeout=60, check=False)
        report = json.loads(checked.stdout)
        if checked.returncode or not report["ok"]:
            raise RuntimeError([(d["code"], d["field"]) for d in report["diagnostics"]])
        digest = upgrade.build(flow, source, root / "package", os.environ)
        assert digest == report["digest"]
        if args.expected_digest and args.expected_digest != digest:
            raise ValueError("unexpected address-change package digest")
        print(case, "package", digest, flush=True)
        service = stack.enter_context(owners(args, case))
        submitted = file_change(service)
        host, ledger, plan, activation = installed(args, root, stack, source, digest, service, submitted)
        # A lifecycle log must never share stdout with the shutdown receipt.
        host.env["RUST_LOG"] = "duroxide::runtime::lifecycle=info"
        wait_for(lambda: len(service.events) >= 2, 90)
        reference = "/v1/proposals/" + submitted["id"]
        with upgrade.worker(host, plan):
            admission = check_admission(service, host.origin, host.headers, "proposal")
            if args.owner_control:
                terminal = host.completed(admission, "observed", reference)
                current = effects(ledger, admission, plan, activation)
                assert set(current) == {"current"}
                check_projection(current["current"], submitted)
            else:
                step = "eligible" if case == "manual" else "settle"
                prior, _ = awaiting(host, ledger, admission, plan, activation, step)
                check_projection(prior["current"], submitted)
                held = None
                if case == "read-only":
                    request, ask = review(service, submitted)
                    ready = eligible(service, submitted, "applier")
                    held = request, ask, ready
                    # The clerk can apply, but the observer must continue
                    # waiting across at least two fresh reconciliation checks.
                    _, due = awaiting(host, ledger, admission, plan, activation, step)
                    for _ in range(2):
                        rows, due = awaiting(host, ledger, admission, plan, activation, step, after=due)
                        assert rows == prior
                    assert observe(service, submitted)["disposition"] == "pending"
                    assert not delivery.inbox(service)
        if args.owner_control:
            owner_control(service, case, submitted)
            with upgrade.worker(host, plan):
                replay_event(service, host, reference, admission)
                assert host.status(admission)["receipt"] == terminal["receipt"]
                assert effects(ledger, admission, plan, activation) == current
            print("Installed current projection and signed replay passed. No hosted Proposal wait or Apply tested.")
        else:
            hosted_change(service, case, submitted, host, ledger, plan, activation,
                          admission, reference, prior, held)
        hosted.check_delivery(service)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=PRODUCTS.parent / "target/debug")
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.getenv("FLOW_PG_BIN"))
    parser.add_argument("--case", choices=CASES)
    parser.add_argument("--expected-digest")
    parser.add_argument("--owner-control", action="store_true",
                        help="Install only the current projection, then drive the products independently")
    args = parser.parse_args()
    if not args.postgres_bin_dir:
        parser.error("set FLOW_PG_BIN or --postgres-bin-dir")
    if args.expected_digest and not args.case:
        parser.error("--expected-digest requires --case")
    args.bin_dir = args.bin_dir.resolve()
    args.flow_bin_dir = (args.flow_bin_dir or args.bin_dir).resolve()
    args.postgres_bin_dir = args.postgres_bin_dir.resolve()
    for case in (args.case,) if args.case else CASES:
        exercise(args, case)

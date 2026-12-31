# SPDX-License-Identifier: Apache-2.0
"""Exercise owner-promoted Proposal commands on a disposable reviewed submission.

BReg offers manual Retry for outstanding review work. That is distinct from
releasing a blocked automatic application, which is a human recovery action.
Only the applicant answers. The service waits for the actual review outcome.
"""

import argparse
from contextlib import ExitStack
from copy import deepcopy
import hashlib
import os
from pathlib import Path
import tempfile
import uuid

import psycopg

import delivery
import delivery_runs
import hosted
import issuance_runs
import licensing
import proposal_address as address
from proposal_address import ACTION, HANDLE, PROCESS, REGISTER, SETTINGS, WORKER
import upgrade
from admission import check_admission, replay_event
from issuance_evidence import replay_listener
from projects import read, write
from receiver import wait_for

PROFILES = dict(current="observer", retry="recovery", add="uploader", resolution="observer", revise="reviser")
SLOT = "supporting"
RETURNED = "changes-requested"
PUBLIC_REASON = "Please include your unit number."


def grants(registry):
    """Configure a manual review with separate service duties and no application grant."""
    proposal = registry["actions"][ACTION]["execution"]["proposal"]
    assert proposal["application"]["mode"] == "manual"
    proposal["additions"] = dict(id=SLOT, maximumBytes=400, maximumCount=1,
                                 contentTypes=["text/plain"], classification="internal")
    profiles = registry["accessProfiles"]
    profiles.pop("executor", None)
    for verb in ("retry", "add", "revise"):
        role = PROFILES[verb]
        profile = profiles[role] = deepcopy(profiles["observer"])
        profile.update(requesterClients=[role], requiredScopes=[f"registry:{role}"])
        grant, = profile["permissions"]["proposals"]
        grant["operations"].append(verb)
        if verb == "add":
            grant.update(readableAttachments=[SLOT], writableAttachments=[SLOT])
        if verb == "revise":
            grant.update(readableInputs=["resident", "address"], writableInputs=["address"])
    profiles["observer"]["permissions"]["proposals"][0]["readableInputs"] = ["address"]


def owner_project(root, binaries, origin, explained=True):
    source = address.owner_project(root, binaries, "manual", origin)
    registry = read(source / "registry/registry.yaml")
    grants(registry)
    write(source / "registry/registry.yaml", registry)
    service, dev = read(source / "service.yaml"), read(source / "dev.yaml")
    service["roles"].pop("executor")
    dev["people"].pop("executor")
    for role in ("recovery", "uploader", "reviser"):
        service["roles"][role] = dict(actorKind="service", claims=["registry_principal"],
                                      accessProfiles=dict(breg=[role]))
        dev["people"][role] = dict(subject=role, client=role, roles=[role])
    write(source / "service.yaml", service)
    write(source / "dev.yaml", dev)
    generated = root / "checked"
    licensing.report(binaries / "bregctl", "generate", "schemas", source / "registry", "--output", generated)
    pin = read(generated / "generated/review-context-schemas/index.json")[ACTION]
    office = read(source / "casework/casework.yaml")
    policy = office["reviewPolicies"]["address-review"]
    assert policy["context"]["contract"] == dict(id=pin["id"], revision=pin["revision"], schemaDigest=pin["digest"])
    policy["outcomes"][RETURNED] = dict(label="Request changes", settlement=RETURNED,
                                        reasonRequired=True, publicReason="required" if explained else "optional")
    write(source / "casework/casework.yaml", office)
    return source


def project(root):
    address.project(root, "manual", control=True)
    provider = root / "contracts/providers/breg.registry.json"
    contract = read(provider)
    current, = contract["operations"]["current"]
    current["outputs"]["content"] = dict(type="string", maximumLength=100, basis="proposed")
    graph = root / "processes/change.bpmn"
    prefix, end, _ = graph.read_text().partition('<endEvent id="observed"')
    assert end
    journey = delivery_runs.Journey(PROCESS)
    journey.nodes.clear()
    journey.edge("current")

    def origin(step, key, group="handle"):
        return dict(group=group, provider=REGISTER, operation=step, field=key,
                    settings=current["settings"] if step == "current" else SETTINGS)

    for name, previous in (("retry", "current"), ("add", "retry"),
                           ("resolution", "add"), ("revise", "resolution")):
        inputs = {k: f"{previous}.{k}" for k in HANDLE}
        operation = dict(recipient="registry", purpose="address", settings=SETTINGS, inputs=dict(HANDLE),
                         origins={k: origin(previous, k) for k in HANDLE}, recovery=current["recovery"])
        if name == "resolution":
            codes = [RETURNED, "ready-to-apply", "applied", *(s for s in address.ENDS if s != RETURNED)]
            operation.update(activity="await-proposal", outputs=dict(HANDLE),
                             correlates={k: k for k in ("proposalId", "submissionVersion")},
                             wait=dict(until="resolution", applicationMode="manual",
                                       reconciliationIntervalSeconds=3, maximumProposalWaitSeconds=86400))
        else:
            codes = ["committed", "refused", "conflict"]
            operation.update(activity="proposal-operation", proposal=dict(command=name),
                             recovery=dict(current["recovery"], method="lookup", settlement="by-key"),
                             outputs={k: dict(v, on=["committed"]) for k, v in HANDLE.items()})
            if name == "add":
                operation["proposal"].update(slot=SLOT, contentType="text/plain")
                operation["inputs"]["content"] = current["outputs"]["content"]
                operation["origins"]["content"] = dict(origin("current", "content", "attachment"), basis="proposed")
                operation["requires"] = [origin("current", "proposalId", "attachment")]
                inputs["content"] = "current.content"
        operation["outputs"]["status"] = dict(type="code", basis="confirmed", codes=codes)
        if name == "resolution":
            operation["outputs"]["publicReason"] = dict(
                type="string", maximumLength=2000, maximumUtf8Bytes=2000, optional=True,
                on=["rejected", RETURNED], basis="confirmed")
        journey.call(name, "register", name, operation, inputs)
    journey.end("revised")
    contract["operations"].update(journey.providers["register"])
    write(provider, contract)
    graph.write_text(prefix + "\n    ".join(journey.nodes + journey.edges) + "\n  </process>\n</definitions>\n")


def check_command(row, submitted, handle, binding, *, draft=False):
    assert row["phase"] == "confirmed" and row["values"] == handle
    output = dict(status="committed", proposalId=submitted["id"], revision=handle["revision"] + 1,
                  submissionVersion=submitted["submissionVersion"] + int(draft))
    assert row["output"] == output
    proof = row["proof"]
    assert all(proof[k] == output[k] for k in HANDLE)
    assert proof["operationKey"] == row["key"] and proof["bindingRevision"] == binding
    assert proof["source"] == "registry" and proof["action"] == submitted["actionId"]
    assert proof["actionRevision"] == submitted["actionRevision"] and not proof.get("applicationId")
    assert proof["state"] == ("draft" if draft else "submitted")
    assert proof["effectDigest"] == (None if draft else submitted["effectDigest"])
    return {k: output[k] for k in HANDLE}


def install(args, root, stack, service, source, digest, submitted):
    bind, origin, env = issuance_runs.host_environment(args, root, stack)
    _, hook = hosted.hook_binding("submission", service.run)
    hook.update(actionId=ACTION, provider="register",
                source=f"urn:registrystack:registry:registry:instance:dev-{service.run}-breg")
    env["EVENT_KEY"] = (service.source / "fixture/submissions-key").read_text()
    meta = service.request("breg", "/v1/registry?accessProfile=observer", "observer")[1]
    definition, = [a["revision"] for a in meta["actions"] if a["id"] == ACTION]
    assert meta["id"] == "registry" and definition == submitted["actionRevision"]
    common = dict(source=meta["id"], registryRevision=meta["revision"])
    action = dict(action=ACTION, definitionRevision=definition, maximumBytes=65536)
    provider = source / "contracts/providers/breg.registry.json"
    env["REGISTER_EXPORT"] = provider.read_text()
    operations = {}
    for step, (op,) in read(provider)["operations"].items():
        if step == "current":
            request = dict(type="current", proposalId="proposalId", revision="revision",
                           version="revision", state="state", fields=dict(content="address"))
            projection = dict(action, request=request, status="loaded", identity="proposalId",
                              submission="submissionVersion")
            variant = dict(register=dict(common, proposal=projection))
        else:
            variant = dict(commands=dict(common, **action, version=SETTINGS["version"],
                                         operation="wait" if step == "resolution" else step))
        role = PROFILES[step]
        token = role.upper() + "_TOKEN"
        env[token] = service.token(role, "breg")["Authorization"].split(" ", 1)[1]
        operations[step] = dict(hosted.grant(role, WORKER, token),
                                variants=[dict(settings=op["settings"], **variant)])
    register = dict(provider=REGISTER, contractRef="secret:env/REGISTER_EXPORT",
                    expectedDigest=delivery.digest(provider.read_bytes()), endpoint=service.origins["breg"],
                    audience=read(service.source / "dev.yaml")["audiences"]["breg"], operations=operations)
    settings = dict(apiVersion=address.FORMAT + "/installation/v1alpha2", kind="FlowInstallation",
                    capabilityVersion=2, secretProviders=dict(environment={}),
                    providers=dict(register=register), hooks={PROCESS: hook})
    roles = {"flow-operator": hosted.role(flow=["inspect"]),
             WORKER: hosted.role(breg=sorted(set(PROFILES.values())))}
    write(root / "installation.yaml", settings)
    host = issuance_runs.create_host(args, root, env, bind, origin, hook, roles, digest)
    host.cli("capabilities")
    host.cli("migrate")
    plan = host.cli("plan")
    assert plan["packageDigest"] == digest and set(plan["operations"]) == {"register." + k for k in PROFILES}
    activation = host.cli("apply", "--operator", "supervisor", "--approved-plan", plan["planDigest"])
    ledger = stack.enter_context(psycopg.connect(
        env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
        autocommit=True, options="-c default_transaction_read_only=on"))
    assert ledger.pgconn.ssl_in_use and ledger.execute("SHOW transaction_read_only").fetchone() == ("on",)
    return host, ledger, plan, activation["activation"]


def current(service, submitted, role):
    return service.request("breg", "/v1/proposals/" + submitted["id"], role)[1]


def promoted(service, submitted, verb):
    item = current(service, submitted, PROFILES[verb])
    address.check_submission(submitted, item)
    link = item["links"][verb]
    if not link["availability"]["available"]:
        return None
    assert link["operation"] == verb and link["accessProfile"] == PROFILES[verb]
    assert link["availability"]["observedRevision"] == item["revision"]
    return item


def receipt(service, prior, verb, row):
    """Observe a stored command by the original conditional link and Flow key."""
    request = {k: prior[k] for k in ("actionId", "actionRevision", "revision", "submissionVersion")}
    link = prior["links"][verb]
    held = service.request("breg", link["path"], PROFILES[verb], method="POST", key=row["key"],
                           body=dict(observeReceipt=dict(request, command={})),
                           headers={"If-Match": link["ifMatch"]})[1]
    assert held["id"] == prior["id"] and held["state"] == row["proof"]["state"]
    assert held["revision"] == row["output"]["revision"] and held["revision"] == prior["revision"] + 1
    assert held["submissionVersion"] == row["output"]["submissionVersion"]


def returned_review(service, submitted, explained=True):
    """An applicant answers one exact Casework ask, then staff return this submission."""
    def staff(path, **options):
        return service.request("casework", "/v1/review-tasks" + path, "reviewer",
                               headers={"Registry-Source-Profile": "reviewer",
                                        "Registry-Source-Authorization": service.token("reviewer", "breg")["Authorization"]},
                               **options)[1]

    task, = wait_for(lambda: staff("?queue=reviews")["items"], 75)
    subject = task["subject"]
    assert subject["type"] == "proposal" and subject["id"] == submitted["id"]
    assert subject["version"] == str(submitted["submissionVersion"]) and subject["digest"] == submitted["effectDigest"]
    path = "/" + task["taskId"]
    display = staff(path + "/context")["context"]["projection"]["display"]
    assert display["subjectId"] == submitted["input"]["subjectId"] and display["proposedAddress"] == address.NEW
    claimed = staff(path + "/claim", method="POST", revision=task["revision"], key="claim")
    asked = staff(path + "/asks", method="POST", key="ask", revision=claimed["revision"],
                  body=dict(text="Is this your primary residence?", wants=[dict(kind="answer")]))
    ask = asked["ask"]["askId"]
    item = wait_for(lambda: p if (p := current(service, submitted, "operator")).get("asks") else None, 75)
    opened, = item["asks"]
    assert opened["id"] == ask and opened["state"] == "open"
    proof = address.observe(service, submitted, "operator")
    assert proof["disposition"] == "open-ask" and proof["askId"] == ask and proof["revision"] == item["revision"]
    assert address.observe(service, submitted)["disposition"] == "pending"
    assert not current(service, submitted, "observer").get("asks")
    link = opened["links"]["answer"]
    assert link["path"] == f"/v1/proposals/{submitted['id']}/asks/{ask}/answer"

    def answer(actor, identifier, key, expected=(200,)):
        return service.request("breg", f"/v1/proposals/{submitted['id']}/asks/{identifier}/answer", actor,
                               method="POST", key=key, headers={"If-Match": link["ifMatch"]},
                               body=dict(text=address.ANSWER), expected=expected)[1]

    answer("observer", ask, "service-refused", (403, 404))
    answer("other", ask, "other-party", (403, 404))
    answer("operator", str(uuid.uuid4()), "wrong-ask", (404, 409, 422))
    unchanged = current(service, submitted, "operator")
    assert unchanged["revision"] == item["revision"] and unchanged["asks"] == item["asks"]
    reply = answer("operator", ask, "answer")
    address.check_submission(submitted, reply)
    assert reply["revision"] == item["revision"] + 1 and answer("operator", ask, "answer") == reply
    answered = wait_for(lambda: t if (t := staff(path))["marker"] == "answered" else None, 75)
    mirrored, = staff(path + "/context")["asks"]
    assert mirrored["askId"] == ask and mirrored["taskId"] == task["taskId"]
    assert mirrored["answer"]["text"] == address.ANSWER
    print("One applicant answer mirrored. Service, different party and unrelated ask refused.")
    decision = dict(type=RETURNED, outcome=RETURNED, reason="Unit number missing")
    if explained:
        decision["publicReason"] = PUBLIC_REASON
    staff(path + "/decisions", method="POST", revision=answered["revision"], key="return",
          body=dict(decision=decision), expected=(204,))
    result = service.request("casework", f"/v1/review-requests/{task['requestId']}/result", "producer")[1]
    assert result["subject"] == subject and result["status"] == RETURNED
    wait_for(lambda: address.observe(service, submitted)["disposition"] == RETURNED, 90)
    return task["requestId"], ask


def check_owners(service, submitted, revised, request, ask, content):
    proposal = current(service, submitted, "reviser")
    assert proposal["state"] == "draft" and proposal["input"] == submitted["input"]
    assert proposal["id"] == revised["proposalId"] and proposal["revision"] == revised["revision"]
    assert proposal["submissionVersion"] == revised["submissionVersion"] == 2 and not proposal.get("effectDigest")
    assert not current(service, submitted, "recovery")["links"]["retry"]["availability"]["available"]
    resident = submitted["input"]["subjectId"]
    row = service.request("breg", "/v1/records/residents/" + resident, "operator")[1]["data"]
    assert row["revisionId"] == "1" and row["domainData"] == dict(address=address.OLD)
    with hosted.register_observer(service) as db:
        assert db.execute("SELECT count(*) FROM registry_internal.registry_proposal_applications").fetchone() == (0,)
        assert db.execute(
            "SELECT review_request_id::text, ask_id::text, proposal_id::text, delivery_state "
            "FROM registry_internal.registry_proposal_review_ask_answers"
        ).fetchall() == [(request, ask, submitted["id"], "delivered")]
        assert db.execute(
            "SELECT proposal_id::text, submission_version, slot_id, content_type, byte_size, sha256 "
            "FROM registry_internal.registry_proposal_additions"
        ).fetchall() == [(submitted["id"], 1, SLOT, "text/plain", len(content), hashlib.sha256(content).hexdigest())]
    with hosted.owner_observer(service, "casework") as db:
        assert db.execute(
            "SELECT request_id::text, subject_id, subject_digest FROM casework_review_requests"
        ).fetchall() == [(request, submitted["id"], submitted["effectDigest"])]
        assert db.execute("SELECT count(*) FROM casework_review_tasks").fetchone() == (1,)


def exercise(args):
    with tempfile.TemporaryDirectory(prefix="proposal-commands-") as private, ExitStack() as stack:
        root = Path(private)
        source = root / "source"
        project(source)
        flow = args.flow_bin_dir / "flow"
        digest = upgrade.build(flow, source, root / "package", os.environ)
        assert digest == licensing.report(flow, "check", source)["digest"]
        print("Proposal commands package", digest)
        listener = replay_listener(stack)

        def prepare(directory, binaries, _):
            owner = owner_project(directory, binaries, f"http://127.0.0.1:{listener.server_port}", args.reason)
            listener.binding = (f"/v1/triggers/{PROCESS}/events", (owner / "fixture/submissions-key").read_bytes())
            return owner

        service = stack.enter_context(delivery_runs.owners(args.bin_dir, args.postgres_bin_dir, prepare=prepare))
        service.events = listener.events
        submitted = address.file_change(service)
        host, ledger, plan, activation = install(args, root, stack, service, source, digest, submitted)
        wait_for(lambda: len(service.events) >= 2, 90)
        reference = "/v1/proposals/" + submitted["id"]
        _, party, headers = service.request("breg", reference, "operator")
        assert "retry" not in party["links"] and "retry" not in current(service, submitted, "observer")["links"]
        service.request("breg", reference + "/retry", "operator", method="POST", body={}, key="party-refused",
                        headers={"If-Match": headers["etag"]}, expected=(403, 404))
        prior = wait_for(lambda: promoted(service, submitted, "retry"), 60)
        assert prior["revision"] == submitted["revision"] and address.observe(service, submitted)["disposition"] == "pending"
        print("BReg promoted manual Retry for outstanding review. No applicant Retry.")
        with upgrade.worker(host, plan):
            admission = check_admission(service, host.origin, host.headers, "proposal")

            def pending():
                status = host.status(admission)
                rows = address.effects(ledger, admission, plan, activation)
                assert status["state"] in ("accepted", "running", "waiting"), (
                    status["state"], status["reason"], {k: v["phase"] for k, v in rows.items()})
                return rows if status["state"] == "waiting" and "resolution" in rows else None

            before = wait_for(pending, 90)
            assert set(before) == {"current", "retry", "add", "resolution"} and not before["resolution"]["output"]
            projection = deepcopy(before["current"])
            content = projection["output"].pop("content")
            assert content == submitted["input"]["address"]
            address.check_projection(projection, submitted)
            handle = {k: projection["output"][k] for k in HANDLE}
            binding = plan["bindingRevision"]
            retried = check_command(before["retry"], submitted, handle, binding)
            receipt(service, prior, "retry", before["retry"])
            added = check_command(before["add"], submitted, dict(retried, content=content), binding)
            assert before["resolution"]["values"] == added
            addition = current(service, submitted, "uploader")
            slot = addition["additions"][SLOT]
            item, = slot["items"]
            assert item["sha256"] == hashlib.sha256(content.encode()).hexdigest()
            assert item["byteSize"] == len(content.encode()) and item["contentType"] == "text/plain"
            assert not slot["links"]["add"]["availability"]["available"] and addition["revision"] == added["revision"]
            print("One keyed Retry and one bounded Add committed. The full slot refuses another upload.")
        request, ask = returned_review(service, submitted, args.reason)
        returned = wait_for(lambda: promoted(service, submitted, "revise"), 60)
        assert not current(service, submitted, "recovery")["links"]["retry"]["availability"]["available"]
        print("Casework requested changes. BReg no longer offers Retry and now offers Revise.")
        with upgrade.worker(host, plan):
            terminal = host.completed(admission, "revised", reference)
            rows = address.effects(ledger, admission, plan, activation)
            assert set(rows) == set(PROFILES) and all(rows[k]["key"] == v["key"] for k, v in before.items())
            wait = rows["resolution"]
            handle = dict(added, revision=returned["revision"])
            told = dict(publicReason=PUBLIC_REASON) if args.reason else {}
            assert wait["phase"] == "confirmed" and wait["output"] == dict(handle, status=RETURNED, **told)
            assert wait["proof"]["effectDigest"] == submitted["effectDigest"] and wait["proof"]["current"]
            revised = check_command(rows["revise"], submitted, handle, binding, draft=True)
            receipt(service, returned, "revise", rows["revise"])
            replay_event(service, host, reference, admission)
            assert host.status(admission)["receipt"] == terminal["receipt"]
            assert address.effects(ledger, admission, plan, activation) == rows
        check_owners(service, submitted, revised, request, ask, content.encode())
        hosted.check_delivery(service)
        print("One review, one exact answer, one addition, one successor draft and zero applications. Record unchanged.")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--flow-bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.getenv("FLOW_PG_BIN"))
    parser.add_argument("--no-reason", dest="reason", action="store_false",
                        help="the reviewer gives no public reason, and the run goes on without one")
    args = parser.parse_args()
    if not args.postgres_bin_dir:
        parser.error("set FLOW_PG_BIN or --postgres-bin-dir")
    exercise(args)

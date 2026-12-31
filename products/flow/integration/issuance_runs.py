# SPDX-License-Identifier: Apache-2.0
"""Drive a single guarded renewal from the BReg filing through two releases and one SMS."""
import argparse
import json
import os
import runpy
import secrets
import tempfile
from contextlib import ExitStack
from copy import deepcopy
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

import delivery_outcomes
import delivery_runs as delivery
import hosted
import human_runs as office
import issuance_evidence as evidence
import issuance_owners as definitions
import licensing
import register_runs as register
from admission import replay_event
from delivery import NAME, PHONE, assert_inbox, check_pdf, digest, download, inbox, message, reject_leaks
from issuance_owners import LETTER, LICENCE, MANDATE, PROJECTION
from projects import PRODUCTS, read, write
from receiver import wait_for
from services import database
from verifier import REJECT, verified_store

ReservedPort = runpy.run_path(str(PRODUCTS / "breg/scripts/reserve_port.py"))["ReservedPort"]
NUMBER, CATEGORY, EXPIRY = register.CASES[0]
DENIED = {"no-contact": "authority-denied", "wrong-source": "authority-denied"}
# Where the applicant signs in. The colleague with the same subject at home gets nothing.
OUTSIDE = "https://people.example.test"


def directories(env, hook, reader_issuer, scenario=None):
    """Use separate grants and contact authority. Never put phone numbers in the process."""
    origin = dict(source=hook["source"], objectType=hook["objectType"],
                  process="issuance", application=MANDATE, recipientIssuer=reader_issuer,
                  recipientSignInIssuer=reader_issuer)
    grants = dict(representative=dict(origin, selector="representative", recipient=delivery.REPRESENTATIVE),
                  applicant=dict(origin, selector="applicant", recipient=delivery.READER))
    if scenario == "outside-reader":
        grants["applicant"]["recipientSignInIssuer"] = OUTSIDE
    if scenario == "no-contact":
        grants["applicant"]["application"] = "509e3bd0-3fcf-406f-a852-f2f6d63f7ce9"
    if scenario == "wrong-source":
        grants["applicant"]["source"] = "urn:example:different-installation"
    pins = {key: delivery.prepare_directory(env, "ENTRY_" + key.upper(), [row])
            for key, row in grants.items()}
    # This fixture has a single mandate. Sharing the applicant's number does
    # not let the representative open the applicant's copy.
    pins["sms"] = delivery.prepare_directory(env, "ENTRY_SMS", dict(applicant=PHONE, representative=PHONE))
    return pins


def register_binding(service, env, config, profiles):
    operations = config["providers"]["register"]["operations"]
    lookup = operations["read"]["variants"][0]["register"]
    approval = operations["action"]["variants"][0]["register"]["action"]["approval"]
    readback = dict(source=lookup["source"], registryRevision=lookup["registryRevision"],
                    read=dict(recordType="licence", route="licences", dataset="licensing", historical=True,
                              recordId="recordId", revision="revision", fields=PROJECTION, status="issued"))
    lookup["read"]["fields"].update(holder="holder", mandate="mandateId")
    # register.variants supplies shared list objects in both bindings. Leave them immutable.
    for target in (lookup["read"]["filing"], approval):
        target["subjectFields"] = [*target["subjectFields"], "holder", "mandateId"]
    env["ISSUED_TOKEN"] = service.token("issued-worker")["Authorization"].split(" ", 1)[1]
    profiles["breg"].append("licensing_issued")
    operations["issued"] = dict(hosted.grant("licensing_issued", office.WORKER, "ISSUED_TOKEN"),
                                variants=[dict(settings=dict(projection="issued"), register=readback)])


def configuration(service, project, env, scenario):
    config, roles, hook = hosted.installation("renewal", service, project, env)
    config["hooks"] = {"issuance": hook}
    profiles = roles[office.WORKER]["accessProfiles"]
    register_binding(service, env, config, profiles)
    pins = directories(env, hook, service.sign_in_issuer("documents-staff"), scenario)
    policies = {name: delivery.policy_binding(service, name) for name in (LETTER, LICENCE)}
    bundle = service.request("document-generation", "/v1/document-types", "document-generation-reader")[1]["bundleHash"]

    def variant(contract):
        settings = contract["settings"]
        kind = contract["activity"]
        if kind == "render-document":
            data = {field: field for field in contract["inputs"] if field != "issuedAt"}
            return dict(type="render", packageDigest="sha256:" + bundle, data=data)
        if kind == "store-document":
            return dict(type="store", policy=policies[settings["policy"]], custodian="office",
                        contentRole="rendered")
        if kind == "grant-document-access":
            return dict(type="grant", policy=policies[settings["policy"]], custodian="office",
                        directory=pins[settings["selector"]], documentRole="archived")
        assert kind == "send-message"
        return dict(type="message", data=dict(document="document"), directory=pins["sms"],
                    transport="sms-reports")

    dev = read(service.source / "dev.yaml")
    connections = read(project / "flow.yaml")["connections"]
    for alias, (product, _, actor, profile) in delivery.ROLE.items():
        identity = connections[alias]
        raw = (project / "contracts/providers" / (identity + ".json")).read_bytes()
        ref = alias.upper() + "_EXPORT"
        env[ref] = raw.decode()
        # Authorize the current product while retaining the pinned provider identity.
        profiles[product] = [profile]
        grants = {}
        for op, contracts in json.loads(raw)["operations"].items():
            name = alias.upper() + "_" + op.upper() + "_TOKEN"
            env[name] = service.token(actor)["Authorization"].split(" ", 1)[1]
            grants[op] = dict(hosted.grant(profile, office.WORKER, name),
                              attemptTimeoutMilliseconds=60000,
                              variants=[dict(settings=c["settings"], delivery=variant(c))
                                        for c in contracts])
        config["providers"][alias] = dict(provider=identity, contractRef="secret:env/" + ref,
                                          expectedDigest=digest(raw), endpoint=service.origins[product],
                                          audience=dev["audiences"][product], operations=grants)
    return config, roles, hook


def negative_installations(host, config, root):
    """Reject altered effect names, wrong disclosure roles and absent contact authority."""
    def refuse(bad):
        path = root / "invalid.yaml"
        write(path, bad)
        hosted.run(host.command[:-1] + [path, "capabilities"], host.env, denied=True)

    invalid = deepcopy(config)
    effects = invalid["providers"]["register"]["operations"]["action"]["variants"][0]["register"]["action"]["effects"]
    effects["other"] = effects.pop("licence")
    refuse(invalid)
    invalid = deepcopy(config)
    del invalid["providers"]["outbox"]["operations"]["deliver"]["variants"][0]["delivery"]["directory"]
    refuse(invalid)

    def selected(installation):
        return next(v["delivery"] for v in installation["providers"]["custody"]["operations"]["release"]["variants"]
                    if v["settings"]["selector"] == "applicant")

    for change in ("policy", "custodian", "documentRole"):
        invalid = deepcopy(config)
        custody = invalid["providers"]["custody"]["operations"]
        binding = selected(invalid)
        if change == "custodian":
            binding[change] = "other-office"
        elif change == "documentRole":
            del binding[change]
        else:
            alternate = next(v["delivery"]["policy"] for v in custody["archive"]["variants"]
                             if v["settings"]["policy"] == LETTER)
            assert binding[change]["id"] == LICENCE and alternate["id"] == LETTER
            binding[change] = dict(binding[change], digest=alternate["digest"])
            # The wrong-policy case already pins this digest. Then change the version.
            if binding == selected(config):
                binding[change]["version"] = "other"
        assert binding != selected(config)
        refuse(invalid)
        print("Refused inconsistent grant", change, flush=True)
    missing = dict(host.env)
    del missing["ENTRY_SMS"]
    hosted.run(host.command + ["plan"], missing, denied=True)
    changed = dict(host.env, ENTRY_SMS=host.env["ENTRY_SMS"] + " ")
    hosted.run(host.command + ["plan"], changed, denied=True)
    print("Refused relabelled effect, wrong grant, missing and changed contact sources",
          flush=True)


def host_environment(args, root, stack, *, test_clock=None):
    # Owners start before Flow. Keep the reservation through worker restarts.
    port = stack.enter_context(ReservedPort())
    address = f"127.0.0.1:{port.number}"
    origin = "http://" + address
    db = stack.enter_context(database(root, args.postgres_bin_dir, test_clock=test_clock))
    env = {key: os.environ[key] for key in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
           if key in os.environ}
    env.update(hosted.operator(),
               DATABASE=db["RSTACK_DEV_DATABASE_URL"],
               CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
    return address, origin, env


def create_host(args, root, env, address, origin, hook, roles, package):
    runtime = hosted.runtime(root, package, address)
    if "CANCELLER" in env:
        runtime["clients"]["supervisor"]["scopes"]["flow:cancel"] = "cancel"
    if "RECONCILER" in env:
        runtime["clients"]["supervisor"]["scopes"]["flow:reconcile"] = "reconcile"
    write(root / "runtime.yaml", runtime)
    write(root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                      kind="RStackService", roles=roles))
    command = [args.flow_bin_dir / "flow-host", "--posture", "development",
               "--runtime", root / "runtime.yaml", "--installation", root / "installation.yaml"]
    return hosted.Host(origin, command, env, hook)


def setup(args, root, stack):
    address, origin, env = host_environment(args, root, stack)
    issue = args.scenario != "missing-time"
    prepare = partial(definitions.owners, issue=issue, capture=args.loss)
    receiver = evidence.replay_listener(stack) if args.loss else None
    hook_origin = f"http://127.0.0.1:{receiver.server_port}" if receiver else origin
    service = stack.enter_context(delivery.owners(args.bin_dir, args.postgres_bin_dir, hook_origin, prepare=prepare))
    if receiver:
        key = (service.source / "fixture/submissions-key").read_bytes()
        receiver.binding = "/v1/triggers/issuance/events", key
        service.events = receiver.events
    verdicts = stack.enter_context(verified_store(service, root, expected="Licence"))
    gateway = (stack.enter_context(delivery_outcomes.provision(service, root, args.scenario))
               if args.scenario in ("failed", "late-revoked") else None)
    flow = args.flow_bin_dir / "flow"
    project = definitions.authored(root, service, flow, issue=issue)
    report = hosted.run([flow, "build", project, "--output", root / "package", "--format", "json"], env)
    assert report["ok"]
    if args.expected_digest and args.expected_digest != report["digest"]:
        raise ValueError("the reviewed issuance package digest did not match")
    config, roles, hook = configuration(service, project, env, args.scenario)
    if args.scenario == "wrong-policy":
        # Documents exposes the frozen digest for the first time in the reservation receipt.
        variants = config["providers"]["custody"]["operations"]["archive"]["variants"]
        variants[0]["delivery"]["policy"]["digest"] = variants[1]["delivery"]["policy"]["digest"]
    host = create_host(args, root, env, address, origin, hook, roles, report["digest"])
    return host, config, service, verdicts, gateway, report["digest"]


def activate(root, host, config, package, check=negative_installations):
    write(root / "installation.yaml", config)
    host.cli("capabilities")
    host.cli("migrate")
    plan = host.cli("plan")
    check(host, config, root)
    assert plan["inventory"]["active"] is None and not plan["inventory"]["open"]
    assert host.cli("plan")["inventory"] == plan["inventory"]
    host.cli("apply", "--approved-plan", "different", "--operator", "supervisor", denied=True)
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    print("Activated issuance", package, plan["planDigest"], flush=True)


def untouched(service, store, reader):
    """There are still no owner effects after the rejected installation variants."""
    rows = service.request("breg", "/v1/records/licences?accessProfile=licensing_inspector", "inspector")[1]
    assert not rows["items"] and not rows.get("nextCursor")
    documents = store.request("documents", "/v1/documents", reader)[1]
    assert not documents["items"] and not documents.get("nextCursor")
    print("Confirmed zero licences and zero documents before serving", flush=True)


def file(service, holder):
    """The clerk alone creates and files. The worker alone can renew."""
    def post(path, body, key=None):
        return service.request("breg", "/v1/actions/" + path, "clerk", method="POST",
                               body=body, key=key)[1]

    create = dict(input=dict(registrationNumber=NUMBER, category=CATEGORY, currentExpiry=register.CURRENT,
                             holder=holder, mandateId=MANDATE))
    original = post("create_licence", create, "initial")
    assert post("create_licence", {"lookupReceipt": create}, "initial") == original
    record = original["results"]["licence"]["recordId"]
    refs = dict(licenceId=record)
    conditions = post("file_renewal/target-conditions", dict(input=refs))
    request = dict(input=dict(**refs, proposedExpiry=EXPIRY), preconditions=conditions["preconditions"])
    receipt = post("file_renewal", request, "filing")
    assert receipt == post("file_renewal", {"lookupReceipt": request}, "filing")
    assert receipt["results"]["licence"]["revision"] == 2
    return record


def approve(service, host, holder=NAME):
    office.staff_office(service)
    record = file(service, holder)
    event_id, reference, revision = hosted.committed_record(service, host.hook["eventType"], 0)
    assert revision == 2
    admission = evidence.admit(service, host, event_id, reference)

    def pending():
        tasks = service.request("casework", "/v1/review-tasks?queue=licensing", "staff")[1]["items"]
        status = host.status(admission)
        assert status["state"] not in ("blocked", "failed", "completed"), status["reason"]
        return tasks

    task, = wait_for(pending, 75)
    assert task["subject"]["id"] == record and task["subject"]["version"] == "2"
    assert register.inspect_licence(service, record)["domainData"].get("issuedAt") is None
    policy = licensing.policies(service.source, service.bin_dir)["licence_renewal"]
    display = dict(registrationNumber=NUMBER, currentExpiry=register.CURRENT, newExpiry=EXPIRY)
    result = office.decide(service, policy, display, dict(type="approve", outcome="renew"))
    assert task["requestId"] == result["requestId"]
    return admission, reference, record, result


def confirmed(service, record, approval, *, issue=True, holder=NAME):
    row = register.inspect_licence(service, record)
    assert row["recordId"] == record and int(row["revisionId"]) == 3
    data = row["domainData"]
    assert data["registrationNumber"] == NUMBER and data["category"] == CATEGORY
    assert data["currentExpiry"] == EXPIRY and data["status"] == "renewed"
    assert data["holder"] == holder and data["mandateId"] == MANDATE
    assert data["approvalRequestId"] == approval["requestId"]
    assert data["approvalResultId"] == approval["resultId"]
    assert not service.request("casework", "/v1/review-tasks?queue=licensing", "staff")[1]["items"]
    if not issue:
        assert data.get("issuedAt") is None
        return None
    issued = datetime.fromisoformat(data["issuedAt"])
    assert issued >= datetime.fromisoformat(approval["completedAt"])
    return issued


def verify_documents(service, output, trace, verdicts, issued_at):
    """Match the two downloads to the real Document Generation responses, verdicts, and sole grants."""
    assert len(verdicts) == 2 and len(trace.grants) == 2
    assert len({doc for _, doc, _ in trace.grants}) == len({ver for _, _, ver in trace.grants}) == 2
    page = service.request("documents", "/v1/documents", "documents-reader")[1]
    assert len(page["items"]) == 2 and not page.get("nextCursor")
    assert {(view["id"], view["version"]["id"]) for view in page["items"]} == {
        (doc, ver) for _, doc, ver in trace.grants}
    pairs = [(LETTER, "letter", "letterVersion", "representativeGrant", "other-reader",
              delivery.REPRESENTATIVE, 12, "Licence renewal letter"),
             (LICENCE, "licencePdf", "licenceVersion", "applicantGrant", "documents-staff",
              delivery.READER, 48, "Licence certificate")]
    for index, (policy, name, edition, access, person, target, hours, title) in enumerate(pairs):
        grant, doc, ver = trace.grants[index]
        if output is not None:
            assert (output[access], output[name], output[edition]) == (grant, doc, ver)
        view = service.request("documents", "/v1/documents/" + doc, "documents-reader")[1]
        assert view["id"] == doc and view["version"]["id"] == ver
        assert view["policy"] == delivery.policy_binding(service, policy)
        assert view["version"]["status"] == "ready"
        content = download(service, doc, ver, person)
        assert view["version"]["expectedDigest"] == digest(content) == trace.renders[index][2]
        assert (digest(content), "approved") in verdicts
        check_pdf(content, title, NUMBER, NAME, issued_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        if policy == LICENCE:
            check_pdf(content, EXPIRY)
        delivery.verify_grant(service, doc, ver, grant, target, hours, content)
        received, = service.request("documents", "/v1/document-grants", person)[1]["items"]
        assert received["id"] == grant and received["versionId"] == ver
    print("Both verified copies retained under distinct policies, grants for 12h and 48h", flush=True)


def verify_report(receipt, scenario):
    """Distinguish a provider's final negative report from a local dispatch failure."""
    expected = {"delivered": "delivered", "failed": "undelivered"}[scenario]
    assert receipt["status"] == scenario
    assert receipt["dispatch"] == "submitted" and receipt["report"] == expected
    print("Notifications receipt", scenario, "submitted", expected, flush=True)


def verify_rejection(service, trace, verdicts):
    """The verifier rejected the first copy. No release or notice can follow."""
    assert not trace.grants and not inbox(service)
    assert [tag for tag, *_ in trace.events if tag in ("reserve", "upload", "grant", "send")] == [
        "reserve", "upload"]
    page = service.request("documents", "/v1/documents", "documents-reader")[1]
    assert not page.get("nextCursor")
    row, = page["items"]
    assert row["policy"] == delivery.policy_binding(service, LETTER)
    assert row["version"]["status"] == "rejected"
    assert verdicts == [(row["version"]["expectedDigest"], "rejected")]
    assert not service.request("documents", "/v1/documents/" + row["id"] + "/grants",
                               "documents-reader")[1]["items"]
    for reader in ("documents-staff", "other-reader"):
        download(service, row["id"], row["version"]["id"], reader, expected=(404,))


def verify_outside_reader(service, output, trace):
    """Each document has one grant. The applicant's grant names where they sign in."""
    page = service.request("documents", "/v1/documents", "documents-reader")[1]
    issuer = service.sign_in_issuer("documents-staff")
    assert len(page["items"]) == len(trace.grants) == 2 and not page.get("nextCursor")
    for (grant, doc, _), person in zip(trace.grants, (
            dict(kind="human", subject=delivery.REPRESENTATIVE, issuer=issuer),
            dict(kind="human", subject=delivery.READER, issuer=issuer, signInIssuer=OUTSIDE)), strict=True):
        held, = service.request("documents", f"/v1/documents/{doc}/grants", "documents-reader")[1]["items"]
        assert held["id"] == grant and held["state"] == "active" and held["grantee"] == person
    grant, doc, ver = trace.grants[1]
    assert (output["applicantGrant"], output["licencePdf"], output["licenceVersion"]) == (grant, doc, ver)
    # Somebody at home has the same subject.
    download(service, doc, ver, "documents-staff", expected=(404,))
    assert service.request("documents", "/v1/document-grants", "documents-staff")[1]["items"] == []
    print("One grant for each document, and none for the same subject at home", flush=True)


def exercise(args):
    if not __debug__:
        raise RuntimeError("run without Python optimization to keep assertions enabled")
    with tempfile.TemporaryDirectory(prefix="issuance-flow-") as private, ExitStack() as stack:
        root = Path(private)
        host, config, service, verdicts, gateway, package = setup(args, root, stack)
        trace = evidence.Observations(stack, config, args.loss)
        activate(root, host, config, package)
        untouched(service, service, "documents-reader")
        workers = stack.enter_context(ExitStack())

        def start():
            workers.enter_context(hosted.serving(host.command, host.env, host.origin))

        start()
        assert inbox(service) == []
        holder = REJECT if args.scenario == "rejected" else NAME
        admission, reference, record, approval = approve(service, host, holder)
        if args.scenario == "rejected":
            host.completed(admission, "letter_rejected", reference)
            assert trace.projected_at == confirmed(service, record, approval, holder=holder)
            verify_rejection(service, trace, verdicts)
            return
        if args.scenario == "missing-time":
            wait_for(lambda: host.status(admission)["state"] == "blocked", 90)
            assert host.status(admission)["reason"] == "invalid-evidence"
            confirmed(service, record, approval, issue=False)
            assert trace.effects == [(record, 3)] and len(trace.projections) == 1
            assert trace.projected_at is None and not inbox(service) and not verdicts
            assert not any(tag in ("letter", "licence", "reserve", "grant", "send")
                           for tag, *_ in trace.events)
            print("Missing committed timestamp blocked before either render", flush=True)
            return
        if args.scenario == "wrong-policy":
            wait_for(lambda: host.status(admission)["state"] == "blocked", 120)
            assert host.status(admission)["reason"] == "invalid-evidence"
            assert trace.projected_at == confirmed(service, record, approval)
            assert not inbox(service) and not verdicts
            assert [tag for tag, *_ in trace.events if tag in (
                "letter", "licence", "reserve", "upload", "grant", "send"
            )] == ["letter", "licence", "reserve"]
            page = service.request("documents", "/v1/documents", "documents-reader")[1]
            assert not page.get("nextCursor")
            reserved, = page["items"]
            assert reserved["policy"] == delivery.policy_binding(service, LETTER)
            assert reserved["version"]["status"] == "awaiting-content"
            print("Wrong frozen policy digest blocked before any upload", flush=True)
            return
        if args.loss:
            def first_grant():
                if trace.interrupted.wait(timeout=0.25):
                    return True
                status = host.status(admission)
                assert status["state"] not in ("failed", "blocked", "completed"), status["reason"]
                return trace.interrupted.is_set()

            wait_for(first_grant, 120)
            workers.close()
            assert len(trace.grants) == 1 and not trace.recovered and not inbox(service)
            grant, doc, ver = trace.grants[0]
            current, = service.request("documents", f"/v1/documents/{doc}/grants", "documents-reader")[1]["items"]
            assert (current["id"], current["versionId"], current["grantee"]["subject"]) == (
                grant, ver, delivery.REPRESENTATIVE)
            print("Stopped after the committed representative grant and lost reply", flush=True)
            start()
            replay_event(service, host, reference, admission)
        if args.scenario == "late-revoked":
            delivery_outcomes.verify(service, host, admission, gateway, licence=True)
            host.completed(admission, "notify_delivered", reference)
            trace.verify_issuance(record, confirmed(service, record, approval), True)
            return
        blocked = args.scenario in DENIED
        output = None
        if blocked:
            wait_for(lambda: host.status(admission)["state"] == "blocked", 90)
            status = host.status(admission)
            assert "output" not in status and not inbox(service)
            print("Blocked", args.scenario, status["reason"], "without a send", flush=True)
            assert status["reason"] == DENIED[args.scenario]
            assert trace.projected_at == confirmed(service, record, approval)
            assert len(verdicts) == 2 and len(trace.grants) == 1
            assert not any(tag == "send" for tag, *_ in trace.events)
            assert not service.request("documents", "/v1/document-grants", "documents-staff")[1]["items"]
            return
        else:
            if gateway:
                delivery_outcomes.verify(service, host, admission, gateway)
            outcome = "delivered" if args.scenario == "outside-reader" else args.scenario
            status = host.completed(admission, "notify_" + outcome, reference)
            output = host.output(status)
            expected = "Licence ready " + output["licencePdf"]
            if gateway:
                assert gateway.requests == [(output["message"], expected)]
            else:
                assert_inbox(inbox(service), [expected])
            receipt = message(service, output["message"])
            verify_report(receipt, outcome)
        reject_leaks([admission, status, output], MANDATE, PHONE, NAME, NUMBER)
        issued_at = confirmed(service, record, approval)
        trace.verify_issuance(record, issued_at, not blocked)
        if args.scenario == "outside-reader":
            verify_outside_reader(service, output, trace)
        else:
            verify_documents(service, output, trace, verdicts, issued_at)
        print("Verified issuance", args.scenario, "restart" if args.loss else "continuous", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=hosted.STACK / "target/debug")
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    parser.add_argument("--expected-digest")
    parser.add_argument("--scenario", choices=("delivered", "failed", "late-revoked", *DENIED,
                                              "missing-time", "wrong-policy", "outside-reader", "rejected"),
                        default="delivered")
    parser.add_argument("--loss", action="store_true", help="drop the first grant response and restart Flow")
    args = parser.parse_args()
    if args.loss and args.scenario in ("missing-time", "wrong-policy", "rejected"):
        parser.error("the chosen scenario ends before the first grant")
    args.flow_bin_dir = args.flow_bin_dir or args.bin_dir
    exercise(args)


if __name__ == "__main__":
    main()

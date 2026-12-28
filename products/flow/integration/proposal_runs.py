# SPDX-License-Identifier: Apache-2.0
"""A filing opens one enquiry. Only the register's own clerk may change records."""

import human_runs as office
from projects import PRODUCTS, bind_hook, closed, read, write
from register_runs import _effect, _field, _grant, _immediate, _profile, _read

POLICY = "premises_inspection"
PROCESS = "proposal_enquiry"
VERSION = dict(type="integer", minimum=1, maximum=9007199254740991)
VISIBLE = dict(businessName=office.REGISTRATION, registrationNumber=office.REGISTRATION,
               currentExpiry=office.DATE, newExpiry=office.DATE, submissionVersion=VERSION,
               proposalRevision=VERSION)


def model():
    project = read(PRODUCTS / "breg/examples/minimal/registry.yaml")
    project.update(
        project=dict(id="licensing", version="1", canonicalBaseIri="https://licensing.example.test",
                     defaultLanguage="en", label="Licence enquiries"),
        package=dict(sourceRevision="enquiry-1"), datasets=dict(licensing={}),
        vocabularies=dict(progress=dict(values=["draft", "active"])))
    business = _field("business", "reference", api="businessId", target="business")
    licence = _field("licence", "reference", api="licenceId", target="licence")
    number = _field("registration-number", "string", api="registrationNumber", minimumLength=1, maximumLength=64)
    current = _field("current-expiry", "date", api="currentExpiry")
    proposed = _field("new-expiry", "date", api="newExpiry")
    filing = [
        _field("first-submitted-at", "timestamp", api="firstSubmittedAt", required=False),
        _field("submitter-issuer", "string", api="submitterIssuer", maximumLength=1024, required=False),
        _field("submitter-claim", "string", api="submitterClaim", maximumLength=128, required=False),
        _field("submitter-subject", "string", api="submitterSubject", maximumLength=1024, required=False),
    ]
    text = lambda name: _field(name, "string", minimumLength=1, maximumLength=64)

    def table(route, fields, mutable=False, **extra):
        return dict(route=route, fields=fields, classification="restricted", primaryDataset="licensing",
                    mutationMode="mutable" if mutable else "create-only", **extra)

    inspection_fields = ["date", "note"]
    assignment = ["licence", "inspection"]
    data = ["business", "registration-number", "current-expiry"]
    project["recordTypes"] = dict(
        business=table("businesses", [text("name"), _field("next-visit", "date", api="nextVisit")], True),
        licence=table("licences", [business, number, current,
                                    _field("status", "vocabulary-code", vocabulary="progress"), *filing], True,
                      readPaths=[dict(id="history", through="assignment", to="inspection", route="inspections")]),
        inspection=table("inspections", [_field("date", "date"), text("note")]),
        assignment=table("assignments", [
            dict(licence, relationship=dict(inverseName="assignments")),
            _field("inspection", "reference", api="inspectionId", target="inspection",
                   relationship=dict(inverseName="inspectionAssignments"))],
            indexes=[dict(id="by-" + name, fields=[name]) for name in assignment]))

    targets = [dict(recordType=name, rowBoundaries="unrestricted") for name in ("licence", "business")]
    project["actions"] = dict(
        create_licence=_immediate([business, number, current], [
            _effect("licence", dict(recordType="licence"), "create", status=dict(value="draft"),
                    **{name: name for name in data})]),
        activate=_immediate([licence], [
            _effect("licence", dict(fromInput="licence"), "patch", status=dict(value="active"), **{
                "first-submitted-at": dict(fromSystem="request-time"),
                "submitter-issuer": dict(fromSystem="human-issuer"),
                "submitter-claim": dict(fromSystem="human-principal-claim"),
                "submitter-subject": dict(fromSystem="human-subject")})],
            targets=[dict(input="licence", when=dict(field="status", equals="draft"))]),
        renew=dict(
            execution=dict(mode="proposal", proposal=dict(
                review=dict(type="none"), application=dict(mode="manual"), retention=dict(mode="retain"),
                subject=dict(input="licence", field="submitter-subject"),
                hooks=[dict(id="submitted", transitions=["submitted"],
                            handler=dict(type="url", destinationId="submissions"))])),
            inputs=[licence, business, proposed],
            commitGuards=dict(targets=[dict(input=field, revision="unchanged") for field in ("licence", "business")]),
            plan=dict(type="fixed", effects=[
                _effect("licence", dict(fromInput="licence"), "patch", **{"current-expiry": "new-expiry"}),
                _effect("business", dict(fromInput="business"), "patch", **{"next-visit": "new-expiry"})])))
    # Clerks may propose both changes. Only the true holder of the registered
    # licence may submit. The enquiry follows the licence's authoritative link.
    author = dict(
        records=[dict(_read(name, ops, fields), writableFields=fields)
                 for name, ops, fields in [
                     ("business", ["create", "get", "patch"], ["name", "next-visit"]),
                     ("inspection", ["create", "get"], inspection_fields),
                     ("assignment", ["create", "get"], assignment)]] +
                [_read("licence", ["get"], ["registration-number"])],
        actions=[dict(_grant("create_licence", "licence"), targets=targets), _grant("activate", "licence"),
                 dict(action="renew", operations=["start"], targets=targets)],
        proposals=[dict(action="renew", party="owner", targets=targets,
                        operations=["get", "edit", "submit", "cancel", "rebase", "apply"],
                        readableInputs=["licence", "business", "new-expiry"])])
    case = dict(records=[_read("licence", ["get"], [item["id"] for item in filing])],
                proposals=[dict(action="renew", targets=targets, operations=["get"],
                                readableInputs=["licence", "new-expiry"],
                                verifyOwner=dict(issuer=office.ISSUER, principalClaim="sub"))])
    records = [
        dict(_read("licence", ["get", "list"], data),
             readPaths=[dict(path="history", readableFields=inspection_fields)]),
        _read("business", ["get"], ["name"]),
        _read("inspection", ["get", "list"], inspection_fields),
        dict(_read("assignment", ["get", "list"], assignment), filterableFields=assignment)]
    project["accessProfiles"] = dict(
        licensing_clerk=dict(_profile("human", "author", **author), default=True),
        licensing_read=_profile("service", "read", records=records),
        licensing_case=_profile("service", "case", **case),
        licensing_inspector=_profile("human", "inspect", records=[_read("licence", ["get", "list"], data)]))
    return project


def project(root, origin):
    service, dev, probe = office.licensing_office(root)
    path = root / "casework/casework.yaml"
    casework = read(path)
    policy = casework["reviewPolicies"][POLICY]
    policy["displaySchema"] = closed(**VISIBLE)
    casework["reviewPolicies"] = {POLICY: policy}
    casework["trustedProducers"]["flow"]["reviewPolicies"] = [POLICY]
    write(path, casework)
    write(root / "breg/registry.yaml", model())
    service["products"]["breg"] = {"projects": {"breg": {"path": "breg"}}}
    dev["audiences"]["breg"] = "urn:example:licensing"
    for person, suffix in (("clerk", "clerk"), ("other", "clerk"), ("inspector", "inspector"),
                           ("read-worker", "read"), ("case-worker", "case")):
        actor = "service" if person.endswith("-worker") else "human"
        identity = office.WORKER if actor == "service" else "licensing-" + person
        role = "licensing_" + suffix
        service["roles"][role] = dict(actorKind=actor, accessProfiles={"breg": [role]})
        dev["people"][person] = dict(subject=identity, client=identity, roles=[role])
    tests = read(PRODUCTS / "breg/examples/minimal/tests/journeys.yaml")
    tests["journeys"] = [dict(id="empty-licences", steps=[dict(
        id="list", actor="inspector", recordType="licence", accessProfile="licensing_inspector",
        claims=dict(principal="licensing-inspector", actorKind="human", scopes=["registry:licensing:inspect"]),
        request={"type": "list"}, expect=dict(outcome="success", status=200, count=0)
    )])]
    write(root / "breg/tests/journeys.yaml", tests)
    bind_hook(root, dev, "submissions", origin, PROCESS)
    return service, dev, probe


def _clerk(service, path, *, person="clerk", **kwargs):
    return service.request("breg", "/v1/" + path + "?accessProfile=licensing_clerk", person, **kwargs)


def _records(service):
    def create(route, key, **values):
        _, row, headers = _clerk(service, "records/" + route, method="POST", key=key,
                                  body={"data": values}, expected=(201,))
        return row["data"]["recordId"], headers["ETag"]

    company, guard = create("businesses", "company", name="North Workshop", nextVisit="2027-01-31")
    body = dict(input=dict(businessId=company, registrationNumber="L-108", currentExpiry="2027-01-31"))
    licence = _clerk(service, "actions/create_licence", method="POST",
                     key="create", body=body)[1]["results"]["licence"]["recordId"]
    reference = dict(input=dict(licenceId=licence))
    condition = _clerk(service, "actions/activate/target-conditions", method="POST", body=reference)[1]
    result = _clerk(service, "actions/activate", method="POST", key="activate",
                    body=dict(reference, preconditions=condition["preconditions"]))[1]
    assert result["results"]["licence"]["revision"] == 2
    checks = []
    for i, note in enumerate(["Entry", "Storage", "Access"]):
        visit, _ = create("inspections", "visit-" + str(i), date=f"2026-03-1{i}", note=note)
        checks.append(visit)
        create("assignments", "link-" + str(i), licenceId=licence, inspectionId=visit)
    # This row must stay invisible to an enquiry following the declared link.
    create("inspections", "unrelated", date="2026-03-01", note="Unrelated")
    return dict(licence=licence, business=company, inspections=checks, guard=guard)


def _submissions(service, records):
    """Independent manual filing, rebase after a stale business, and another filing."""
    import json

    def inputs(expiry):
        return dict(input=dict(licenceId=records["licence"], businessId=records["business"], newExpiry=expiry))

    def command(identifier, op, key, body=None, *, person="clerk", expected=(200,)):
        current = _clerk(service, "proposals/" + identifier, person=person)[1]
        link = current["links"][op]
        return _clerk(service, "proposals/" + identifier + "/" + op,
                      headers={"If-Match": link["ifMatch"]}, key=key, body=body or {},
                      method="POST", expected=expected, person=person)[1]

    def draft(key, expiry, person="clerk"):
        return _clerk(service, "actions/renew/proposals", method="POST", key=key, person=person,
                      body=inputs(expiry), expected=(201,))[1]["id"]

    other = draft("unrelated-user", "2028-01-31", "other")
    denied = command(other, "submit", "other-submit", person="other", expected=(403, 409, 422))
    assert denied["code"] == "proposal.subject-not-caller"
    assert not service.events
    identifier = draft("first", "2028-01-31")
    _clerk(service, "proposals/" + identifier, person="other", expected=(404,))
    first = command(identifier, "submit", "submit")
    assert first["submissionVersion"] == 1
    yield first
    # Change only the business. The native stale-apply refusal returns the
    # Proposal to the caller. Flow has no authority for any of these commands.
    _clerk(service, "records/businesses/" + records["business"], method="PATCH", key="change-visit",
           headers={"If-Match": records["guard"], "Content-Type": "application/json-patch+json"},
           body=json.dumps([dict(op="replace", path="/data/nextVisit", value="2027-06-30")]).encode())
    refusal = command(identifier, "apply", "stale", dict(submissionVersion=1,
                                                         effectDigest=first["effectDigest"]), expected=(412,))
    assert refusal["code"] == "precondition.failed"
    command(identifier, "rebase", "rebase", inputs("2029-01-31"))
    second = command(identifier, "submit", "resubmit")
    assert second["submissionVersion"] == 2 and second["revision"] > first["revision"]
    assert second["firstSubmittedAt"] == first["firstSubmittedAt"]
    assert second["effectDigest"] != first["effectDigest"]
    retained = service.request("breg", f"/v1/proposals/{identifier}/submissions/1?accessProfile=licensing_case",
                               "case-worker")[1]
    assert not retained["current"] and retained["effectDigest"] == first["effectDigest"]
    yield second
    another = draft("second", "2030-01-31")
    assert another != identifier
    yield command(another, "submit", "submit-another")


def variants(meta):
    if meta["id"] != "licensing":
        raise ValueError("unexpected register")
    common = dict(source="licensing", registryRevision=meta["revision"])
    definition, = [a["revision"] for a in meta["actions"] if a["id"] == "renew"]

    def pin(name, **options):
        return dict(settings=dict(projection=name), register=dict(**common, **options))

    def case(name, request):
        return pin(name, proposal=dict(action="renew", definitionRevision=definition, status="loaded",
                                       maximumBytes=32768, identity="proposal", submission="submissionVersion",
                                       request=request))

    target = dict(route="licences", recordType="licence", dataset="licensing")
    identity = dict(subject="subject", initiator="initiator", issuer=office.ISSUER, principalClaim="sub",
                    issuerField="submitterIssuer", claimField="submitterClaim", subjectField="submitterSubject",
                    firstSubmittedAt="firstSubmittedAt")
    filing = dict(**target, reference="licenceId", submissionVersion="expected", targetId="target",
                  targetRevision="targetRevision", identity=identity)
    return dict(
        current=case("current", dict(type="current", proposalId="proposalId", revision="observed",
                                     version="proposalRevision", state="state", filing=filing,
                                     fields=dict(newExpiry="newExpiry", requestedLicence="licenceId"))),
        retained=case("retained", dict(type="retained", proposalId="proposalId", submissionVersion="expected",
                                       current="latest", effect="frozen")),
        licence=pin("licence", read=dict(**target, status="loaded", recordId="recordId", revision="observed",
                                         identity="licence", version="revision", fields=dict(
                                             business="businessId", registrationNumber="registrationNumber",
                                             currentExpiry="currentExpiry"))),
        business=pin("business", read=dict(recordType="business", route="businesses", dataset="licensing",
                                           recordId="recordId", identity="business", version="revision",
                                           fields=dict(businessName="name"), status="loaded")),
        linked=pin("linked", collection=dict(
            recordType="inspection", route="inspections", dataset="licensing", output="inspections",
            identity="inspection", version="revision", fields=dict(date="date", note="note"),
            status="loaded", maximumItems=3, maximumBytes=32768, maximumPages=2, pageSize=2,
            request=dict(type="relationship", sourceRecordType="licence", sourceRoute="licences",
                         path="history", route="inspections", **{"from": "licence"}))))


def _installation(project_root, service, env, hosted):
    import hashlib
    from licensing import policies

    _, hook = hosted.hook_binding("submission", service.run)
    hook.update(provider="register", actionId="renew",
                source=f"urn:registrystack:registry:licensing:instance:dev-{service.run}-breg")
    env["EVENT_KEY"] = (service.source / "fixture/submissions-key").read_text()
    providers = {}
    choices = variants(service.request("breg", "/v1/registry?accessProfile=licensing_case", "case-worker")[1])
    policy = policies(service.source, service.bin_dir)[POLICY]
    task = office.human_variant(policy)
    task["human"].update(subjectType="proposal", display={name: name for name in VISIBLE})

    def grant(profile, person, key, *selected):
        env[key] = service.token(person)["Authorization"].split(" ", 1)[1]
        return dict(hosted.grant(profile, office.WORKER, key), variants=list(selected))

    def provider(alias, identity, product, **operations):
        raw = (project_root / "contracts/providers" / (identity + ".json")).read_bytes()
        ref = alias.upper() + "_EXPORT"
        env[ref] = raw.decode()
        providers[alias] = dict(provider=identity, contractRef="secret:env/" + ref,
                                expectedDigest="sha256:" + hashlib.sha256(raw).hexdigest(),
                                endpoint=service.origins[product],
                                audience=read(service.source / "dev.yaml")["audiences"][product],
                                operations=operations)

    provider("register", "breg.licensing", "breg",
             detail=grant("licensing_case", "case-worker", "CASE_TOKEN", choices["current"], choices["retained"]),
             read=grant("licensing_read", "read-worker", "READ_TOKEN",
                        choices["licence"], choices["business"], choices["linked"]))
    provider("offices", "casework.licensing", "casework",
             ask=grant("licensing_producer", office.WORKER, "OFFICE_TOKEN", task))
    roles = {"flow-operator": hosted.role(flow=["inspect"]),
             office.WORKER: hosted.role(breg=["licensing_case", "licensing_read"], casework=["licensing_producer"])}
    settings = dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha1",
                    kind="FlowInstallation", capabilityVersion=2,
                    workLimits=dict(rows=100, predicates=1000, tables=4, bytes=1048576),
                    secretProviders=dict(environment={}), providers=providers, hooks={PROCESS: hook})
    return settings, roles, hook, policy


def _read_fact(path, received, order):
    """Retain the minimum evidence for each scoped request, never raw party data."""
    from urllib.parse import parse_qs

    args = parse_qs(path.query)
    route = path.path
    proposal = "/v1/proposals/" + order["id"]
    licence = "/v1/records/licences/" + order["licence"]
    if route in (proposal, proposal + "/submissions/" + str(order["submissionVersion"])):
        assert args["accessProfile"] == ["licensing_case"]
        assert received["id"] == order["id"]
        assert received["submissionVersion"] == order["submissionVersion"]
        assert received["effectDigest"] == order["effectDigest"]
        if route == proposal:
            assert received["revision"] == order["revision"]
            assert received["verifiedOwner"]["targetRevision"] == 2
            assert received["input"] == dict(licenceId=order["licence"], newExpiry=order["input"]["newExpiry"])
            assert "initiator" not in received and "ownerReference" not in received
            return "proposal", []
        assert received["current"]
        return "submission", []
    if route == licence:
        item = received["data"]
        assert item["recordId"] == order["licence"] and item["revisionId"] == "2"
        if args["accessProfile"] == ["licensing_case"]:
            assert set(item["domainData"]) == {"submitterIssuer", "submitterClaim", "submitterSubject",
                                              "firstSubmittedAt"}
            return "holder", []
        assert args["accessProfile"] == ["licensing_read"]
        assert item["domainData"] == dict(registrationNumber="L-108", businessId=order["business"],
                                           currentExpiry="2027-01-31")
        return "licence", []
    assert args["accessProfile"] == ["licensing_read"]
    if route == "/v1/records/businesses/" + order["business"]:
        assert received["data"]["domainData"] == dict(name="North Workshop")
        return "business", []
    assert route == licence + "/inspections"
    return "linked", [item["recordId"] for item in received["items"]]


def _exercise(hosted, host, service, policy, selected, observed):
    import json

    office.staff_office(service)
    records = _records(service)
    receipts = []
    requests = set()
    deliveries = []

    def queue():
        return service.request("casework", "/v1/review-tasks?queue=licensing", "staff")[1]["items"]

    def send(delivery, *, tamper=False):
        path, raw, signed = delivery
        fields = {key: signed[key] for key in ("Content-Type", "webhook-id", "webhook-timestamp",
                                                "webhook-signature")}
        return hosted.exchange(host.origin, path, headers=fields, method="POST",
                               body=raw + b" " if tamper else raw, expected=(401,) if tamper else (202,))[1]

    for index, submitted in enumerate(_submissions(service, records)):
        reference = "/v1/proposals/" + submitted["id"]
        version = submitted["submissionVersion"]
        selected.update(records, **submitted)
        observed.clear()

        def matching():
            matches = []
            for item in service.events:
                event = json.loads(item[1])
                if event["subject"]["proposalReference"] == reference and event["data"]["submissionVersion"] == version:
                    assert event["data"]["actionId"] == "renew"
                    matches.append(item)
            return matches if len(matches) >= (2 if index == 0 else 1) else None

        messages = hosted.wait_for(matching, 90)
        deliveries.append(messages[0])
        earlier = host.lookup(reference)
        send(messages[0], tamper=True)
        assert host.lookup(reference) == earlier
        admission = send(messages[0])
        for delivery in messages:
            assert send(delivery) == admission
        assert admission["run"] not in {prior["run"] for prior in receipts}
        assert admission["receipt"] not in {prior["receipt"] for prior in receipts}
        receipts.append(admission)

        def pending():
            tasks = queue()
            state = host.status(admission)
            assert state["state"] not in ("failed", "blocked", "completed"), state["reason"]
            return tasks

        [task] = hosted.wait_for(pending, 75)
        assert task["requestId"] not in requests
        requests.add(task["requestId"])
        subject = task["subject"]
        assert subject["source"] == "licensing" and subject["type"] == "proposal"
        assert subject["id"] == submitted["id"] and subject["version"] == str(version)
        assert subject["digest"] == submitted["effectDigest"]
        assert [row[0] for row in observed] == ["proposal", "holder", "submission", "licence",
                                                 "business", "linked", "linked"]
        linked = observed[-2][1] + observed[-1][1]
        assert len(linked) == 3 and sorted(linked) == sorted(records["inspections"])
        if index:
            # An earlier delivery cannot reopen, replace or settle newer work.
            assert send(deliveries[0]) == receipts[0]
            [still] = queue()
            assert still["requestId"] == task["requestId"] and still["subject"] == subject
        display = dict(registrationNumber="L-108", businessName="North Workshop",
                       proposalRevision=submitted["revision"], submissionVersion=version,
                       currentExpiry="2027-01-31", newExpiry=submitted["input"]["newExpiry"])
        end = ["clear", "unable", "blocked"][index]
        decision = (dict(type="answer", outcome="no-visit") if end == "unable" else
                    dict(type="answer", outcome="inspected", result=dict(inspectedOn="2027-01-10", finding=end)))
        result = office.decide(service, policy, display, decision)
        assert result["requestId"] == task["requestId"]
        host.completed(admission, end, None)
        assert send(messages[0]) == admission and not queue()
        assert len(observed) == 7
        status = host.lookup(reference)
        assert {entry["run"] for entry in status} == {
            prior["run"] for prior, delivery in zip(receipts, deliveries, strict=True)
            if json.loads(delivery[1])["subject"]["proposalReference"] == reference
        }
        licence = service.request("breg", "/v1/records/licences/" + records["licence"] +
                                  "?accessProfile=licensing_inspector", "inspector")[1]["data"]
        assert licence["revisionId"] == "2" and licence["domainData"]["currentExpiry"] == "2027-01-31"
        proposal = _clerk(service, "proposals/" + submitted["id"])[1]
        assert proposal["state"] == "submitted" and proposal["revision"] == submitted["revision"]
        assert proposal["effectDigest"] == submitted["effectDigest"]
    assert len(requests) == 3
    print("Three submitted versions, three independent office requests, one unchanged licence", flush=True)


def exercise(args):
    """Check native signed submissions in disposable local BReg, Casework and Flow."""
    import os
    import secrets
    import socket
    import tempfile
    from contextlib import ExitStack
    from pathlib import Path
    import hosted
    from register_loss import interrupt

    with tempfile.TemporaryDirectory(prefix="proposal-enquiry-") as work, ExitStack() as stack:
        root = Path(work)
        pg = root / "database"
        pg.mkdir(mode=0o700)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            address = "127.0.0.1:" + str(sock.getsockname()[1])
        origin = "http://" + address
        db = stack.enter_context(hosted.database(pg, args.postgres_bin_dir))
        service = stack.enter_context(hosted.launch("proposal-enquiry", args.bin_dir, args.postgres_bin_dir))
        env = {name: os.environ[name] for name in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
               if name in os.environ}
        env.update(hosted.operator(), DATABASE=db["RSTACK_DEV_DATABASE_URL"],
                   CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
        example = Path(__file__).resolve().parents[1] / "examples/proposal-enquiry"
        _compare_policy_export(hosted, root, example, service, args.flow_bin_dir, env)
        report = hosted.run([args.flow_bin_dir / "flow", "build", example, "--output", root / "package",
                             "--format", "json"], env)
        if args.expected_digest and args.expected_digest != report["digest"]:
            raise ValueError("unexpected proposal enquiry digest")
        print("Proposal enquiry package", report["digest"], flush=True)
        config, roles, hook, policy = _installation(example, service, env, hosted)
        selected = {}
        endpoint, observed, _, _ = stack.enter_context(interrupt(service, selected, observing=True,
                                                                   inspect_read=_read_fact))
        config["providers"]["register"]["endpoint"] = endpoint
        write(root / "installation.yaml", config)
        write(root / "runtime.yaml", hosted.runtime(root, report["digest"], address))
        write(root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                         kind="RStackService", roles=roles))
        command = [args.flow_bin_dir / "flow-host", "--posture", "development",
                   "--runtime", root / "runtime.yaml", "--installation", root / "installation.yaml"]
        host = hosted.Host(origin, command, env, hook)
        host.cli("capabilities")
        host.cli("migrate")
        _invalid_installations(root, command, env, config)
        plan = host.cli("plan")
        print("Proposal enquiry plan", plan["planDigest"], flush=True)
        host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
        with hosted.serving(command, env, origin):
            _exercise(hosted, host, service, policy, selected, observed)


def _invalid_installations(root, command, env, original):
    """The operator cannot authorize a different producer or unpinned filing."""
    from copy import deepcopy
    import json
    import subprocess

    def reject(config, label, test_env=env):
        path = root / "refused.yaml"
        write(path, config)
        result = subprocess.run(command[:-1] + [path, "plan"], capture_output=True, timeout=60,
                                env=test_env, check=False)
        assert result.returncode == 1, label
        error = json.loads(result.stderr)
        assert list(error) == ["code"]
        assert error["code"] in ("flow.request.invalid", "flow.deployment.incompatible", "flow.access.denied")
        print("Rejected", label, error["code"], flush=True)

    for label, change in (
        ("wrong-action", lambda p: p.update(action="another")),
        ("wrong-action-revision", lambda p: p.update(definitionRevision="sha256:" + "f" * 64)),
        ("hidden-target", lambda p: p["request"]["fields"].pop("requestedLicence")),
        ("wrong-issuer", lambda p: p["request"]["filing"]["identity"].update(issuer="https://elsewhere.test")),
        ("wrong-party-field", lambda p: p["request"]["filing"]["identity"].update(subjectField="businessId")),
        ("missing-revision", lambda p: p["request"].pop("revision")),
    ):
        config = deepcopy(original)
        selection = config["providers"]["register"]["operations"]["detail"]["variants"][0]
        change(selection["register"]["proposal"])
        reject(config, label)
    reject(original, "missing-party-grant", {**env, "CASE_TOKEN": env["READ_TOKEN"]})


def _compare_policy_export(hosted, root, project_root, service, flow_bin, env):
    import json
    from licensing import report

    explanation = report(service.bin_dir / "caseworkctl", "explain", service.source / "casework")
    source = root / "review-policy.json"
    source.write_text(json.dumps(explanation))
    mapping = project_root.parents[1] / "mappings/proposal-enquiry/casework.json"
    provider = project_root / "contracts/providers/casework.licensing.json"
    rebuilt = root / "casework-provider.json"
    check = hosted.run([flow_bin / "flow", "export", mapping, "--owner-report", source, "--output", rebuilt,
                        "--against", provider, "--format", "json"], env)
    assert not check["export"]["changed"] and rebuilt.read_bytes() == provider.read_bytes()
    print("Office provider matched its policy export", check["digest"], flush=True)

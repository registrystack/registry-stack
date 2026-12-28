# SPDX-License-Identifier: Apache-2.0
"""Installed, operator-approved licensing service and independent owner checks."""

import json
import re
import shutil
import subprocess
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import NamedTuple

import business_runs as business
import human_runs as office
import register_runs as register
import signed_runs
from projects import read, write
from receiver import wait_for

SUPPORTED = ("renewal-business", "decision")
PROJECTS = (*SUPPORTED, "renewal-files", "renewal", "renewal-class", "enquiry", "renewal-findings", "renewal-visits")


class RenewalBindings(NamedTuple):
    register: str = "register"
    office: str = "offices"
    trigger: str = "renewal"


# The direct BReg delivery path is configured during launch, before Flow is installed.
_DEFAULT_RENEWAL = RenewalBindings()
_renewal = ContextVar("renewal", default=_DEFAULT_RENEWAL)


@contextmanager
def renewal_bindings(*names):
    """Use the operator's aliases for both native setup and host checks in one run."""
    if len(names) not in (0, 3):
        raise ValueError("Provide both renewal aliases and the hook ID together")
    bindings = RenewalBindings(*names)
    if bindings.register == bindings.office or not all(re.fullmatch("[a-z][a-z0-9_-]{0,63}", n)
                                                        for n in bindings):
        raise ValueError("Provide two distinct local aliases and a local renewal hook ID")
    token = _renewal.set(bindings)
    try:
        yield bindings
    finally:
        _renewal.reset(token)


def _names(variant):
    return _renewal.get() if variant == "renewal" else RenewalBindings(trigger=variant.replace("-", "_"))


def report(binary, *args):
    result = subprocess.run([binary, *args, "--format", "json"], capture_output=True, timeout=60, check=False)
    if result.returncode:
        raise RuntimeError(f"{Path(binary).name} failed its native checks")
    value = json.loads(result.stdout)
    assert value["ok"]
    return value


def stage_definitions(owners, destination):
    """Use only the native projects. The operator owns all runtime files."""
    names = ("breg/registry.yaml", "breg/tests/journeys.yaml", "casework/casework.yaml")
    for name in names:
        source = owners / name
        if not source.is_file() or source.is_symlink() or source.stat().st_size > 1024 * 1024:
            raise ValueError(f"Expected a bounded owner definition at {name}")
        source.resolve().relative_to(owners.resolve())
    for name in names:
        shutil.copyfile(owners / name, destination / name)


def authored(root, source, service, flow, candidate=None):
    """Build from fresh owner explanations. The example exports are not input."""
    destination = root / "authored"
    if candidate:
        source = candidate / "project"
        # The native reader rejects extraneous files and symlinks before the copy.
        report(flow, "check", source)
    shutil.copytree(source, destination, ignore=shutil.ignore_patterns("providers"))
    exports = destination / "contracts/providers"
    exports.mkdir(parents=True)
    for name, args in (("breg", ["explain", "model"]), ("casework", ["explain"])):
        explanation = report(service.bin_dir / (name+"ctl"), *args, service.source / name)
        native = root / (name + "-report.json")
        native.write_text(json.dumps(explanation))
        mappings = candidate / "mappings" if candidate else source.parents[1] / "mappings" / source.name
        mapping = mappings / (name + ".json")
        provider = exports / (name + ".licensing.json")
        first = report(flow, "export", mapping, "--owner-report", native, "--output", provider)
        duplicate = root / (name + "-duplicate.json")
        again = report(flow, "export", mapping, "--owner-report", native, "--output", duplicate,
                       "--against", provider)
        assert not again["export"]["changed"] and first["digest"] == again["digest"]
        assert provider.read_bytes() == duplicate.read_bytes()
        if candidate and provider.read_bytes() != (source / "contracts/providers" / provider.name).read_bytes():
            raise ValueError("The reviewed provider does not match the operator's owner export")
        print("Owner export", name, first["digest"], flush=True)
    report(flow, "check", destination)
    return destination


def policies(root, bin_dir):
    checks = report(bin_dir / "caseworkctl", "check", root / "casework")
    return {p["id"]: p for p in checks["policyBindings"]}


FINDINGS = {"filing": "verify", "visit": "inspect"}
DEADLINES = {"filing": 172800, "visit": 259200}
FACTS = ("check", "inspectedOn", "finding", "route")


def visits(pin):
    """Two distinct roles with the same policy and independently pinned deadlines."""
    roles = {}
    for role, step in FINDINGS.items():
        fields = ({"finding": "firstFinding"} if role == "filing"
                  else {"finding": "finding", "inspectedOn": "inspectedOn"})
        source = dict(policy=pin["id"], procedure="renewal_visits", step=step,
                      question=dict(registrationNumber="registrationNumber"), result=fields)
        roles[role] = {"from": source, "version": pin["version"], "digest": pin["digest"],
                       "outcome": "inspected", "expiresAfterSeconds": [DEADLINES[role]]}
    return roles


def check_recovery(observations, requests):
    from permit_loss import check_lookup
    _, receipts, (keys, lookups) = observations
    assert len(keys) == len(set(keys)) == len(requests) == len(receipts)
    assert {receipt["requestId"] for receipt in receipts} == requests
    assert {row[2] for row in lookups} == set(keys)
    for key, receipt in zip(keys, receipts, strict=True):
        check_lookup([key], [row for row in lookups if row[2] == key], receipt)


def findings_office(root, bin_dir, repeated):
    office.licensing_office(root, signers=2)
    pins = policies(root, bin_dir)
    required = office.renewal_findings(pins["filing_check"], pins["site_visit"],
                                       procedure="renewal_findings", seconds=DEADLINES["filing"])
    required["visit"]["expiresAfterSeconds"] = [DEADLINES["visit"]]
    result = office.licensing_office(root, signers=2, findings=required)
    location = root / "casework/casework.yaml"
    model = read(location)
    review = model["reviewPolicies"]["licence_renewal"]
    display = review["displaySchema"]
    if repeated:
        model["reviewPolicies"]["technical_clearance"] = office.policies(1, False)["licence_renewal"]
        model["reviewPolicies"]["technical_clearance"]["label"] = "Preliminary clearance"
        model["trustedProducers"]["flow"]["reviewPolicies"].append("technical_clearance")
        review["requiredAnswers"] = visits(pins["site_visit"])
        display["properties"].pop("check")
        display["required"].remove("check")
        display["properties"]["firstFinding"] = office.VISIT["finding"]
        display["required"].append("firstFinding")
    display["properties"]["route"] = dict(type="string", enum=["ready", "hold"])
    display["required"].append("route")
    write(location, model)
    return result


def require_findings(root, repeated):
    location = root / "breg/registry.yaml"
    model = read(location)
    action = model["actions"]["renew_licence"]
    vocabularies = {"check": ["complete", "incomplete"], "finding": ["clear", "blocked"],
                    "route": ["ready", "hold"]}
    if repeated:
        vocabularies.pop("check")
        model["vocabularies"]["first-finding"] = dict(values=["clear", "blocked"])
        action["inputs"].append(register._field("first-finding", "vocabulary-code",
                                               api="firstFinding", vocabulary="first-finding"))
        action["commitGuards"]["approval"]["contextInputs"].append("first-finding")
    for name, codes in vocabularies.items():
        model["vocabularies"][name] = dict(values=codes)
        action["inputs"].append(register._field(name, "vocabulary-code", vocabulary=name))
    action["inputs"].append(register._field("inspected-on", "date", api="inspectedOn"))
    action["commitGuards"]["approval"]["contextInputs"].extend([*vocabularies, "inspected-on"])
    write(location, model)


def project(root, variant, origin, bin_dir):
    classified = variant == "renewal-class"
    repeated = variant == "renewal-visits"
    findings = repeated or variant == "renewal-findings"
    signed = variant == "renewal-files"
    service, dev, probe = (findings_office(root, bin_dir, repeated) if findings else
                           office.licensing_office(root, with_class=classified,
                                                   signers=2 if signed else 1, signed=signed))
    if signed:
        dev["issuer"] = signed_runs.ISSUER
        location = root / "casework/casework.yaml"
        model = read(location)
        model["trustedProducers"]["flow"].update(issuer=dev["issuer"], trustedInitiatorIssuer=dev["issuer"])
        write(location, model)
    if variant in SUPPORTED:
        business.extend_office(root)
    policy = policies(root, bin_dir)["licence_renewal"]
    register.licensing(root, origin, service, dev, policy["digest"], with_class=classified,
                       trigger=_names(variant).trigger, answers=FINDINGS if findings else ())
    if signed:
        signed_runs.terms(root)
        probe = ("breg", "inspector", "/v1/records/licences?accessProfile=licensing_inspector")
    if variant in SUPPORTED:
        business.extend_register(root, service, dev, decision_only=variant == "decision")
    if findings:
        require_findings(root, repeated)
    return service, dev, probe


def hook_binding(variant, service):
    events = report(service.bin_dir / "bregctl", "explain", "events", service.source / "breg")
    [event] = events["explanation"]["deliveries"]
    assert event["destinationId"] == "submissions" and event["eventId"] == "renewal_filed"
    bindings = _names(variant)
    return bindings.trigger, dict(
        provider=bindings.register, source=f"urn:registrystack:registry:licensing:instance:dev-{service.run}-breg",
        eventType=event["eventId"], schema=event["dataSchema"], objectType="licence",
        projection={"recordId": "data.recordId", "revision": "revision"},
        hmacSha256KeyRef="secret:env/EVENT_KEY", replaySeconds=86400)


def configure(variant, service, env, provider, grant, role):
    approval = variant != "enquiry"
    classified = variant == "renewal-class"
    bindings = policies(service.source, service.bin_dir)
    dev = read(service.source / "dev.yaml")
    registry = report(service.bin_dir / "bregctl", "check", service.source / "breg")
    meta = dict(id="licensing", revision=registry["registryRevision"])
    # The author may inspect native definitions. The host still needs live authority.
    actions = report(service.bin_dir / "bregctl", "explain", "actions", service.source / "breg")
    meta["actions"] = actions["explanation"]["actions"]
    lookup, apply = register.variants(meta, dev["issuer"], bindings["licence_renewal"]["digest"],
                                      with_class=classified)

    repeated = variant == "renewal-visits"
    facts = ("firstFinding", *FACTS[1:]) if repeated else FACTS
    if repeated or variant == "renewal-findings":
        action = apply["register"]["action"]
        action["inputs"].update({field: field for field in facts})
        action["approval"].update(answers=FINDINGS)
        action["approval"]["contextInputs"].extend(facts)

    def pin(profile, person, ref, selection):
        env[ref] = service.token(person)["Authorization"].split(" ", 1)[1]
        return dict(grant(profile, office.WORKER, ref), variants=[selection])

    signed = variant == "renewal-files"
    if signed:
        apply["register"]["action"]["approval"].update(resultFields=["newExpiry"], resultFiles=["report"])
    breg = dict(read=pin("licensing_read", "read-worker", "READ_TOKEN", lookup))
    if variant in SUPPORTED:
        breg["read"]["variants"].append(business.read_bindings(lookup, apply))
    if approval and variant != "decision":
        breg["action"] = pin("licensing_write", "write-worker", "WRITE_TOKEN", apply)
    provider(_names(variant).register, "breg.licensing", endpoint=service.origins["breg"],
             audience=dev["audiences"]["breg"], operations=breg)
    name = "licence_renewal" if approval else "premises_inspection"
    human = office.human_variant(bindings[name], with_class=classified, signed=signed)
    if signed:
        human["human"]["initiatorIssuer"] = dev["issuer"]
    if variant in SUPPORTED:
        human["human"]["display"].update(businessName="businessName")
    ops = {"review" if approval else "ask": pin("licensing_producer", office.WORKER, "OFFICE_TOKEN", human)}
    if repeated or variant == "renewal-findings":
        human["human"].update(answers=FINDINGS)
        human["human"]["display"].update({field: field for field in facts})
        names = ["site_visit"] if repeated else ["filing_check", "site_visit"]
        questions = [office.human_variant(bindings[policy]) for policy in names]
        if repeated:
            preliminary = office.human_variant(bindings["licence_renewal"])
            preliminary["settings"]["policy"] = "technical_clearance"
            preliminary["human"]["policy"] = bindings["technical_clearance"]
            ops["review"]["variants"].append(preliminary)
        ops["ask"] = dict(ops["review"], variants=questions)
    provider(_names(variant).office, "casework.licensing", endpoint=service.origins["casework"],
             audience=signed_runs.AUDIENCE if signed else dev["audiences"]["casework"], operations=ops)
    return role(breg=[operation["profile"] for operation in breg.values()], casework=["licensing_producer"])


def review_findings(service, bindings, display, subject, pending, requests, index, repeated, restart):
    replies = (("filing", "filing_check", dict(check="complete")),
               ("visit", "site_visit", dict(inspectedOn="2027-01-10", finding="clear")))
    if repeated:
        replies = (("filing", "site_visit", dict(inspectedOn="2027-01-08", finding="clear")), replies[1])
    for role, policy, facts in replies:
        decision = dict(type="answer", outcome="inspected", result=facts)
        if index == 2 and role == "visit":
            decision = dict(type="answer", outcome="no-visit")
        result = office.decide(service, bindings[policy], display, decision,
                               seconds=DEADLINES[role])
        assert result["subject"] == subject
        if index == 2 and role == "visit":
            return None
        if role == "filing" and restart:
            restart()
        tasks = wait_for(pending, 75)
        # One pending task per signer, all for the same request.
        assert len(tasks) == (2 if role == "visit" else 1)
        assert len({t["requestId"] for t in tasks}) == 1
        assert all(t["subject"] == subject for t in tasks)
        task = tasks[0]
        assert task["subject"] == subject and task["requestId"] not in requests
        requests.add(task["requestId"])
    if repeated:
        display["firstFinding"] = "clear"
    else:
        display["check"] = "complete"
    display.update(inspectedOn="2027-01-10", finding="clear", route="ready")
    return task


def enquiry_ends(plan):
    """Resolve the two live enquiry assertions from the approved, checked process."""
    process = plan["processes"]["enquiry"]
    steps = process["steps"]
    fields = {name + ".status" for name, step in steps.items()
              if step["kind"] == "user" and step["settings"].get("policy") == "premises_inspection"}
    ends = {}
    for route in process["routes"].values():
        condition = route.get("condition") or {}
        code = condition.get("code")
        if condition.get("field") in fields and code in ("answered", "unable"):
            target = route["target"]
            if code in ends or steps[target]["kind"] != "end":
                raise ValueError("The enquiry runner requires one terminal route for each result")
            ends[code] = target
    if len(fields) != 1 or len(ends) != 2:
        raise ValueError("The enquiry runner requires one question with answered and unable routes")
    return ends


class RenewalRoute(NamedTuple):
    read: str
    review: str
    action: str
    approved: str
    rejected: str


def renewal_route(plan):
    """Resolve local IDs in a checked package, keeping owner operations and sources fixed."""
    registry, office_alias, trigger = _renewal.get()
    providers = {registry: "breg.licensing", office_alias: "casework.licensing"}
    if ({name: c["provider"] for name, c in plan["contracts"].items()} != providers
            or set(plan["processes"]) != {trigger}):
        raise ValueError("Renewal requires the operator's two licensing providers and filing hook")
    process = plan["processes"][trigger]
    grant = process["definition"].get("asService", {})
    if grant.get("role") != office.WORKER or sorted(grant.get("products", [])) != sorted(providers):
        raise ValueError("Renewal requires the licensing worker for both providers")
    steps, routes = process["steps"], process["routes"]

    def call(kind, ref, settings, **inputs):
        matches = [s for s in steps.values() if s["reference"] == ref]
        if (len(matches) != 1 or matches[0]["kind"] != kind or matches[0]["settings"] != settings
                or matches[0]["inputs"] != {key: {"from": source} for key, source in inputs.items()}):
            raise ValueError(f"Expected one {ref} with the registered settings and filing sources")
        return matches[0]["id"]

    def successor(step):
        edges = steps[step]["outgoing"]
        if len(edges) != 1 or "condition" in routes[edges[0]]:
            raise ValueError("Expected one direct route between renewal operations")
        return routes[edges[0]]["target"]

    event = call("event", registry + ".renewal_filed", dict(version="1"))
    lookup = call("service", registry + ".read", dict(projection="renewal"),
                  recordId=event + ".recordId", revision=event + ".revision")
    review = call("user", office_alias + ".review", dict(policy="licence_renewal", office="licensing", version="1"),
                  subject=lookup + ".subject", registrationNumber=lookup + ".registrationNumber",
                  currentExpiry=lookup + ".currentExpiry", newExpiry=lookup + ".proposedExpiry")
    action = call("service", registry + ".action", dict(action="renew_licence"),
                  licence=lookup + ".licence", subject=lookup + ".subject",
                  approval=review + ".receipt", newExpiry=lookup + ".proposedExpiry")
    split = successor(review)
    if (process["start"] != event or successor(event) != lookup or successor(lookup) != review
            or steps[review].get("initiator") != lookup + ".initiator" or steps[split]["kind"] != "split"):
        raise ValueError("Expected the filed revision, its original initiator and one review before routing")

    def branches(gateway, field, outcomes):
        targets = {}
        for edge in steps[gateway]["outgoing"]:
            if edge == steps[gateway].get("default"):
                continue
            route = routes[edge]
            condition = route.get("condition", {})
            code = condition.get("code")
            if condition.get("field") != review + "." + field or code not in outcomes or code in targets:
                raise ValueError("Renewal must route by the licensing decision " + field)
            targets[code] = route["target"]
        if default := steps[gateway].get("default"):
            for code in outcomes - targets.keys():
                targets[code] = routes[default]["target"]
        if targets.keys() != outcomes:
            raise ValueError("Missing licensing decision route")
        return targets

    targets = branches(split, "status", {"approved", "rejected", "cancelled", "superseded"})
    granting = targets.pop("approved")
    allowed = {event, lookup, review, split, action}
    if steps[granting]["kind"] == "split":
        # An author may also require the officer's positive outcome. An
        # inconsistent pair must terminate without visiting the write.
        allowed.add(granting)
        answers = branches(granting, "outcome", {"renew", "decline"})
        targets["inconsistent"] = answers["decline"]
        granting = answers["renew"]
    if granting != action:
        raise ValueError("The approved route must apply the renewal")
    approved = successor(action)
    ends = {approved, *targets.values()}
    if any(steps[name]["kind"] != "end" for name in ends) or set(steps) != allowed | ends:
        raise ValueError("Only approval may write and each renewal outcome must end directly")
    return RenewalRoute(lookup, review, action, approved, targets["rejected"])


def exercise(variant, host, service, committed_record, recovery=None, restart=None, *, different=False,
             ends=None, renewal=None, observe=None):
    approval = variant != "enquiry"
    bindings = policies(service.source, service.bin_dir)
    previous = {}
    if renewal:
        filer = read(service.source / "dev.yaml")["people"]["clerk"]["subject"]
        office.staff_queue(service, "licensing", "licensing-office", ["staff", "relief", filer])
    else:
        office.staff_office(service)
    policy = bindings["licence_renewal" if approval else "premises_inspection"]
    cases = list(register.CASES)
    if approval or different:
        cases.append(("D-410", "professional", "2029-01-31"))
    requests = set()
    for index, (number, category, proposed) in enumerate(cases):
        name = "North Workshop " + number
        company = business.company(service, number, name) if variant in SUPPORTED else None
        record = register.file_renewal(service, number, category, proposed, business=company)
        event, reference, revision = committed_record(service, host.hook["eventType"], index)
        assert revision == 2
        admission = host.admitted(reference)

        def pending():
            tasks = service.request("casework", "/v1/review-tasks?queue=licensing", "staff")[1]["items"]
            status = host.status(admission)
            assert status["state"] not in ("blocked", "failed", "completed"), status["reason"]
            return tasks

        tasks = wait_for(pending, 75)
        assert len(tasks) == (2 if variant == "renewal-files" else 1)
        assert len({task["requestId"] for task in tasks}) == 1
        task = tasks[0]
        assert all(t["subject"] == task["subject"] for t in tasks)
        assert task["subject"]["id"] == record and task["subject"]["version"] == "2"
        assert task["requestId"] not in requests
        requests.add(task["requestId"])
        service.request("casework", "/v1/review-requests/" + task["requestId"] + "/result",
                        office.WORKER, expected=(202,))
        if renewal:
            # Both members are on the same active roster. Only the filing
            # initiator must be excluded from claiming this specific task.
            _, refusal, _ = service.request(
                "casework", "/v1/review-tasks/" + task["taskId"] + "/claim", "clerk", method="POST",
                key="own-filing-" + task["taskId"], revision=task["revision"], expected=(403,))
            assert refusal["code"] == "review.initiator-excluded"
            print("Casework excluded the filing initiator from self-review.", flush=True)
            # The reader is authorized for the current version only. Observe
            # the filing while the review is open, before anyone may decide.
            submission = service.request(
                "breg", "/v1/records/licences/" + record + "?accessProfile=licensing_read",
                "read-worker")[1]["data"]
            filed = register.inspect_licence(service, record)
            assert filed["recordId"] == record and int(filed["revisionId"]) == revision
            fields = filed["domainData"]
            assert fields["status"] == "filed" and fields["currentExpiry"] == register.CURRENT
            assert fields["proposedExpiry"] == proposed
            assert not fields.get("approvalRequestId") and not fields.get("approvalResultId")
        display = dict(registrationNumber=number)
        if company:
            display["businessName"] = name
            if index == 0:
                business.company(service, number, "Updated Workshop", company)
        expected = ends["answered"] if ends else "done"
        signers = ("staff",)
        repeated = variant == "renewal-visits"
        findings = repeated or variant == "renewal-findings"
        if repeated:
            preliminary = dict(display, currentExpiry=register.CURRENT, newExpiry=proposed)
            first = office.decide(service, bindings["technical_clearance"], preliminary,
                                  dict(type="approve", outcome="renew"))
            assert first["requestId"] == task["requestId"]
            [task] = wait_for(pending, 75)
            assert task["subject"] == first["subject"] and task["requestId"] not in requests
            requests.add(task["requestId"])
        if findings:
            task = review_findings(service, bindings, display, task["subject"], pending, requests, index,
                                   repeated, restart)
            if task is None:
                host.completed(admission, "inspect_unable", reference)
                row = service.request("breg", "/v1/records/licences/" + record +
                                      "?accessProfile=licensing_inspector", "inspector")[1]["data"]
                assert int(row["revisionId"]) == 2 and row["domainData"]["status"] == "filed"
                assert not service.request("casework", "/v1/review-tasks?queue=licensing", "staff")[1]["items"]
                print("Owner proof missing finding", "requests=3" if repeated else "requests=2",
                      "writes=0", flush=True)
                continue
            if index == 0:
                signers = ("staff", "relief")
        if approval:
            display.update(currentExpiry=register.CURRENT, newExpiry=proposed)
            if variant == "renewal-class":
                display["class"] = "ordinary" if category == "retail" else "special"
            if index < (1 if findings else 2):
                if renewal:
                    expected = renewal.approved
                decision = dict(type="approve", outcome="renew")
            else:
                expected = renewal.rejected if renewal else "review_rejected"
                decision = dict(type="reject", outcome="decline",
                                reason="Staff note stays private", publicReason="Eligibility declined")
        elif different:
            import enquiry_variation
            decision = enquiry_variation.answer(index)
            if "result" not in decision:
                expected = "inspect_unable"
        elif index == 0:
            decision = dict(type="answer", outcome="inspected",
                            result=dict(inspectedOn="2027-01-10", finding="clear"))
        else:
            expected = ends["unable"] if ends else "inspect_unable"
            decision = dict(type="answer", outcome="no-visit")
        reports = ()
        if variant == "renewal-files" and decision["type"] == "approve":
            signers = ("staff", "relief")
            decision = dict(type="approve-form", outcome="renew", result={"newExpiry": proposed})
            reports = tuple(f"%PDF-1.7\n{number} schedule {i}\n".encode() for i in (1, 2))
        result = office.decide(service, policy, display, decision, people=signers, reports=reports)
        if reports:
            assert len({file["versionId"] for file in result["result"]["report"]}) == 2
            print("Two settled PDF versions reopened by producer", flush=True)
        assert task["requestId"] == result["requestId"]
        final = host.completed(admission, expected, reference)
        if different:
            assert ("result" in result) == (expected == "done")
            assert "Private site note" not in json.dumps(final)
            print("Optional result present", "comment" in result.get("result", {}), "outcome", result["outcome"])
        record_url = "/v1/records/licences/" + record + "?accessProfile=licensing_inspector"
        row = service.request("breg", record_url, "inspector")[1]
        assert row["data"]["recordId"] == record
        data = row["data"]["domainData"]
        if company:
            assert data["businessId"] == company
        updated = approval and variant != "decision" and decision["type"] in ("approve", "approve-form")
        assert int(row["data"]["revisionId"]) == (3 if updated else 2)
        assert data["registrationNumber"] == number and data["category"] == category
        assert data["currentExpiry"] == (proposed if updated else register.CURRENT)
        assert data["status"] == ("renewed" if updated else "filed")
        if updated:
            assert data["approvalRequestId"] == result["requestId"]
            assert data["approvalResultId"] == result["resultId"]
        if renewal:
            assert result["status"] == ("approved" if updated else "rejected")
            if not updated:
                assert not data.get("approvalRequestId") and not data.get("approvalResultId")
            observe(admission["run"], event, reference, host.hook["source"], record, proposed, result, submission)
            assert record not in previous
            previous[record] = (row["data"]["revisionId"], data)
        assert not service.request("casework", "/v1/review-tasks?queue=licensing", "staff")[1]["items"]
        if repeated:
            assert first["requestId"] != result["requestId"] and first["resultId"] != result["resultId"]
        count = 4 if repeated else 3 if findings else 1
        print("Owner proof", variant, result["outcome"], f"requests={count}",
              f"signatures={len(signers)}", f"writes={int(updated)}", flush=True)
    for record, expected_record in previous.items():
        actual = register.inspect_licence(service, record)
        assert (actual["revisionId"], actual["domainData"]) == expected_record
    if recovery:
        check_recovery(recovery, requests)
        print("Recovered", len(requests), "distinct owner receipts by original key", flush=True)


def invalid_installations(root, command, env, original):
    """Check that the operator cannot choose an unsafe review or write binding."""
    from copy import deepcopy

    def reject(config, label, test_env=None):
        path = root / "invalid.yaml"
        write(path, config)
        result = subprocess.run(command[:-1] + [path, "plan"], capture_output=True, timeout=60,
                                env=env if test_env is None else test_env, check=False)
        assert result.returncode == 1, label
        error = json.loads(result.stderr)
        assert list(error) == ["code"]
        assert error["code"] in ("flow.request.invalid", "flow.deployment.incompatible",
                                 "flow.access.denied"), (label, error["code"])
        print("Rejected", label, error["code"], flush=True)

    def grants(config, product):
        return config["providers"][product]["operations"]

    for field in ("newExpiry", "businessName"):
        config = deepcopy(original)
        apply = grants(config, "register")["action"]["variants"][0]["register"]["action"]
        assert field in apply["inputs"]
        apply["approval"]["contextInputs"].remove(field)
        reject(config, "unguarded-" + field)
    config = deepcopy(original)
    del grants(config, "register")["action"]
    reject(config, "absent-write-grant")
    config = deepcopy(original)
    review = grants(config, "offices")["review"]["variants"][0]["human"]
    review["policy"]["digest"] = "sha256:" + "4" * 64
    reject(config, "different-review")
    config = deepcopy(original)
    del grants(config, "register")["read"]["variants"][0]["register"]["read"]["filing"]["subjectField"]
    reject(config, "untrusted-initiator")
    config = deepcopy(original)
    grants(config, "offices")["review"]["variants"][0]["human"]["display"].pop("businessName")
    reject(config, "missing-display")
    reject(original, "register-token-at-office", {**env, "OFFICE_TOKEN": env["READ_TOKEN"]})

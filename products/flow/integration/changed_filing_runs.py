# SPDX-License-Identifier: Apache-2.0
"""Renew one licence whose filing is refused and then changed after its approval.

Run python3 changed_filing_runs.py --bin-dir DIR with FLOW_PG_BIN set. BReg
allows no expiry after LIMIT, and the clerk files a later one. BReg refuses the
approved renewal twice for the same unchanged filing. The clerk then corrects
the filing after its third approval. Flow sends nothing for that approval, asks
the office about the corrected filing and writes the renewal once.

With --arrow-back refused, the clerk corrects the filing when BReg confirms
the refusal. With --arrow-back changed, the clerk corrects it before Flow
tries to renew. Both drawings ask the same question twice in one run.
"""
import argparse
import json
import os
import secrets
import socket
import tempfile
from copy import deepcopy
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import psycopg

import delivery_loss
import delivery_runs
import hosted
import human_runs as office
import issuance_runs
import licensing
import occurrences
import projects
import register_runs as register
from projects import read, write
from receiver import wait_for

PROJECT = "renewal"
NUMBER = "R-701"
LIMIT, TOO_LATE, CORRECTED = "2028-12-31", "2029-01-31", "2028-01-31"
# What the register action of each round reports.
ROUNDS = ("refused", "refused", "conflict", "committed")
ARROW_BACK = {"refused": ("refused", "committed"), "changed": ("conflict", "committed")}
RENEWAL = {"projection": "renewal"}
LATEST = {"projection": "latest"}


def owners(root, binaries, origin, *, two_signers=False):
    """Add the limit and a correction by the clerk to the licensing register."""
    source = projects.project(root, PROJECT, origin, binaries)
    path = source / "breg/registry.yaml"
    model = read(path)
    if two_signers:
        policy_path = source / "casework/casework.yaml"
        office_model = read(policy_path)
        office_model["reviewPolicies"]["licence_renewal"]["stages"][0]["requiredApprovals"] = 2
        write(policy_path, office_model)
        policy = licensing.policies(source, binaries)["licence_renewal"]
        model["actions"]["renew_licence"]["commitGuards"]["approval"]["policy"]["digest"] = policy["digest"]
    licence = model["recordTypes"]["licence"]
    licence["fields"].append(register._field("latest-expiry", "date", api="latestExpiry"))
    licence["constraints"].append(dict(id="within-limit", type="compare", left="current-expiry",
                                       operator="less-than-or-equal", right="latest-expiry"))
    # Only the first filing starts a run. This run also follows the correction.
    [hook] = licence["hooks"]
    hook["when"]["before"] = dict(field="status", equals="active")
    actions = model["actions"]
    actions["create_licence"]["plan"]["effects"][0]["set"]["latest-expiry"] = dict(value=LIMIT)
    correct = deepcopy(actions["file_renewal"])
    correct["commitGuards"]["targets"][0]["when"]["equals"] = "filed"
    del correct["plan"]["effects"][0]["set"]["first-submitted-at"]
    actions["correct_filing"] = correct
    clerk = model["accessProfiles"]["licensing_clerk"]["permissions"]["actions"]
    clerk.append(register._grant("correct_filing", "licence"))
    write(path, model)
    return source


def mappings(root):
    """Read the current revision first, so that each round reads the filing as it is."""
    base = Path("mappings", PROJECT)
    registry = occurrences.versioned(base / "breg.json")
    [filing] = registry["operations"]["read"]
    latest = deepcopy(filing)
    contract = latest["contract"]
    contract.update(purpose="current-revision", settings=LATEST)
    revision = contract["inputs"].pop("revision")
    del contract["origins"]["revision"]
    contract["outputs"] = dict(status=contract["outputs"]["status"], licence=contract["outputs"]["licence"],
                               version=dict(revision, basis="confirmed"))
    latest["outputs"] = dict(registrationNumber="registrationNumber")
    del latest["proposed"]
    filing["contract"]["origins"] = {
        name: dict(group="latest", field=field, provider="breg.licensing", operation="read", settings=LATEST)
        for name, field in (("recordId", "licence"), ("revision", "version"))}
    registry["operations"]["read"].append(latest)

    [action] = registry["operations"]["action"]
    contract = action["contract"]
    contract["recovery"]["settlement"] = "by-key"
    contract["outputs"]["status"]["codes"] = ["committed", "conflict", "refused"]
    for name in ("licence", "revision"):
        contract["outputs"][name]["on"] = ["committed"]
    write(root / base / "breg.json", registry)

    reviews = occurrences.versioned(base / "casework.json")
    [review] = reviews["operations"]["review"]
    review["contract"]["recovery"].update(settlement="by-key", reconciliationIntervalSeconds=5)
    write(root / base / "casework.json", reviews)


def call(kind, step, ref, settings, **inputs):
    chosen = "".join(f' {name}="{value}"' for name, value in settings.items())
    fields = "".join(f'<flow:input name="{name}" from="{source}"/>' for name, source in inputs.items())
    return (f'<{kind} id="{step}"><extensionElements><flow:call ref="{ref}"{chosen}>{fields}'
            f'</flow:call></extensionElements></{kind}>')


def drawing(arrow_back=False):
    """Draw each round separately or draw a single round with an arrow back."""
    nodes, paths = [], []

    def path(source, target, condition=None):
        name = f"path{len(paths) + 1}"
        test = (f'<conditionExpression xsi:type="bpmn:tFormalExpression">{condition}</conditionExpression>'
                if condition else "")
        paths.append(f'<sequenceFlow id="{name}" sourceRef="{source}" targetRef="{target}">{test}</sequenceFlow>')
        return name

    def end(name):
        nodes.append(f'<endEvent id="{name}"/>')
        return name

    if arrow_back:
        path("start", "again")
        path("again", "latest")
        limit = path("again", end("not_saved"))
        nodes.append(f'<exclusiveGateway id="again" flow:maximumRounds="3" flow:exhausted="{limit}"/>')
        suffixes = ("",)
    else:
        path("start", "latest1")
        suffixes = range(1, len(ROUNDS) + 1)
    for number in suffixes:
        latest, filing, review, decided, renew, saved = (
            f"{name}{number}" for name in ("latest", "filing", "review", "decided", "renew", "saved"))
        nodes.append(call("serviceTask", latest, "register.read", LATEST, recordId="start.recordId"))
        nodes.append(call("serviceTask", filing, "register.read", RENEWAL,
                          recordId=latest + ".licence", revision=latest + ".version"))
        nodes.append(call("userTask", review, "offices.review",
                          dict(policy="licence_renewal", version="1", office="licensing"),
                          subject=filing + ".subject", registrationNumber=filing + ".registrationNumber",
                          currentExpiry=filing + ".currentExpiry", newExpiry=filing + ".proposedExpiry"))
        nodes.append(call("serviceTask", renew, "register.action", dict(action="renew_licence"),
                          licence=filing + ".licence", subject=filing + ".subject",
                          approval=review + ".receipt", newExpiry=filing + ".proposedExpiry"))
        path(latest, filing)
        path(filing, review)
        path(review, decided)
        path(decided, renew, f'{review}.status = "approved"')
        nodes.append(f'<exclusiveGateway id="{decided}" default="{path(decided, end(f"declined{number}"))}"/>')
        path(renew, saved)
        path(saved, end(f"renewed{number}"), f'{renew}.status = "committed"')
        following = "again"
        if not arrow_back:
            following = f"latest{number + 1}" if number < len(ROUNDS) else end("not_saved")
        nodes.append(f'<exclusiveGateway id="{saved}" default="{path(saved, following)}"/>')
    return ('<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
            'xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:flow="urn:registry:flow:1" '
            'targetNamespace="urn:example:renewal" expressionLanguage="urn:registry:flow:condition:1">'
            '<message id="submission" name="Filing"/><process id="renewal" isExecutable="true">'
            '<startEvent id="start"><extensionElements><flow:event ref="register.renewal_filed" version="1"/>'
            '</extensionElements><messageEventDefinition messageRef="submission"/></startEvent>'
            + "".join(nodes) + "".join(paths) + "</process></definitions>\n")


def example(arrow_back=None):
    """The rounds of the hosted run with test owners."""
    record, clerk = "00000000-0000-4000-8000-000000000022", "fixture:clerk"
    events, calls = [], []

    def step(name, operation, values, response, **expected):
        name = f"again[{number}]/{name}" if arrow_back else f"{name}{number}"
        events.append(dict(step=name, response=response))
        calls.append(dict(step=name, operation=operation, values=values, **expected))

    rounds = ARROW_BACK[arrow_back] if arrow_back else ROUNDS
    for number, outcome in enumerate(rounds, 1):
        revision, expiry = (3, CORRECTED) if number == len(rounds) else (2, TOO_LATE)
        subject, approval = f"fixture:filing-{revision}", f"fixture:approval-{number}"
        step("latest", "register.read", dict(recordId=record),
             dict(status="current", licence=record, version=revision, registrationNumber=NUMBER))
        step("filing", "register.read", dict(recordId=record, revision=revision),
             dict(status="current", licence=record, subject=subject, initiator=clerk, registrationNumber=NUMBER,
                  category="retail", currentExpiry=register.CURRENT, proposedExpiry=expiry))
        step("review", "offices.review",
             dict(subject=subject, registrationNumber=NUMBER, currentExpiry=register.CURRENT, newExpiry=expiry),
             dict(status="approved", outcome="renew", completedAt="2027-01-10T12:00:00Z", receipt=approval),
             policy="licence_renewal", initiator=clerk)
        saved = dict(licence=record, revision=revision + 1) if outcome == "committed" else {}
        step("renew", "register.action",
             dict(licence=record, subject=subject, approval=approval, newExpiry=expiry),
             dict(status=outcome, **saved))
    result = occurrences.versioned(Path("examples", PROJECT, "examples/success.json"))
    del result["responses"]
    result["events"] = events
    result["expect"].update(calls=calls, end="renewed" if arrow_back else f"renewed{len(ROUNDS)}")
    return result


def sources(root, arrow_back=None):
    base = Path("examples", PROJECT)
    mappings(root)
    write(root / base / "flow.yaml", occurrences.versioned(base / "flow.yaml"))
    write(root / base / "examples/rounds.json", example(arrow_back))
    (root / base / "processes").mkdir()
    (root / base / "processes/service.bpmn").write_text(drawing(bool(arrow_back)))
    return root / base


ROUTES = {
    ("GET", "/v1/registry"): "metadata",
    ("GET", "/v1/records/licences/[0-9a-f-]+"): "licence",
    ("POST", "/v1/actions/renew_licence/target-conditions"): "conditions",
    ("POST", "/v1/actions/renew_licence"): "renew",
}


class Witness(delivery_loss.Evidence):
    """Every request for a renewal that Flow makes to the register, with its answer."""
    def __init__(self):
        super().__init__()
        self.renewals = []
        self.approvals = []
        self.after_prevented = None

    def check_approvals(self, decisions):
        assert self.approvals == [(d["requestId"], d["resultId"]) for d in decisions]

    def drop_reply(self, tag, status, path, request, reply):
        if tag == "renew":
            body, answer = json.loads(request), json.loads(reply)
            [kind] = {"settleReceipt", "lookupReceipt"} & body.keys() or {"send"}
            self.renewals.append((kind, status, answer.get("code") or answer.get("settlement")))
            if kind == "send":
                fields = body["input"]
                self.approvals.append((fields["approvalRequestId"], fields["approvalResultId"]))
            if self.after_prevented and self.renewals == REFUSED:
                self.after_prevented()
        return False


# BReg refuses the renewal, and then confirms that it can no longer happen.
REFUSED = [("send", 422, "field.rule-failed"), ("settleReceipt", 200, "prevented")]


def variants(config):
    """Install the read of the current revision beside the read of the filing."""
    reads = config["providers"]["register"]["operations"]["read"]["variants"]
    [filing] = reads
    latest = deepcopy(filing)
    latest["settings"] = LATEST
    native = latest["register"]["read"]
    for name in ("filing", "revision", "proposed"):
        del native[name]
    native.update(version="version", fields=dict(registrationNumber="registrationNumber"))
    reads.append(latest)


def correct_filing(service, licence):
    def post(path, body, key=None):
        return service.request("breg", "/v1/actions/correct_filing" + path, "clerk", method="POST",
                               body=body, key=key)[1]

    terms = post("/target-conditions", dict(input=dict(licenceId=licence)))
    receipt = post("", dict(input=dict(licenceId=licence, proposedExpiry=CORRECTED),
                            preconditions=terms["preconditions"]), "correct-" + NUMBER)
    assert receipt["results"]["licence"] == dict(receipt["results"]["licence"], recordId=licence, revision=3)


class Journey:
    def __init__(self, host, service, policy, ledger, witness):
        self.host, self.service, self.policy = host, service, policy
        self.ledger, self.witness = ledger, witness
        self.requests = []

    def file(self):
        self.licence = register.file_renewal(self.service, NUMBER, "retail", TOO_LATE)
        _, self.reference, revision = hosted.committed_record(self.service, self.host.hook["eventType"], 0)
        assert revision == 2
        self.admission = self.host.admitted(self.reference)

    def asked(self, version, signers=1):
        """The office has a new question about this revision of the filing."""
        def pending():
            status = self.host.status(self.admission)
            assert status["state"] not in ("blocked", "failed", "completed"), (status["state"], status["reason"])
            return self.service.request("casework", "/v1/review-tasks?queue=licensing", "staff")[1]["items"]

        tasks = wait_for(pending, 90)
        assert len(tasks) == signers
        task = tasks[0]
        assert all(t["requestId"] == task["requestId"] and t["subject"] == task["subject"] for t in tasks)
        assert (task["subject"]["id"], task["subject"]["version"]) == (self.licence, version)
        assert task["requestId"] not in self.requests
        self.requests.append(task["requestId"])

    def approve(self, expiry, people=("staff",)):
        display = dict(registrationNumber=NUMBER, currentExpiry=register.CURRENT, newExpiry=expiry)
        result = office.decide(self.service, self.policy, display, dict(type="approve", outcome="renew"),
                               people=people, check_distinct=len(people) > 1)
        assert result["requestId"] == self.requests[-1]
        return result

    def renewals(self):
        """Each round as Flow recorded it, and the key that it used."""
        rows = self.ledger.execute(
            "SELECT request #>> '{call,step}', output->>'status', first_handed_at IS NOT NULL, "
            "request #>> '{protected,business,key}' FROM registry_flow.flow_effects "
            "WHERE run_id=%s AND request #> '{protected,business}' IS NOT NULL "
            "ORDER BY 1, (request #>> '{protected,occurrence,scope,0,pass}')::int",
            (self.admission["run"],)).fetchall()
        return [row[:3] for row in rows], [row[3] for row in rows]

    def held(self):
        """The rounds that still keep the change from being made again."""
        return [step for step, in self.ledger.execute(
            "SELECT e.request #>> '{call,step}' FROM registry_flow.flow_business_identities b "
            "JOIN registry_flow.flow_effects e USING (run_id, step) WHERE b.run_id=%s",
            (self.admission["run"],)).fetchall()]

    def unchanged(self, revision):
        row = register.inspect_licence(self.service, self.licence)
        assert int(row["revisionId"]) == revision
        assert (row["domainData"]["status"], row["domainData"]["currentExpiry"]) == ("filed", register.CURRENT)

    def written(self, result):
        row = register.inspect_licence(self.service, self.licence)
        data = row["domainData"]
        assert int(row["revisionId"]) == 4
        assert (data["status"], data["currentExpiry"]) == ("renewed", CORRECTED)
        assert (data["approvalRequestId"], data["approvalResultId"]) == (result["requestId"], result["resultId"])
        with hosted.register_observer(self.service) as registry:
            assert registry.execute(
                "SELECT r.target_record_revision "
                "FROM registry_internal.registry_immediate_action_results r "
                "JOIN registry_internal.registry_immediate_action_applications a USING(key_reference, action_id) "
                "WHERE r.action_id='renew_licence'").fetchall() == [(4,)]


def exercise_rounds(journey):
    host, witness = journey.host, journey.witness
    with hosted.serving(host.command, host.env, host.origin):
        journey.file()
        journey.asked("2")
        journey.approve(TOO_LATE)
        # The next question shows that the refusal of the round before is settled.
        journey.asked("2")
        assert witness.renewals == REFUSED, witness.renewals
        journey.unchanged(2)
        print("Refused by BReg. The office is asked again about the same filing.", flush=True)

        journey.approve(TOO_LATE)
        journey.asked("2")
        assert witness.renewals == REFUSED * 2, witness.renewals
        assert journey.held() == []
        steps, keys = journey.renewals()
        assert steps == [("renew1", "refused", True), ("renew2", "refused", True)]
        assert keys[0] and keys[0] == keys[1]
        journey.unchanged(2)
        print("The same unchanged filing reached BReg again under the same key.", flush=True)

    # Flow is stopped, so the correction comes after the approval and before the renewal.
    journey.approve(TOO_LATE)
    correct_filing(journey.service, journey.licence)
    with hosted.serving(host.command, host.env, host.origin):
        journey.asked("3")
        assert witness.renewals == REFUSED * 2, witness.renewals
        assert journey.held() == []
        journey.unchanged(3)
        print("Corrected after its approval. BReg got no request for the earlier filing.", flush=True)

        result = journey.approve(CORRECTED)
        assert host.output(host.completed(journey.admission, "renewed4", journey.reference)) == {}
        assert witness.renewals == [*REFUSED * 2, ("send", 200, None)], witness.renewals
        steps, keys = journey.renewals()
        assert steps == [(f"renew{number}", outcome, outcome != "conflict")
                         for number, outcome in enumerate(ROUNDS, 1)]
        assert keys[2] == keys[0] and keys[3] != keys[0]
        assert journey.held() == ["renew4"]
        journey.written(result)
        assert len(set(journey.requests)) == len(ROUNDS)
        hosted.check_delivery(journey.service)
    print("Four approvals, three requests to BReg, two refusals, one write.", flush=True)


def exercise_arrow_back(journey, scenario):
    host, witness = journey.host, journey.witness
    changed = scenario == "changed"
    first_officers = ("staff", "relief") if changed else ("staff",)
    second_officers = ("relief", "staff") if changed else ("relief",)
    with hosted.serving(host.command, host.env, host.origin):
        journey.file()
        journey.asked("2", len(first_officers))

    # Stop the host so the clerk can amend the filing before any attempted write.
    first = journey.approve(TOO_LATE, first_officers)
    if changed:
        correct_filing(journey.service, journey.licence)
    else:
        # Correct only once the register has prevented the first write, before
        # the relay lets Flow see the settlement and read the filing again.
        witness.after_prevented = lambda: correct_filing(journey.service, journey.licence)
    expected = [] if changed else [first]
    sent = [] if changed else REFUSED
    with hosted.serving(host.command, host.env, host.origin):
        journey.asked("3", len(second_officers))
        journey.unchanged(3)
        assert witness.renewals == sent
        witness.check_approvals(expected)
        assert journey.held() == []

        second = journey.approve(CORRECTED, second_officers)
        assert first["resultId"] != second["resultId"]
        assert host.output(host.completed(journey.admission, "renewed", journey.reference)) == {}
        assert witness.renewals == [*sent, ("send", 200, None)]
        witness.check_approvals([*expected, second])
        steps, keys = journey.renewals()
        assert steps == [("renew", outcome, outcome != "conflict") for outcome in ARROW_BACK[scenario]]
        assert keys[0] and keys[1] and keys[0] != keys[1]
        assert journey.held() == ["renew"]
        journey.written(second)
        hosted.check_delivery(journey.service)

    # BReg retains receipt IDs. Resolve their signers only in the disposable office.
    with hosted.owner_observer(journey.service, "casework") as db:
        rows = db.execute(
            "SELECT d.request_id::text,s.result_id::text,d.actor_subject FROM casework_review_decisions d "
            "JOIN casework_review_results s USING(request_id) WHERE d.decision='approve'").fetchall()
    assert sorted(rows) == sorted((decision["requestId"], decision["resultId"], person)
                                  for decision, signers in ((first, first_officers), (second, second_officers))
                                  for person in signers)
    print("Owner proof arrow back", scenario, "requests=2", f"signatures={len(rows)}", "writes=1", flush=True)


def exercise(root, binaries, postgres, arrow_back=None):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = "127.0.0.1:" + str(sock.getsockname()[1])
    origin = "http://" + address
    prepare = partial(owners, two_signers=arrow_back == "changed")
    with delivery_runs.owners(binaries, postgres, origin, prepare=prepare) as service:
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR") if k in os.environ}
        env.update(hosted.operator(), AUDIT_KEY=secrets.token_hex(32),
                   DATABASE=service.env["RSTACK_DEV_DATABASE_URL"],
                   CA=Path(service.env["RSTACK_DEV_DATABASE_CA"]).read_text())
        flow = binaries / "flow"
        authored = licensing.authored(root, sources(root, arrow_back), service, flow)
        digest = licensing.report(flow, "test", authored)["digest"]
        assert licensing.report(flow, "build", authored, "--output", root / "package")["digest"] == digest
        config, roles, hook = hosted.installation(PROJECT, service, authored, env, None)
        variants(config)
        witness = Witness()
        with delivery_loss.transport(service.origins["breg"], ROUTES, witness) as endpoint:
            config["providers"]["register"]["endpoint"] = endpoint
            host = issuance_runs.create_host(SimpleNamespace(flow_bin_dir=binaries), root, env,
                                             address, origin, hook, roles, digest)
            # Flow is stopped while the officer decides and the clerk corrects.
            runtime = read(root / "runtime.yaml")
            runtime["maximumDelaySeconds"] = 120
            write(root / "runtime.yaml", runtime)
            write(root / "installation.yaml", config)
            host.cli("migrate")
            plan = host.cli("plan")
            host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
            print("Activated", digest, plan["planDigest"], flush=True)
            office.staff_office(service)
            policy = licensing.policies(service.source, binaries)["licence_renewal"]
            with psycopg.connect(env["DATABASE"], sslmode="verify-full",
                                 sslrootcert=service.env["RSTACK_DEV_DATABASE_CA"], autocommit=True,
                                 options="-c default_transaction_read_only=on") as ledger:
                assert ledger.pgconn.ssl_in_use
                journey = Journey(host, service, policy, ledger, witness)
                if arrow_back:
                    exercise_arrow_back(journey, arrow_back)
                else:
                    exercise_rounds(journey)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run with assertions enabled")
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--arrow-back", choices=ARROW_BACK)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    args = parser.parse_args()
    if args.flow_bin_dir not in (None, args.bin_dir):
        parser.error("use the Flow programs of the same build")
    with tempfile.TemporaryDirectory(prefix="changed-filing-") as work:
        exercise(Path(work), args.bin_dir.resolve(), args.postgres_bin_dir.resolve(), args.arrow_back)
    print("Flow, BReg, Casework and TLS database teardown passed")

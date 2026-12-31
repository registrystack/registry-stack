# SPDX-License-Identifier: Apache-2.0
"""Change a reviewed child during a real Casework wait. Use disposable installations only."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from contextlib import ExitStack, contextmanager, redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import NamedTuple
from uuid import uuid4

import jwt
import psycopg
from cryptography.hazmat.primitives.asymmetric import ec

import grant_selection
import hosted
import human_runs as office
import issuance_runs
import licensing
import occurrences
import register_runs as register
import reuse_procedures
import upgrade
from admission import check_single_run
from licensing import report
from projects import read, write
from receiver import wait_for
from services import exchange, launch

FIXTURES = Path(__file__).with_name("procedure_upgrade")
DEADLINE = 172800
CHECKERS = ("flow", "bregctl", "caseworkctl")
BINARIES = CHECKERS + ("flow-host", "rstack", "breg", "casework")

# Reviewed supplier exports and complete callers. Both releases use interpreter v2.
SUPPLIER = {
    "1": "sha256:d8271f7c21c28b6637a47dd99f39354cad4b8d97153cb65806addc1a4c4a0534",
    "2": "sha256:39ef2e22e2b1ef988894f361ee60e01517b119b70fe1958ca0d1871ff7c0e1d8",
}
CALLER = {
    ("screen", "1"): "sha256:f49bed4d1ee0639e07d95aaefda3e38f9da4ce6e9172ce95253c095df3e2e92b",
    ("screen", "2"): "sha256:cfc9b08a297d2c429a938efb1d71f3304363bf3ab41e7aece45d1384063b3cdf",
    ("district_screen", "1"): "sha256:cb1eaf297059f8b21748512557e4a4dd8066ea15f9f088ca3430309639395040",
}


def digest(path):
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def sources(root):
    """Select the native read and timed decision. Do not copy any owner export."""
    project = occurrences.sources(root)
    path = root / "mappings/renewal/casework.json"
    mapping = read(path)
    [review] = mapping["operations"]["review"]
    review["contract"].update(enforcesExpiry=True, deadlineRequired=True,
                              permittedDeadlineSeconds=[DEADLINE])
    write(path, mapping)
    shutil.copyfile(FIXTURES / "flow.yaml", project / "flow.yaml")
    for fixture, name in (("assessment", "assessment"), ("renewal", "service")):
        shutil.copyfile(FIXTURES / (fixture + ".bpmn"), project / "processes" / (name + ".bpmn"))
    for name, end in (("success", "recorded"), ("declined", "not_approved")):
        path = project / "examples" / (name + ".json")
        example = read(path)
        example["events"][0]["step"] = example["expect"]["calls"][0]["step"] = "assess/read"
        example["events"][1]["step"] = "assess/review"
        example["expect"]["calls"][1].update(step="assess/review", deadlineSeconds=DEADLINE)
        example["expect"]["end"] = end
        write(path, example)
    other = read(project / "examples/success.json")
    other["events"][0]["response"]["category"] = "professional"
    other["expect"]["end"] = "referred"
    write(project / "examples/professional.json", other)
    return project


def revised(original, destination):
    """Change which approved cases require follow-up, keeping both return choices."""
    shutil.copytree(original, destination)
    path = destination / "processes/assessment.bpmn"
    text = path.read_text()
    for edge, before, after in (("shop", "routine", "follow_up"), ("practice", "follow_up", "routine")):
        start = f'id="{edge}" sourceRef="routing" targetRef="'
        assert text.count(start + before + '"') == 1
        text = text.replace(start + before + '"', start + after + '"')
    path.write_text(text)
    version_two(destination)


def version_two(project):
    path = project / "flow.yaml"
    manifest = read(path)
    assert manifest["project"]["version"] == "1"
    manifest["project"]["version"] = "2"
    write(path, manifest)
    for name, end in (("success", "referred"), ("professional", "recorded")):
        path = project / "examples" / (name + ".json")
        example = read(path)
        example["expect"]["end"] = end
        write(path, example)


def review(flow, project, previous=None):
    tested = report(flow, "test", project, "--trace")
    checks = tested["simulation"]
    assert checks["discovered"] == checks["run"] == checks["passed"] == 3
    assert not (checks["failed"] or checks["skipped"] or checks["liveCalls"])
    flags = ["--against", previous] if previous else []
    reviewed = report(flow, "review", project, *flags)["review"]
    assert reviewed["digest"] == tested["digest"]
    if previous:
        assert reviewed["baselineDigest"] == report(flow, "check", previous)["digest"]
        assert not reviewed["contracts"]
        [route] = reviewed["changes"].values()
        assert route["before"]["exits"]["shop"]["target"] == "routine"
        assert route["after"]["exits"]["shop"]["target"] == "follow_up"
        assert set(reviewed["expectations"]) == {"examples/success.json", "examples/professional.json"}
    print("Reviewed", project.name, tested["digest"], "examples=3 skipped=0", flush=True)
    return tested["digest"]


class Release(NamedTuple):
    project: Path
    alias: str
    supplier: str
    package: str


def export(flow, source, output, previous=None):
    review(flow, source, previous)
    pin = report(flow, "procedure", "export", source, "--output", output)["digest"]
    assert digest(output) == pin == SUPPLIER["2" if previous else "1"]
    print("Supplier", pin, flush=True)
    return pin


def caller(flow, root, source, supply, pin, *, previous=None, independent=False):
    """Import only the selected callable. A second adopter also observes a notice period."""
    root.mkdir()
    draft = root / "draft"
    if previous:
        shutil.copytree(previous.project, draft)
        version_two(draft)
        alias = previous.alias
    else:
        alias = "district_screen" if independent else "screen"
        shutil.copytree(source, draft, ignore=shutil.ignore_patterns("assessment.bpmn"))
        manifest = read(draft / "flow.yaml")
        del manifest["processes"]["assessment"]
        manifest["project"]["id"] = "district_renewal" if independent else "renewal"
        write(draft / "flow.yaml", manifest)
        graph = draft / "processes/service.bpmn"
        graph.write_text(graph.read_text().replace('calledElement="assessment"', f'calledElement="{alias}"'))
    project = root / "imported"
    imported = report(flow, "procedure", "import", draft, "--source", supply,
                      "--process", "assessment", "--alias", alias, "--output", project)
    assert imported["digest"] == report(flow, "check", project)["digest"]
    if independent:
        notice = root / "notice.flowpkg"
        report(flow, "procedure", "export", occurrences.FLOW / "examples/notice-period", "--output", notice)
        project = reuse_procedures.adopt(flow, project, root / "district", notice, "notice")
    chosen = read(project / "flow.yaml")["imports"][alias]
    assert chosen == dict(process="assessment", file=f"vendor/{alias}.flowpkg", digest=pin)
    assert (project / chosen["file"]).read_bytes() == supply.read_bytes()
    package = review(flow, project, previous.project if previous else None)
    assert package == CALLER[alias, "2" if previous else "1"]
    if previous:
        assert pin != previous.supplier and package != previous.package
        parent = "processes/service.bpmn"
        assert (project / parent).read_bytes() == (previous.project / parent).read_bytes()
    return Release(project, alias, pin, package)


def controls(flow, root, old, new):
    """Change only a fresh draft manifest. Leave both exported and installed files intact."""
    def refused(name, code, edit=None):
        path = root / name
        if edit is None:
            # Even with two valid suppliers nearby, a missing local pin is fatal.
            shutil.copytree(old.project, path, ignore=shutil.ignore_patterns("*.flowpkg"))
        else:
            shutil.copytree(new.project, path)
            manifest = read(path / "flow.yaml")
            edit(manifest)
            write(path / "flow.yaml", manifest)
        for command in (["check", path], ["build", path, "--output", root / (name + "-package")]):
            result = subprocess.run([flow, *command, "--format", "json"], capture_output=True, timeout=60, check=False)
            assert result.returncode == 1 and not result.stderr
            body = json.loads(result.stdout)
            assert not body["ok"] and body["status"] == "domain-refusal"
            assert [d["code"] for d in body["diagnostics"]] == [code]
        assert not (root / (name + "-package")).exists()
        print("Rejected", name, code, flush=True)

    def pin(value):
        return lambda doc: doc["imports"][new.alias].update(digest=value)

    changed = new.supplier[:-2] + f"{int(new.supplier[-2:], 16) ^ 1:02x}"
    refused("one-byte", "flow.import.digest", pin(changed))
    refused("previous-pin", "flow.import.digest", pin(old.supplier))
    refused("missing-vendor", "flow.import.package")
    refused("missing-office", "flow.call.grant",
            lambda m: m["processes"]["renewal"]["asService"]["products"].remove("offices"))
    for release in (old, new):
        assert report(flow, "check", release.project)["digest"] == release.package
        assert digest(release.project / f"vendor/{release.alias}.flowpkg") == release.supplier


def cancel_identity(env, runtime):
    """Provision one ephemeral, cancel-scoped operator like hosted.operator's reader."""
    key = ec.generate_private_key(ec.SECP256R1())
    public = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))
    public.update(kid="stop-key", use="sig", alg="ES256")
    jwks = json.loads(env["JWKS"])
    jwks["keys"].append(public)
    env["JWKS"] = json.dumps(jwks)
    runtime["clients"]["stopper"] = dict(role="flow-operator",
                                         scopes={"flow:inspect": "read-all", "flow:cancel": "cancel"})
    now = int(time.time())
    claims = dict(iss=hosted.ISSUER, aud="registry-flow", sub="stopper", client_id="stopper",
                  registry_actor_kind="service", scope="flow:inspect flow:cancel", iat=now, exp=now+900,
                  jti=str(uuid4()))
    return jwt.encode(claims, key, algorithm="ES256", headers={"typ": "at+jwt", "kid": "stop-key"})


def cancel(host, token, admission):
    path = admission["statusLink"] + "/commands"
    headers = {"Authorization": "Bearer " + token}
    revision = host.status(admission)["revision"]
    # The person thinks while Flow asks the office at least twice. A check
    # raises the revision when it begins and when it ends.
    wait_for(lambda: host.status(admission)["revision"] >= revision + 4, 90)
    body = dict(commandId=str(uuid4()), action="cancel", reasonCode="requested", expectedRevision=revision)
    reply = exchange(host.origin, path, headers, method="POST", body=body)[1]
    assert reply["reason"] == "withdrawal-pending" and reply["receipt"] is None
    assert exchange(host.origin, path, headers, method="POST", body=body)[1] == reply


def check_plan(plan, release, config):
    assert plan["interpreterVersion"] == "2.1.0" and plan["packageDigest"] == release.package
    assert plan["definitions"][release.alias] == release.supplier
    assert plan["eventTriggers"] == ["renewal"] and plan["operations"] == ["offices.review", "register.read"]
    steps = plan["processes"][release.alias]["steps"]
    assert set(steps) == {"read", "review"}
    for step, provider in (("read", "register"), ("review", "offices")):
        selected = steps[step]
        assert selected["operation"] == f"{provider}.{step}" and selected["serviceRole"] == office.WORKER
        assert selected["providerDigest"] == config["providers"][provider]["expectedDigest"]
    selected = steps["review"]
    assert selected["recovery"]["settlement"] == "by-key" and selected["deadlineSeconds"] == DEADLINE
    assert selected["enforcesExpiry"] and selected["permittedDeadlineSeconds"] == [DEADLINE]
    print("Reviewed package", release.package, "plan", plan["planDigest"],
          "binding", plan["bindingRevision"], flush=True)


class Installation(NamedTuple):
    root: Path
    host: hosted.Host
    owners: object
    release: Release
    plan: dict
    activation: str
    config: dict
    token: str


def install(args, root, stack, owners, release, *, stopping=False):
    root.mkdir()
    address, origin, env = issuance_runs.host_environment(args, root, stack)
    assert upgrade.build(args.bin_dir / "flow", release.project, root / "package", env) == release.package
    config, roles, hook = hosted.installation("renewal", owners, release.project, env, None)
    config["apiVersion"] = "id.registrystack.org/formats/flow/installation/v1alpha2"
    del config["providers"]["register"]["operations"]["action"], env["WRITE_TOKEN"]
    roles[office.WORKER]["accessProfiles"]["breg"].remove("licensing_write")
    write(root / "installation.yaml", config)
    host = issuance_runs.create_host(args, root, env, address, origin, hook, roles, release.package)
    runtime = read(root / "runtime.yaml")
    runtime["maximumDelaySeconds"] = 120  # Same stopped-host allowance as upgrade.py.
    token = cancel_identity(env, runtime) if stopping else ""
    write(root / "runtime.yaml", runtime)
    assert host.cli("migrate") == {"migrated": True}
    plan = host.cli("plan")
    assert not plan["inventory"]["open"] and plan["inventory"]["active"] is None
    assert plan["version"] == "1"
    check_plan(plan, release, config)
    if stopping:
        without = grant_selection.omit(host, config, "offices.review")
        catalogue = grant_selection.catalogue(host, without[-1])
        assert not catalogue["providers"]["offices"]["operations"]
        for phase in ("capabilities", "plan"):
            result = subprocess.run(without + [phase], env=env, capture_output=True, timeout=60, check=False)
            assert result.returncode == 1 and not result.stdout
            assert json.loads(result.stderr) == {"code": "flow.deployment.incompatible"}
        assert host.cli("plan") == plan
        print("Missing imported office operation refused by capabilities and plan", flush=True)
    activation = host.cli("apply", "--operator", "supervisor", "--approved-plan", plan["planDigest"])
    office.staff_office(owners)
    return Installation(root, host, owners, release, plan, activation["activation"], config, token)


def replace(args, old, release, admission):
    host, root = old.host, old.root
    assert upgrade.build(args.bin_dir / "flow", release.project, root / "next", host.env) == release.package
    prior = root / "runtime.yaml"
    runtime = read(prior)
    runtime["package"] = dict(root=str(root / "next"), expectedDigest=release.package)
    write(root / "runtime2.yaml", runtime)
    command = [root / "runtime2.yaml" if part == prior else part for part in host.command]
    new = hosted.Host(host.origin, command, host.env, host.hook)
    plan = new.cli("plan", "--prior", prior)
    check_plan(plan, release, old.config)
    assert plan["bindingRevision"] != old.plan["bindingRevision"]
    assert plan["planDigest"] != old.plan["planDigest"]
    stale = subprocess.run(new.command + ["apply", "--operator", "supervisor", "--approved-plan",
                                          old.plan["planDigest"], "--prior", prior],
                           env=new.env, capture_output=True, timeout=60, check=False)
    assert stale.returncode == 1 and json.loads(stale.stderr) == {"code": "flow.request.conflict"}
    print("Stale approval refused with prior present", flush=True)
    with redirect_stdout(None):  # Shared helper prints activation identifiers.
        assert upgrade.upgrade(host, new, prior, old.plan, old.activation, admission) == plan
    print("Both migrations preserved the open run. Apply and serve required the prior runtime.", flush=True)
    activation = new.cli("plan", "--prior", prior)["inventory"]["active"]
    return old._replace(host=new, release=release, plan=plan, activation=activation)


@contextmanager
def ledger(site):
    with psycopg.connect(site.host.env["DATABASE"], sslmode="verify-full",
                         sslrootcert=str(site.root / "ca.pem"), autocommit=True,
                         options="-c default_transaction_read_only=on") as db:
        assert db.pgconn.ssl_in_use and db.execute("SHOW transaction_read_only").fetchone() == ("on",)
        yield db


class Filing(NamedTuple):
    record: str
    number: str
    reference: str
    delivery: tuple
    admission: dict
    admitted_at: str
    task_id: str
    receipt: dict


def producer(owners, receipt, suffix, **options):
    path = "/v1/review-requests/" + receipt["accepted"]["requestId"]
    return owners.request("casework", path + suffix, office.WORKER, **options)[1]


def waiting(host, admission):
    status = host.status(admission)
    assert status["state"] in ("accepted", "running", "waiting"), status["reason"]
    # A worker clears the next check while it consults the owner. Wait for
    # the newly parked checkpoint before comparing both clocks.
    if (status["state"] == "waiting" and status["waitingFor"] == "office"
            and status["dueAt"] and status["checkExpectedAt"]):
        assert status["occurrences"]["byState"] == {"confirmed": 1, "accepted": 1}
        assert status["receipt"] is None
        return status
    return None


def check_deadlines(site, admission, status, receipt):
    # A v2 worker can wake for reconciliation long before the owner's deadline.
    due = datetime.fromisoformat(receipt["dueAt"])
    check = datetime.fromisoformat(status["checkExpectedAt"])
    assert datetime.fromisoformat(receipt["createdAt"]) <= check <= due
    assert datetime.fromisoformat(status["dueAt"]) in (check, due)
    if status["dueAt"] == status["checkExpectedAt"] and check < due:
        print("Operator dueAt matches next check, before the Casework deadline.", flush=True)
    [review] = [item for item in status["occurrences"]["details"].values() if item["state"] == "accepted"]
    assert review["step"] == "review" and review["nextAction"] == "await-office"
    # An accepted review stays open through the run's deadline.
    with ledger(site) as db:
        [(deadline,)] = db.execute(
            "SELECT deadline FROM registry_flow.flow_execution WHERE run_id=%s", (admission["run"],)
        ).fetchall()
    assert datetime.fromisoformat(review["cutoff"]) == deadline


def file(site, number, index=0):
    host, owners = site.host, site.owners
    record = register.file_renewal(owners, number, *register.CASES[0][1:])
    event, reference, revision = hosted.committed_record(owners, host.hook["eventType"], index)
    assert revision == 2 and not host.lookup(reference)
    delivery = wait_for(lambda: next((d for d in owners.events if json.loads(d[1])["data"]["recordId"] == record),
                                    None), 90)
    message = json.loads(delivery[1])
    assert message["subject"]["recordReference"] == reference and message["source"] == host.hook["source"]
    assert message["type"] == host.hook["eventType"] and message["id"] == event
    admission = upgrade.deliver(host, delivery)
    assert admission["version"] == site.plan["version"]
    status = wait_for(lambda: waiting(host, admission), 75)
    check_single_run(admission, status, host.lookup(reference))
    [task] = occurrences.tasks(owners)
    receipt = owners.request("casework", "/v1/review-requests/" + task["requestId"] + "/acceptance",
                             office.WORKER)[1]
    accepted = receipt["accepted"]
    assert accepted["subject"] == task["subject"] and accepted["requestId"] == task["requestId"]
    assert accepted["subject"]["id"] == record and accepted["subject"]["version"] == "2"
    assert accepted["policy"] == licensing.policies(owners.source, owners.bin_dir)["licence_renewal"]
    assert accepted["submissionDigest"]
    due = datetime.fromisoformat(receipt["dueAt"])
    assert due == datetime.fromisoformat(task["deadlineAt"])
    check_deadlines(site, admission, status, receipt)
    assert due - datetime.fromisoformat(receipt["createdAt"]) == timedelta(seconds=DEADLINE)
    producer(owners, receipt, "/result", expected=(202,))
    return Filing(record, number, reference, delivery, admission, status["admittedAt"], task["taskId"], receipt)


class Snapshot(NamedTuple):
    identifiers: tuple
    acceptance: dict
    run_deadline: int


def snapshot(site, filing, *, status=None, result=None):
    """Match original Flow and Casework evidence in memory, including the actual call frame."""
    run = filing.admission["run"]
    end = status["outcome"] if status else None
    release = site.release
    frame = dict(kind="call", site="assess", target=release.alias, digest=release.supplier)
    with ledger(site) as db:
        [(activation, package, binding, admission, execution, terminal)] = db.execute(
            "SELECT activation_id::text, package_digest, binding_revision, admission_receipt::text, "
            "x.state, terminal_receipt::text FROM registry_flow.flow_execution x "
            "JOIN registry_flow.flow_runs USING(run_id) JOIN registry_flow.flow_activations USING(activation_id) "
            "JOIN registry_flow.flow_packages USING(activation_id) WHERE x.run_id=%s", (run,)).fetchall()
        assert (activation, package, binding, admission) == (
            site.activation, release.package, site.plan["bindingRevision"], filing.admission["receipt"])
        [(key, request_digest, request, acceptance, phase, disposition, evidence)] = db.execute(
            "SELECT operation_key,request_digest,request,acceptance,phase,disposition,evidence "
            "FROM registry_flow.flow_effects WHERE run_id=%s AND kind='review' AND attempts=1", (run,)).fetchall()
        assert db.execute("SELECT kind,attempts FROM registry_flow.flow_effects WHERE run_id=%s "
                          "ORDER BY kind", (run,)).fetchall() == [("read", 1), ("review", 1)]
    assert request["bindingRevision"] == binding and request["operationKey"] == key
    assert request["deadlineSeconds"] == DEADLINE
    protected = request["protected"]
    assert protected["occurrence"] == dict(run=run, scope=[frame], step="review")
    assert protected["procedure"] == release.alias and protected["round"] == 1
    assert protected["process"] == "renewal" and protected["step"] == "review"
    assert request["operation"] == "offices.review" and request["serviceRole"] == office.WORKER
    assert acceptance["binding"]["receipt"] == filing.receipt
    assert datetime.fromisoformat(acceptance["dueAt"]) == datetime.fromisoformat(filing.receipt["dueAt"])
    recovery = datetime.fromisoformat(filing.receipt["recoveryDeadline"])
    assert datetime.fromisoformat(acceptance["availableUntil"]) == recovery
    assert execution["version"] == 2 and execution["root"] == "renewal"
    completed = list(execution["completed"].values())
    parent = {c["occurrence"]["step"]: c["output"] for c in completed if not c["occurrence"]["scope"]}
    child = [c["occurrence"]["step"] for c in completed if c["occurrence"]["scope"] == [frame]]
    stopped = end == "cancelled"
    assert execution["stopping"] is stopped
    if not end or stopped:
        assert not execution["progress"].get("end") and set(child) == {"begin", "read"}
        if "notice" in site.plan["definitions"]:
            notice = dict(kind="call", site="release_window", target="notice",
                          digest=site.plan["definitions"]["notice"])
            assert set(parent) == {"start", "release_window"}
            assert {c["occurrence"]["step"] for c in completed if c["occurrence"]["scope"] == [notice]} == {
                "begin", "notice", "elapsed"}
            assert len(completed) == 7
        else:
            assert set(parent) == {"start"} and len(completed) == 3
        if not end:
            assert not terminal and (phase, disposition) == ("accepted", None)
            assert execution["pending"][request["step"]]["occurrence"] == protected["occurrence"]
    else:
        returned = {"recorded": "routine", "referred": "follow_up"}[end]
        assert execution["progress"]["end"] == end
        assert parent["assess"] == {"outcome": returned}
        assert set(child) == {"begin", "read", "review", "decision", "routing", returned} and len(child) == 6
    with occurrences.owner_database(site.owners) as db:
        assert db.pgconn.ssl_in_use and db.execute("SHOW transaction_read_only").fetchone() == ("on",)
        [(request_id, task_id, work, reference, procedure, step, number, lifecycle, task_state)] = db.execute(
            "SELECT request_id::text,task_id::text,work_id::text,requester_reference,work_procedure,"
            "work_step,work_round,lifecycle,state FROM casework_review_requests "
            "JOIN casework_review_tasks USING(request_id) WHERE subject_id=%s", (filing.record,)).fetchall()
        assert request_id == filing.receipt["accepted"]["requestId"] and task_id == filing.task_id
        [(reserved, cutoff)] = db.execute(
            "SELECT created_at, recovery_deadline FROM casework_review_submission_reservations "
            "WHERE request_id=%s", (request_id,)).fetchall()
        assert cutoff == recovery and recovery - reserved == timedelta(days=90)
        if not end:
            assert (lifecycle, task_state) == ("reviewing", "open")
        assert (work, reference, procedure, step, number) == (protected["workId"], key, release.alias, "review", 1)
        if stopped:
            assert db.execute(
                "SELECT request_id::text,disposition FROM casework_review_submission_closures "
                "JOIN casework_review_work_keys USING(key_digest)").fetchall() == [(request_id, "cancelled")]
    if end:
        assert terminal == status["receipt"] and status["admittedAt"] == filing.admitted_at
        assert evidence["result"] == result
        assert evidence["request"]["expiresAfterSeconds"] == DEADLINE
        assert evidence["request"]["workId"] == work
        assert evidence["request"]["request"]["requesterReference"] == key
        assert (phase, disposition, lifecycle, task_state) == (
            ("closed", "closed", "cancelled", "closed") if stopped else
            ("confirmed", "committed", "approved", "decided"))
    return Snapshot((key, request_digest, work, task_id), acceptance, execution["deadline"])


def resume(current, original, filing, before):
    host, owners = current.host, current.owners
    assert upgrade.deliver(host, filing.delivery) == filing.admission
    state = wait_for(lambda: waiting(host, filing.admission), 60)
    check_single_run(filing.admission, state, host.lookup(filing.reference))
    assert state["admittedAt"] == filing.admitted_at
    check_deadlines(current, filing.admission, state, filing.receipt)
    [task] = occurrences.tasks(owners)
    assert task["taskId"] == filing.task_id and task["requestId"] == filing.receipt["accepted"]["requestId"]
    assert datetime.fromisoformat(task["deadlineAt"]) == datetime.fromisoformat(filing.receipt["dueAt"])
    assert producer(owners, filing.receipt, "/acceptance") == filing.receipt
    producer(owners, filing.receipt, "/result", expected=(202,))
    assert snapshot(original, filing) == before
    print("Original request, admission, binding, task, acceptance and deadlines preserved", flush=True)


def settle(current, original, filing, before, end):
    host, owners = current.host, current.owners
    stopped = end == "cancelled"
    if stopped:
        cancel(host, current.token, filing.admission)
    else:
        display = dict(registrationNumber=filing.number, currentExpiry=register.CURRENT,
                       newExpiry=register.CASES[0][2])
        decision = office.decide(owners, filing.receipt["accepted"]["policy"], display,
                                 dict(type="approve", outcome="renew"), seconds=DEADLINE)
        assert decision["requestId"] == filing.receipt["accepted"]["requestId"]
    with redirect_stdout(None):  # Shared helper prints the terminal receipt.
        final = host.completed(filing.admission, end, filing.reference,
                               terminal="cancelled" if stopped else "completed")
    assert final["receipt"] != filing.admission["receipt"] and host.output(final) == {}
    dispositions = {"committed": 1, "closed": 1} if stopped else {"committed": 2}
    assert final["occurrences"]["byDisposition"] == dispositions
    result = producer(owners, filing.receipt, "/result")
    assert all(result[k] == v for k, v in filing.receipt["accepted"].items())
    assert result["status"] == ("cancelled" if stopped else "approved")
    assert datetime.fromisoformat(result["completedAt"]) < datetime.fromisoformat(filing.receipt["dueAt"])
    if not stopped:
        assert result == decision
    assert snapshot(original, filing, status=final, result=result) == before
    return final, result


def stable(current, original, filing, before, outcome):
    """The earlier receipt must still resolve without another admission, even after restart."""
    host, owners = current.host, current.owners
    final, result = outcome
    assert upgrade.deliver(host, filing.delivery) == filing.admission
    status = host.status(filing.admission)
    check_single_run(filing.admission, status, host.lookup(filing.reference))
    for k in ("receipt", "state", "outcome", "version", "admittedAt"):
        assert status[k] == final[k]
    # An unloaded prior plan can no longer disclose local step names.
    expected = final["occurrences"]
    if current.activation != original.activation:
        details = {key: {k: v for k, v in item.items() if k != "step"}
                   for key, item in expected["details"].items()}
        expected = dict(expected, details=details)
    assert status["occurrences"] == expected
    assert producer(owners, filing.receipt, "/result") == result
    completed = dict(filing.receipt, availableUntil=result["availableUntil"])
    assert producer(owners, filing.receipt, "/acceptance") == completed
    assert snapshot(original, filing, status=status, result=result) == before
    row = register.inspect_licence(owners, filing.record)
    assert row["recordId"] == filing.record and int(row["revisionId"]) == 2
    assert row["domainData"]["status"] == "filed" and row["domainData"]["currentExpiry"] == register.CURRENT
    assert not occurrences.tasks(owners)
    print("Stable version", status["version"], result["status"], "->", status["outcome"], flush=True)


def counts(site, expected, *, cancelled=0):
    with ledger(site) as db:
        assert db.execute("SELECT count(*),count(DISTINCT admission_receipt),count(DISTINCT terminal_receipt) "
                          "FROM registry_flow.flow_runs").fetchone() == (expected,) * 3
        commands = db.execute("SELECT command FROM registry_flow.flow_commands").fetchall()
        assert commands == [("cancel",)] * cancelled
        assert db.execute("SELECT count(*) FROM registry_flow.flow_effects").fetchone() == (2 * expected,)
    with occurrences.owner_database(site.owners) as db:
        assert db.execute("SELECT (SELECT count(*) FROM casework_review_requests), "
                          "(SELECT count(*) FROM casework_review_tasks), "
                          "(SELECT count(*) FROM casework_review_work_keys), "
                          "(SELECT count(*) FROM casework_review_submission_closures)").fetchone() == (
                              expected, expected, expected, cancelled)
    hosted.check_delivery(site.owners)
    print(f"Admissions={expected} terminals={expected} requests={expected} tasks={expected} "
          f"closures={cancelled} renewal-writes=0", flush=True)


def exercise(args, scenario):
    """Run each case against a clean installation, even when another case fails."""
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    assert scenario in {"controls", "cancel", "upgrade"}
    with tempfile.TemporaryDirectory(prefix="flow-procedure-") as work, ExitStack() as stack:
        root = Path(work)
        flow = args.bin_dir / "flow"

        def services():
            return stack.enter_context(launch("renewal", args.bin_dir, args.postgres_bin_dir))

        # The offline controls use the documented native definitions and no server.
        owners = (SimpleNamespace(source=occurrences.FLOW / "owners/licensing", bin_dir=args.bin_dir)
                  if scenario == "controls" else services())
        source = licensing.authored(root, sources(root), owners, flow)
        supply = root / "original.flowpkg"
        pin = export(flow, source, supply)
        first = caller(flow, root / "first", source, supply, pin)

        def revision():
            changed = root / "changed"
            revised(source, changed)
            newer = root / "replacement.flowpkg"
            selected = export(flow, changed, newer, source)
            return caller(flow, root / "second", changed, newer, selected, previous=first)

        if scenario == "controls":
            controls(flow, root, first, revision())
            return

        old = install(args, root / "primary", stack, owners, first, stopping=scenario == "cancel")
        if scenario == "cancel":
            with upgrade.worker(old.host, old.plan):
                held = file(old, "C-104")
                before = snapshot(old, held)
                cancelled = settle(old, old, held, before, "cancelled")
            with upgrade.worker(old.host, old.plan):
                stable(old, old, held, before, cancelled)
                counts(old, 1, cancelled=1)
            return

        independent = caller(flow, root / "independent", source, supply, pin, independent=True)
        other = install(args, root / "district", stack, services(), independent)
        assert independent.package != first.package and independent.supplier == first.supplier
        assert other.plan["inventory"]["ledger"] != old.plan["inventory"]["ledger"]
        unchanged = other.host.cli("plan")
        with upgrade.worker(old.host, old.plan):
            pending = file(old, "R-104")
            previous = snapshot(old, pending)
            second = revision()
            resume(old, old, pending, previous)

        current = replace(args, old, second, pending.admission)
        with upgrade.worker(current.host, current.plan, "--prior", old.root / "runtime.yaml"):
            resume(current, old, pending, previous)
            approved = settle(current, old, pending, previous, "recorded")
        assert current.host.cli("plan")["inventory"]["open"] == []
        with upgrade.worker(current.host, current.plan):
            fresh = file(current, "R-105", index=1)
            assert pending.admission["run"] != fresh.admission["run"]
            assert pending.receipt["accepted"]["requestId"] != fresh.receipt["accepted"]["requestId"]
            now = snapshot(current, fresh)
            assert all(a != b for a, b in zip(previous.identifiers, now.identifiers, strict=True))
            referred = settle(current, current, fresh, now, "referred")
            stable(current, old, pending, previous, approved)
            stable(current, current, fresh, now, referred)
            counts(current, 2)

        assert other.host.cli("plan") == unchanged
        assert report(flow, "check", independent.project)["digest"] == independent.package
        with upgrade.worker(other.host, other.plan):
            district = file(other, "D-104")
            original = snapshot(other, district)
            result = settle(other, other, district, original, "recorded")
            stable(other, other, district, original, result)
            counts(other, 1)
        assert other.host.cli("plan") == unchanged
        print("Independent installation retained its first pin, binding and approval.", flush=True)


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"))
    parser.add_argument("--scenario", choices=("controls", "cancel", "upgrade"), required=True)
    args = parser.parse_args()
    if args.scenario != "controls" and not args.postgres_bin_dir:
        parser.error("Set FLOW_PG_BIN or supply --postgres-bin-dir for live tests")
    args.flow_bin_dir = args.bin_dir = args.bin_dir.resolve()
    return args


if __name__ == "__main__":
    os.umask(0o077)
    options = arguments()
    binaries = CHECKERS if options.scenario == "controls" else BINARIES
    before = {name: digest(options.bin_dir / name) for name in binaries}
    print(json.dumps(before, sort_keys=True), flush=True)
    exercise(options, options.scenario)
    assert before == {name: digest(options.bin_dir / name) for name in binaries}
    print(options.scenario, "passed, binaries unchanged", flush=True)

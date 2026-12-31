# SPDX-License-Identifier: Apache-2.0
"""Keep one renewal open across activation and restart alongside a revised procedure."""

import argparse
import json
import os
import subprocess
import tempfile
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from types import SimpleNamespace

import hosted
import human_runs as office
import issuance_runs
import licensing
import occurrences
import procedure_upgrade as procedures
import register_runs as register
import upgrade
from admission import check_single_run
from projects import read, write
from receiver import wait_for
from services import exchange, launch

ORIGINAL = occurrences.FLOW / "examples/renewal"
APPROVE = ("--operator", "supervisor", "--approved-plan")


def replacement(root):
    source = occurrences.sources(root, conditional=True)
    for path in (root / "mappings/renewal").glob("*.json"):
        mapping = read(path)
        mapping["version"] = "2"
        write(path, mapping)
    manifest = read(source / "flow.yaml")
    manifest["project"]["version"] = "2"
    write(source / "flow.yaml", manifest)
    # Distinguish the two continuations even when their owner decisions agree.
    graph = source / manifest["processes"]["renewal"]["file"]
    graph.write_text(graph.read_text().replace('"done"', '"renewed"'))
    example = source / "examples/success.json"
    success = read(example)
    success["expect"]["end"] = "renewed"
    write(example, success)
    return source


def release(args, root, source, owners, environment):
    address, origin, env = environment
    flow = args.flow_bin_dir / "flow"
    project = licensing.authored(root, source, owners, flow)
    checked = licensing.report(flow, "test", project)
    route = licensing.renewal_route(checked["plan"])
    package = upgrade.build(flow, project, root / "package", env)
    assert checked["digest"] == package
    config, roles, hook = hosted.installation("renewal", owners, project, env)
    if source == ORIGINAL:
        # Both sets of approved exports must remain available to the same worker.
        for provider in config["providers"].values():
            key = provider["contractRef"].removeprefix("secret:env/")
            env["ORIGINAL_" + key] = env.pop(key)
            provider["contractRef"] = "secret:env/ORIGINAL_" + key
    write(root / "installation.yaml", config)
    host = issuance_runs.create_host(args, root, env, address, origin, hook, roles, package)
    runtime = read(root / "runtime.yaml")
    runtime["maximumDelaySeconds"] = 120
    write(root / "runtime.yaml", runtime)
    return SimpleNamespace(host=host, root=root, config=config, route=route, package=package)


def activate(site, plan, host, version, *options):
    hosted.check_renewal_plan(plan, site.config, site.package, licensing.RenewalBindings(), site.route)
    assert plan["version"] == version and plan["interpreterVersion"] == "2.1.0"
    assert not plan["inventory"]["incompatible"] and not plan.get("openRunConflict")
    site.plan = plan
    site.activation = host.cli("apply", *APPROVE, plan["planDigest"], *options)["activation"]
    print("Activated", version, site.package, plan["bindingRevision"], flush=True)


def handoff(old, new, first):
    host = new.host
    inventory = old.host.cli("plan")["inventory"]
    assert inventory["active"] == old.activation and inventory["open"] == [first.admission["run"]]
    assert host.cli("migrate") == {"migrated": True}
    omitted = host.cli("plan")
    assert omitted["inventory"] == dict(inventory, incompatible=inventory["open"])
    assert omitted["openRunConflict"] == "prior-installation-mismatch"
    upgrade.refuse(host, "apply", "flow.request.conflict", *APPROVE, omitted["planDigest"])
    options = ["--prior", old.root / "runtime.yaml"]

    def paired(prior):
        return hosted.Host(host.origin, host.command + ["--prior-installation", prior / "installation.yaml"],
                           host.env, host.hook)

    def rejected(candidate, label):
        response = subprocess.run(candidate.command + ["plan", *options], env=candidate.env,
                                  capture_output=True, timeout=30, check=False)
        assert response.returncode == 1 and not response.stdout, (label, response.returncode)
        code = json.loads(response.stderr)["code"]
        print("Rejected", label, code, flush=True)
        assert code == "flow.access.denied"

    joined = paired(old.root)
    rejected(host, "missing prior installation")
    plan = joined.cli("plan", *options)
    rejected(paired(new.root), "wrong prior installation")
    service = read(new.root / "service.yaml")
    service["roles"][office.WORKER]["accessProfiles"]["breg"].remove("licensing_write")
    write(new.root / "limited.yaml", service)
    runtime = read(new.root / "runtime.yaml")
    runtime["service"] = str(new.root / "limited.yaml")
    write(new.root / "denied.yaml", runtime)
    denied = joined.command.copy()
    denied[denied.index("--runtime") + 1] = new.root / "denied.yaml"
    rejected(hosted.Host(host.origin, denied, host.env, host.hook), "withdrawn current permission")
    assert joined.cli("plan", *options) == plan
    assert plan["inventory"] == inventory
    assert plan["priorBindingRevisions"] == [old.plan["bindingRevision"]]
    assert plan["bindingRevision"] != old.plan["bindingRevision"]
    # The native owners stay in place while their exported Flow contracts change.
    for alias, previous in old.config["providers"].items():
        current = new.config["providers"][alias]
        assert previous["provider"] == current["provider"]
        assert previous["expectedDigest"] != current["expectedDigest"]
        for provider, version in ((previous, "1"), (current, "2")):
            contract = json.loads(host.env[provider["contractRef"].removeprefix("secret:env/")])
            assert contract["apiVersion"].endswith("/provider/v1alpha2")
            assert contract["version"] == version
    activate(new, plan, joined, "2", *options)
    assert new.activation != old.activation
    upgrade.refuse(host, "serve", "flow.deployment.incompatible")
    return joined, options


def waiting(host, filing):
    status = host.status(filing.admission)
    assert status["state"] in ("accepted", "running", "waiting") and not status["receipt"]
    if status["state"] == "waiting" and status["waitingFor"] == "office":
        check_single_run(filing.admission, status, host.lookup(filing.reference))
        return status
    return None


def file(owners, site, index):
    host = site.host
    number, category, proposed = register.CASES[index]
    record = register.file_renewal(owners, number, category, proposed)
    event, reference, revision = hosted.committed_record(owners, host.hook["eventType"], index)
    assert revision == 2 and not host.lookup(reference)
    delivery = wait_for(lambda: next((d for d in owners.events
                                     if json.loads(d[1])["data"]["recordId"] == record), None), 90)
    assert json.loads(delivery[1])["id"] == event
    admission = upgrade.deliver(host, delivery)
    assert admission["version"] == site.plan["version"]
    filing = SimpleNamespace(site=site, record=record, number=number, proposed=proposed, event=event,
                             reference=reference, admission=admission, delivery=delivery)
    exchange(host.origin, admission["statusLink"], expected=(401,))
    wait_for(lambda: waiting(host, filing), 75)
    [task] = [t for t in occurrences.tasks(owners) if t["subject"]["id"] == record]
    filing.task = task
    filing.receipt = owners.request("casework", "/v1/review-requests/" + task["requestId"] + "/acceptance",
                                    office.WORKER)[1]
    assert filing.receipt["accepted"]["subject"] == task["subject"]
    procedures.producer(owners, filing.receipt, "/result", expected=(202,))
    filing.source = owners.request("breg", "/v1/records/licences/" + record + "?accessProfile=licensing_read",
                                   "read-worker")[1]["data"]
    return filing


def snapshot(db, filing):
    """Prove both the durable interpreter selection and the original review identity."""
    run, site = filing.admission["run"], filing.site
    version = site.plan["interpreterVersion"]
    [pins] = db.execute(
        "SELECT activation_id::text, package_digest, binding_revision, admission_receipt::text, "
        "r.interpreter_version, i.orchestration_version, r.state, r.terminal_receipt FROM registry_flow.flow_runs r "
        "JOIN registry_flow.flow_activations USING(activation_id) JOIN registry_flow.flow_packages USING(activation_id) "
        "JOIN registry_flow_engine.instances i ON i.instance_id=r.run_id::text WHERE r.run_id=%s", (run,)).fetchall()
    assert pins == (site.activation, site.package, site.plan["bindingRevision"], filing.admission["receipt"],
                    version, version, "waiting", None)
    [(key, digest, request, acceptance)] = db.execute(
        "SELECT operation_key,request_digest,request,acceptance FROM registry_flow.flow_effects "
        "WHERE run_id=%s AND kind='review' AND phase='accepted' AND attempts=1", (run,)).fetchall()
    assert request["bindingRevision"] == pins[2] and request["operationKey"] == key
    assert acceptance["binding"]["receipt"] == filing.receipt
    return pins, key, digest, acceptance


def settle(owners, host, filing):
    # Select by the previously accepted task, never by position in a shared queue.
    task = filing.task
    path = "/v1/review-tasks/" + task["taskId"]
    claim = owners.request("casework", path + "/claim", "staff", method="POST",
                           key="claim-" + task["taskId"], revision=task["revision"])[1]
    context = owners.request("casework", path + "/context", "staff")[1]
    assert context["subject"] == task["subject"] and context["policy"] == filing.receipt["accepted"]["policy"]
    assert context["context"]["snapshot"] == dict(registrationNumber=filing.number,
                                                  currentExpiry=register.CURRENT, newExpiry=filing.proposed)
    owners.request("casework", path + "/decisions", "staff", method="POST", key="decide-" + task["taskId"],
                   revision=claim["revision"], body=dict(decision=dict(type="approve", outcome="renew")),
                   expected=(204,))
    result = procedures.producer(owners, filing.receipt, "/result")
    assert all(result[k] == v for k, v in filing.receipt["accepted"].items())
    assert result["status"] == "approved" and result["outcome"] == "renew"
    filing.result = result
    with redirect_stdout(None):  # Compare the terminal receipt in memory.
        filing.final = host.completed(filing.admission, filing.site.route.approved, filing.reference)
    assert filing.final["receipt"] != filing.admission["receipt"]
    print("Completed", filing.final["version"], filing.final["outcome"], flush=True)


def stable(owners, host, root, filing):
    assert upgrade.deliver(host, filing.delivery) == filing.admission
    status = host.status(filing.admission)
    check_single_run(filing.admission, status, host.lookup(filing.reference))
    for key in ("receipt", "state", "outcome", "version", "admittedAt"):
        assert status[key] == filing.final[key]
    assert procedures.producer(owners, filing.receipt, "/result") == filing.result
    row = register.inspect_licence(owners, filing.record)
    fields = row["domainData"]
    assert row["recordId"] == filing.record and int(row["revisionId"]) == 3
    assert fields["status"] == "renewed" and fields["currentExpiry"] == filing.proposed
    assert fields["approvalRequestId"] == filing.result["requestId"]
    assert fields["approvalResultId"] == filing.result["resultId"]
    db = dict(RSTACK_DEV_DATABASE_URL=host.env["DATABASE"], RSTACK_DEV_DATABASE_CA=str(root / "ca.pem"))
    hosted.observe_renewal(owners, db, licensing.RenewalBindings(), filing.site.route, filing.admission["run"],
                           filing.event, filing.reference, host.hook["source"], filing.record,
                           filing.proposed, filing.result, filing.source)


def exercise(args):
    with tempfile.TemporaryDirectory(prefix="flow-mixed-") as work, ExitStack() as stack:
        root = Path(work)
        environment = issuance_runs.host_environment(args, root, stack)
        owners = stack.enter_context(launch("renewal", args.bin_dir, args.postgres_bin_dir))
        office.staff_office(owners)
        old = release(args, root / "old", ORIGINAL, owners, environment)
        assert old.host.cli("migrate") == {"migrated": True}
        activate(old, old.host.cli("plan"), old.host, "1")
        db = stack.enter_context(procedures.ledger(SimpleNamespace(host=old.host, root=root)))
        with upgrade.worker(old.host, old.plan):
            first = file(owners, old, 0)
        original = snapshot(db, first)
        new = release(args, root / "new", replacement(root / "source"), owners, environment)
        joined, options = handoff(old, new, first)
        with upgrade.worker(joined, new.plan, *options):
            second = file(owners, new, 1)
            wait_for(lambda: waiting(new.host, first), 75)
        assert snapshot(db, first) == original
        current = snapshot(db, second)
        assert current[1] != original[1]
        assert new.host.cli("migrate") == {"migrated": True}
        inventory = joined.cli("plan", *options)["inventory"]
        assert not inventory["incompatible"] and inventory["active"] == new.activation
        assert set(inventory["open"]) == {first.admission["run"], second.admission["run"]}
        assert snapshot(db, first) == original and snapshot(db, second) == current
        print("Two open reviews on different procedure versions after migration", flush=True)
        with upgrade.worker(joined, new.plan, *options):
            for filing in (first, second):
                wait_for(lambda: waiting(new.host, filing), 75)
                assert procedures.producer(owners, filing.receipt, "/acceptance") == filing.receipt
                assert upgrade.deliver(new.host, filing.delivery) == filing.admission
            settle(owners, new.host, second)
            wait_for(lambda: waiting(new.host, first), 75)
            procedures.producer(owners, first.receipt, "/result", expected=(202,))
            settle(owners, new.host, first)
        assert not new.host.cli("plan")["inventory"]["open"]
        with upgrade.worker(new.host, new.plan):
            for filing in (first, second):
                stable(owners, new.host, root, filing)
        assert not occurrences.tasks(owners)
        assert db.execute("SELECT count(*), count(DISTINCT terminal_receipt) "
                          "FROM registry_flow.flow_runs").fetchone() == (2, 2)
        assert db.execute("SELECT count(*), count(DISTINCT operation_key) "
                          "FROM registry_flow.flow_effects").fetchone() == (6, 6)
        hosted.check_delivery(owners)


def main(args):
    if not __debug__:
        raise SystemExit("Assertions are required")
    args.flow_bin_dir = args.flow_bin_dir or args.bin_dir
    binaries = [(args.flow_bin_dir if name in ("flow", "flow-host") else args.bin_dir) / name
                for name in procedures.BINARIES]
    pins = {path.name: procedures.digest(path) for path in binaries}
    print("Binaries", json.dumps(pins, sort_keys=True), flush=True)
    exercise(args)
    assert pins == {path.name: procedures.digest(path) for path in binaries}
    print("Mixed upgrade passed with two stable receipts on unchanged binaries", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.getenv("FLOW_PG_BIN"))
    main(parser.parse_args())

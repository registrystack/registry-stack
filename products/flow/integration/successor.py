# SPDX-License-Identifier: Apache-2.0
"""Supersede an accepted, claimed Casework task via the published renewal process."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import tempfile

import psycopg

import hosted
import human_runs as office
import issuance_runs
import licensing
import register_runs as register
import reuse
import upgrade
from projects import PRODUCTS, write
from receiver import wait_for
from services import launch


def check_trace(trace, accepted, result):
    """The protected acceptance, owner result and installed route must agree."""
    for field in ("policy", "requestId", "subject", "submissionDigest"):
        assert result[field] == accepted[field]
    assert result["resultId"]
    phase, output, binding, observed = trace["review"]
    assert phase == trace["read"][0] == "confirmed"
    assert binding == accepted and observed == result
    if result["status"] == "superseded":
        assert not result.get("outcome") and not result.get("result")
        assert output == {"status": "superseded"}
        assert set(trace) == {"read", "review"}
    else:
        assert result["status"] == output["status"] == "approved"
        assert result["outcome"] == "renew" and output["receipt"] == result["resultId"]
        assert set(trace) == {"read", "review", "renew"}
        assert trace["renew"][:2] == ("confirmed", result["resultId"])


def trace(db, admission, event):
    """Inspect only the disposable Flow database using a read-only TLS session."""
    rows = db.execute(
        "SELECT step, phase, CASE WHEN step='review' THEN output "
        "WHEN step='renew' THEN request #> '{call,values,approval}' END, "
        "acceptance #> '{binding,receipt,accepted}', evidence->'result', "
        "request #>> '{protected,producer,eventId}' FROM registry_flow.flow_effects WHERE run_id=%s",
        (admission["run"],)).fetchall()
    assert all(row[-1] == event for row in rows)
    return {step: (phase, output, accepted, result)
            for step, phase, output, accepted, result, _ in rows}


def amend(service, record, corrected):
    path = "/v1/actions/amend_renewal"
    target = dict(licenceId=record)
    conditions = service.request("breg", path + "/target-conditions", "clerk", method="POST",
                                 body=dict(input=target))[1]
    change = dict(input=dict(**target, proposedExpiry=corrected), preconditions=conditions["preconditions"])
    receipt = service.request("breg", path, "clerk", method="POST", key="amend", body=change)[1]
    assert receipt["results"]["licence"]["revision"] == 3
    assert receipt == service.request("breg", path, "clerk", method="POST", key="amend",
                                      body={"lookupReceipt": change})[1]


def exercise(host, service, db, policy):
    office.staff_office(service)
    number, category, initial = register.CASES[0]
    corrected = "2030-07-29"
    record = register.file_renewal(service, number, category, initial)

    def producer(request, suffix, **options):
        return service.request("casework", "/v1/review-requests/" + request + suffix,
                               office.WORKER, **options)[1]

    def queue():
        return service.request("casework", "/v1/review-tasks?queue=licensing", "staff")[1]["items"]

    def accepted(admission, event, version):
        def ready():
            return [task for task in queue() if task["subject"]["version"] == version]

        [task] = wait_for(ready, 90)
        assert task["subject"]["id"] == record
        receipt = producer(task["requestId"], "/acceptance")["accepted"]
        assert receipt["subject"] == task["subject"] and receipt["policy"] == policy
        assert receipt["requestId"] == task["requestId"] and receipt["submissionDigest"]
        wait_for(lambda: trace(db, admission, event).get("review") == ("accepted", None, receipt, None), 90)
        producer(task["requestId"], "/result", expected=(202,))
        return task, receipt

    event, reference, revision = hosted.committed_record(service, host.hook["eventType"], 0)
    assert revision == 2
    older = host.admitted(reference)
    first, original = accepted(older, event, "2")
    task_path = "/v1/review-tasks/" + first["taskId"]
    service.request("casework", task_path + "/claim", "staff", method="POST",
                    key="claim-original", revision=first["revision"])
    context = service.request("casework", task_path + "/context", "staff")[1]
    display = dict(registrationNumber=number, currentExpiry=register.CURRENT, newExpiry=initial)
    assert context["context"]["snapshot"] == display and context["subject"] == original["subject"]
    assert context["policy"] == policy
    producer(original["requestId"], "/result", expected=(202,))
    print("Claimed accepted review for revision 2", original["requestId"], flush=True)

    amend(service, record, corrected)
    next_event, next_ref, revision = hosted.committed_record(service, host.hook["eventType"], 1)
    assert revision == 3 and next_event != event
    [current] = wait_for(lambda: [r for r in host.lookup(next_ref) if r["run"] != older["run"]], 90)
    second, successor = accepted(current, next_event, "3")
    assert all(original[key] != successor[key] for key in ("requestId", "subject", "submissionDigest"))
    assert first["taskId"] != second["taskId"] and [second] == queue()
    replaced = producer(original["requestId"], "/result")
    assert replaced["status"] == "superseded"
    closed = host.completed(older, "review_superseded", None)
    check_trace(trace(db, older, event), original, replaced)
    row = register.inspect_licence(service, record)
    data = row["domainData"]
    assert int(row["revisionId"]) == 3 and data["status"] == "filed"
    assert data["currentExpiry"] == register.CURRENT and data["proposedExpiry"] == corrected
    assert not data.get("approvalRequestId") and not data.get("approvalResultId")
    producer(successor["requestId"], "/result", expected=(202,))
    print("Superseded review", replaced["resultId"], "no approval or renewal", flush=True)

    result = office.decide(service, policy, dict(display, newExpiry=corrected),
                           dict(type="approve", outcome="renew"), people=("relief",))
    assert result["resultId"] != replaced["resultId"] and result["requestId"] == successor["requestId"]
    settled = host.completed(current, "done", None)
    assert closed["receipt"] != settled["receipt"] and not queue()
    assert producer(original["requestId"], "/result") == replaced
    assert producer(successor["requestId"], "/result") == result
    check_trace(trace(db, older, event), original, replaced)
    check_trace(trace(db, current, next_event), successor, result)
    row = register.inspect_licence(service, record)
    data = row["domainData"]
    assert int(row["revisionId"]) == 4 and data["status"] == "renewed"
    assert data["currentExpiry"] == corrected
    assert data["approvalRequestId"] == successor["requestId"] and data["approvalResultId"] == result["resultId"]
    hosted.check_delivery(service)
    views = [r for ref in {reference, next_ref} for r in host.lookup(ref)]
    assert len(views) == 2
    assert {v["run"]: v["receipt"] for v in views} == {v["run"]: v["receipt"] for v in (closed, settled)}
    print("Successor approval", result["requestId"], result["resultId"], "revision 4", flush=True)
    print("Owner proof successor requests=2 signatures=1 writes=1", flush=True)


def run(args):
    with tempfile.TemporaryDirectory(prefix="renewal-successor-") as private, ExitStack() as stack:
        root = Path(private)
        address, origin, env = issuance_runs.host_environment(args, root, stack)
        service = stack.enter_context(launch("amended-renewal", args.bin_dir, args.postgres_bin_dir,
                                             hook_origin=origin))
        flow = args.bin_dir / "flow"
        project = licensing.authored(root, PRODUCTS / "flow/examples/renewal", service, flow)
        package = upgrade.build(flow, project, root / "package", env)
        if args.expected_digest:
            assert args.expected_digest == package
        config, roles, hook = hosted.installation("renewal", service, project, env, None)
        host = issuance_runs.create_host(args, root, env, address, origin, hook, roles, package)
        write(root / "installation.yaml", config)
        host.cli("capabilities")
        host.cli("migrate")
        plan = host.cli("plan")
        assert plan["packageDigest"] == package
        assert plan["operations"] == ["offices.review", "register.action", "register.read"]
        host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
        print("Activated successor", package, plan["planDigest"], flush=True)
        print("Operations", json.dumps(plan["operations"]), flush=True)
        policy = licensing.policies(service.source, args.bin_dir)["licence_renewal"]
        stack.enter_context(hosted.serving(host.command, env, origin))
        db = stack.enter_context(psycopg.connect(env["DATABASE"], sslmode="verify-full",
                                 sslrootcert=str(root / "ca.pem"), autocommit=True,
                                 options="-c default_transaction_read_only=on"))
        assert db.pgconn.ssl_in_use
        exercise(host, service, db, policy)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--postgres-bin-dir", required=True, type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--expected-digest")
    args = parser.parse_args()
    args.bin_dir = args.flow_bin_dir = args.bin_dir.resolve()
    args.postgres_bin_dir = args.postgres_bin_dir.resolve()
    if args.manifest:
        pins = json.loads(args.manifest.read_text())
        assert set(pins) == set(reuse.EXECUTABLES)
        reuse.require_pins(args.bin_dir, pins)
    try:
        run(args)
    finally:
        if args.manifest:
            reuse.require_pins(args.bin_dir, pins)
            print("Checked all", len(pins), "installed binaries before and after the run", flush=True)

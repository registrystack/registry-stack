# SPDX-License-Identifier: Apache-2.0
"""Verify a native timed question, its separate business text and its owner clock."""

import argparse
import json
import os
import subprocess
import tempfile
from contextlib import ExitStack
from copy import deepcopy
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import psycopg

import enquiry_variation as enquiry
import hosted
import human_runs as office
import issuance_runs as issuance
import licensing
import register_runs as register
import reuse
from delivery import reject_leaks
from permit_expiry import check_expiry, check_receipt, shift
from projects import PRODUCTS, read, write
from receiver import wait_for
from rich_reviews import pending
from services import launch


LABEL = "Check premises for renewal"
DEADLINE = 172800
CASES = (*register.CASES, ("D-410", "professional", "2029-01-31"), ("S-201", "retail", "2028-01-31"))


def sources(root, origin, bins):
    owners = root / "owners"
    owners.mkdir(mode=0o700)
    licensing.project(owners, "enquiry", origin, bins)
    enquiry.policy(owners)
    path = owners / "casework/casework.yaml"
    model = read(path)
    display = model["reviewPolicies"]["premises_inspection"]["displaySchema"]
    display["properties"]["alias"] = office.REGISTRATION
    assert "alias" not in display["required"]
    write(path, model)

    project = enquiry.sources(root, PRODUCTS / "flow/examples/enquiry")
    path = root / "author/mappings/enquiry/casework.json"
    mapping = read(path)
    [rule] = mapping["operations"]["survey"]
    contract = rule["contract"]
    contract.update(enforcesExpiry=True, deadlineRequired=True, permittedDeadlineSeconds=[DEADLINE])
    contract["outputs"]["settled"] = dict(type="instant", basis="confirmed", on=["answered", "unable"])
    # The optional display input has a checked source but the process omits it.
    contract["origins"]["alternate"] = deepcopy(contract["origins"]["permitNumber"])
    rule["inputs"]["alternate"] = "alias"
    write(path, mapping)
    path = project / "processes/service.bpmn"
    timer = f"""
    <boundaryEvent id="due" attachedToRef="inspect">
      <timerEventDefinition><timeDuration>PT{DEADLINE}S</timeDuration></timerEventDefinition>
    </boundaryEvent>
    <endEvent id="inspect_expired"/>
    <sequenceFlow id="timed_out" sourceRef="due" targetRef="inspect_expired"/>"""
    path.write_text(path.read_text().replace("</userTask>", "</userTask>" + timer))
    for path in (project / "examples").glob("*.json"):
        example = read(path)
        example["responses"]["inspect"]["settled"] = "2027-01-10T12:00:00Z"
        example["expect"]["calls"][-1]["deadlineSeconds"] = DEADLINE
        write(path, example)
    return project


def configure(config):
    enquiry.configure(config)
    [variant] = config["providers"]["inspectors"]["operations"]["survey"]["variants"]
    human = variant["human"]
    human.update(label=LABEL, completedAt="settled")
    human["display"]["alias"] = "alternate"
    assert human["results"]["comment"] == "completedAt"
    bad = deepcopy(config)
    [variant] = bad["providers"]["inspectors"]["operations"]["survey"]["variants"]
    variant["human"]["completedAt"] = "completedAt"
    return human["policy"], bad


def instant(value):
    parsed = datetime.fromisoformat(value)
    assert parsed.utcoffset() == timedelta(0)
    return parsed


def projection(root, host, run, step, receipt, result):
    """Compare the durable Flow observation with the independent producer reply."""
    url = host.env["DATABASE"]
    assert urlsplit(url).hostname == "127.0.0.1"
    with psycopg.connect(url, sslmode="verify-full", sslrootcert=root / "ca.pem",
                         options="-c default_transaction_read_only=on") as db:
        assert db.pgconn.ssl_in_use
        [(accepted, evidence, output, subject)] = db.execute(
            "SELECT acceptance, evidence->'result', output, request#>>'{call,values,subject}' "
            "FROM registry_flow.flow_effects "
            "WHERE run_id=%s AND step=%s AND phase='confirmed'", (run, step)).fetchall()
    assert accepted["binding"]["receipt"] == receipt and evidence == result
    assert instant(accepted["createdAt"]) == instant(receipt["createdAt"])
    if "dueAt" in receipt:
        assert instant(accepted["dueAt"]) == instant(receipt["dueAt"])
    else:
        assert accepted["dueAt"] is None
    assert subject
    if "subject" in output:
        assert output["subject"] == subject
    return output


def drive(root, owners, host, policy, stamp):
    office.staff_office(owners)
    requests, results, terminals = set(), set(), set()
    for index, (number, category, expiry) in enumerate(CASES):
        record = register.file_renewal(owners, number, category, expiry)
        _, reference, revision = hosted.committed_record(owners, host.hook["eventType"], index)
        assert revision == 2
        admission = host.admitted(reference)

        def active():
            status = host.status(admission)
            assert status["state"] not in ("blocked", "failed", "completed"), status["reason"]
            return pending(owners, "staff")

        [task] = wait_for(active, 75)
        assert task["title"] == LABEL and task["requestId"] not in requests
        assert task["subject"]["id"] == record and task["subject"]["version"] == "2"
        requests.add(task["requestId"])
        path = "/v1/review-tasks/" + task["taskId"]
        request = "/v1/review-requests/" + task["requestId"]

        def producer(suffix, **options):
            return owners.request("casework", request + suffix, office.WORKER, **options)[1]

        receipt = producer("/acceptance")
        binding = {key: receipt[key] for key in ("accepted", "createdAt", "dueAt")}
        accepted = receipt["accepted"]
        assert accepted["policy"] == policy and accepted["requestId"] == task["requestId"]
        assert accepted["subject"] == task["subject"] and accepted["submissionDigest"]
        start, due = instant(receipt["createdAt"]), instant(receipt["dueAt"])
        assert due == instant(task["deadlineAt"]) == start + timedelta(seconds=DEADLINE)
        producer("/expire", method="POST", body=binding, expected=(202,))
        producer("/result", expected=(202,))
        state = wait_for(lambda: (s if (s := host.status(admission))["state"] == "waiting"
                                  and s["dueAt"] else None), 60)
        assert instant(state["dueAt"]) == due
        display = dict(registrationNumber=number)
        if index < 3:
            answer = enquiry.answer(index)
            result = office.decide(owners, policy, display, answer, seconds=DEADLINE)
            check_receipt(binding, result)
            assert result["status"] == "answered" and start <= instant(result["completedAt"]) < due
            end = "inspect_unable" if index == 2 else "done"
        else:
            held = owners.request("casework", path + "/claim", "staff", method="POST",
                                  key="hold", revision=task["revision"])[1]
            context = owners.request("casework", path + "/context", "staff")[1]
            assert context["context"]["snapshot"] == display
            # Only the disposable owner database advances. Flow must use the owner's expiry.
            shift(stamp, DEADLINE + 1)
            owners.request("casework", path + "/decisions", "staff", method="POST", key="late",
                           revision=held["revision"], body=dict(decision=enquiry.answer(0)), expected=(404,))
            result = producer("/result")
            check_expiry(binding, result)
            assert "result" not in result and instant(result["completedAt"]) >= due
            end = "inspect_expired"
        assert producer("/expire", method="POST", body=binding) == producer("/result") == result
        # Terminal retention starts at settlement, independently of admission recovery.
        assert producer("/acceptance") == dict(receipt, availableUntil=result["availableUntil"])
        final = host.completed(admission, end, reference)
        assert host.output(final) == {} and not pending(owners, "staff")
        observed = projection(root, host, final["run"], "inspect", receipt, result)
        if end == "inspect_expired":
            assert observed == {"status": "expired"}
        else:
            expected = dict(status="unable" if index == 2 else "answered", settled=result["completedAt"],
                            subject=observed["subject"])
            assert expected["subject"]
            if index < 2:
                expected.update(safetyStatus=result["result"]["finding"],
                                inspectedOn=result["result"]["inspectedOn"])
            if index == 0:
                expected["completedAt"] = result["result"]["comment"]
            assert observed == expected
        row = register.inspect_licence(owners, record)
        assert int(row["revisionId"]) == 2 and row["domainData"]["status"] == "filed"
        reject_leaks([admission, final, host.lookup(reference), row], "Private site note", "submissionDigest")
        results.add(result["resultId"])
        terminals.add(final["receipt"])
        print("Casework", end, task["requestId"], result["resultId"], receipt["createdAt"],
              receipt["dueAt"], result["completedAt"], "comment", "completedAt" in observed, flush=True)
        print("Owner proof timed question requests=1 signatures=0 writes=0", flush=True)
    assert len(requests) == len(results) == len(terminals) == len(CASES)


def exercise(args, *, variant="enquiry", source=sources, configure_install=configure, verify=drive):
    with tempfile.TemporaryDirectory(prefix="office-clock-") as scratch, ExitStack() as stack:
        root = Path(scratch)
        address, origin, env = issuance.host_environment(args, root, stack)
        inputs = source(root, origin, args.bin_dir)
        stamp = root / "owner-clock"
        clock = (args.expiry_clock, stamp) if args.expiry_clock else None
        owners = stack.enter_context(launch(variant, args.bin_dir, args.postgres_bin_dir,
                                            hook_origin=origin, candidate=root, test_clock=clock))
        flow = args.bin_dir / "flow"
        project = licensing.authored(root, inputs, owners, flow)
        package = root / "package"
        digest = licensing.report(flow, "test", project)["digest"]
        assert licensing.report(flow, "build", project, "--output", package)["digest"] == digest
        assert licensing.report(flow, "verify", package, "--digest", digest)["digest"] == digest
        print("Verified", variant, digest, flush=True)
        if args.expected_digest:
            assert args.expected_digest == digest
        config, roles, hook = hosted.installation(variant, owners, project, env, None)
        assert set(config["providers"]["register"]["operations"]) == {"read"}
        policy, invalid = configure_install(config)
        host = issuance.create_host(args, root, env, address, origin, hook, roles, digest)
        write(root / "installation.yaml", config)
        host.cli("capabilities")
        host.cli("migrate")
        plan = host.cli("plan")
        write(root / "invalid.yaml", invalid)
        refusal = subprocess.run(host.command[:-1] + [root / "invalid.yaml", "plan"],
                                 env=env, capture_output=True, timeout=60, check=False)
        assert refusal.returncode == 1
        assert json.loads(refusal.stderr) == {"code": "flow.deployment.incompatible"}
        print("Rejected settlement-binding flow.deployment.incompatible", flush=True)
        host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
        print("Activated", variant, digest, plan["planDigest"], flush=True)
        with hosted.serving(host.command, host.env, host.origin):
            verify(root, owners, host, policy, stamp)
            hosted.check_delivery(owners)


def main(**options):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, required=True)
    parser.add_argument("--expiry-clock", type=Path, required=not options)
    parser.add_argument("--pins", type=Path)
    parser.add_argument("--expected-digest")
    args = parser.parse_args()
    if not __debug__:
        parser.error("checks require Python assertions")
    os.umask(0o077)
    args.flow_bin_dir = args.bin_dir = args.bin_dir.resolve(strict=True)
    pins = reuse.manifest(args.bin_dir)
    if args.pins:
        assert pins == json.loads(args.pins.read_text())
    print("Before", json.dumps(pins, sort_keys=True), flush=True)
    try:
        exercise(args, **options)
    finally:
        after = reuse.manifest(args.bin_dir)
        print("After", json.dumps(after, sort_keys=True), flush=True)
        assert pins == after


if __name__ == "__main__":
    main()

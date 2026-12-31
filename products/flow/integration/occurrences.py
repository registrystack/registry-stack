# SPDX-License-Identifier: Apache-2.0
"""Drive v2 licensing through a decision and withdrawal after a lost acceptance."""

import argparse
import os
import signal
import subprocess
import tempfile
from contextlib import ExitStack
from datetime import datetime, timedelta
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit
from xml.dom.minidom import parse

import psycopg

import hosted
import human_runs as office
import issuance_runs
import licensing
import register_runs as register
from permit_loss import withdraw
from projects import read, write
from receiver import wait_for
from services import STACK, exchange, launch

FLOW = STACK / "products/flow"


def versioned(path):
    doc = read(FLOW / path)
    assert doc["apiVersion"].endswith("/v1alpha1")
    doc["apiVersion"] = doc["apiVersion"].replace("/v1alpha1", "/v1alpha2")
    doc.pop("capabilityVersion", None)
    return doc


def sources(root, *, conditional=False):
    """Select operations in native mappings. Never rewrite a provider export."""
    base = Path("examples/renewal")
    write(root / base / "flow.yaml", versioned(base / "flow.yaml"))
    for name in ("breg", "casework"):
        path = Path("mappings/renewal", name + ".json")
        mapping = versioned(path)
        if name == "breg":
            if conditional:
                [action] = mapping["operations"]["action"]
                action["contract"]["recovery"]["settlement"] = "by-key"
            else:
                del mapping["operations"]["action"]
        else:
            [review] = mapping["operations"]["review"]
            review["contract"]["recovery"].update(settlement="by-key", reconciliationIntervalSeconds=5)
        write(root / path, mapping)

    path = base / "processes/service.bpmn"
    graph = parse(str(FLOW / path))
    nodes = {n.getAttribute("id"): n for n in graph.getElementsByTagName("*")}
    if not conditional:
        for name in ("renew", "path8"):
            nodes[name].parentNode.removeChild(nodes[name])
        nodes["path7"].setAttribute("targetRef", "done")
    (root / path).parent.mkdir()
    (root / path).write_text(graph.documentElement.toxml() + "\n")

    for name in ("success", "declined"):
        path = base / "examples" / (name + ".json")
        example = versioned(path)
        replies = example.pop("responses")
        if not conditional:
            example["expect"]["calls"] = example["expect"]["calls"][:2]
        example["events"] = [dict(step=c["step"], response=replies[c["step"]])
                             for c in example["expect"]["calls"]]
        write(root / path, example)
    return root / base


def install(args, root, stack, *, conditional=False, prepare=None, loss=None):
    address, origin, env = issuance_runs.host_environment(args, root, stack)
    env.update(hosted.operator(recovery=True))
    owners = stack.enter_context(launch("renewal", args.bin_dir, args.postgres_bin_dir, hook_origin=origin))
    flow = args.bin_dir / "flow"
    project = licensing.authored(root, sources(root, conditional=conditional), owners, flow)
    if prepare:
        project = prepare(project)
    digest = licensing.report(flow, "test", project)["digest"]
    if args.expected_digest and digest != args.expected_digest:
        raise ValueError("unexpected occurrence package")
    package = root / "package"
    build = licensing.report(flow, "build", project, "--output", package)
    verified = licensing.report(flow, "verify", package, "--digest", digest)
    assert build["digest"] == verified["digest"] == digest

    config, roles, hook = hosted.installation("renewal", owners, project, env, None)
    if loss:
        import register_loss
        endpoint, *_ = stack.enter_context(register_loss.interrupt(owners, None, loss=loss))
        config["providers"]["register"]["endpoint"] = endpoint
    if not conditional:
        # The review-only exercise never grants an action.
        del config["providers"]["register"]["operations"]["action"], env["WRITE_TOKEN"]
        roles[office.WORKER]["accessProfiles"]["breg"].remove("licensing_write")
    write(root / "installation.yaml", config)
    host = issuance_runs.create_host(args, root, env, address, origin, hook, roles, digest)
    runtime = read(root / "runtime.yaml")
    runtime["clients"]["supervisor"]["scopes"]["flow:withdraw"] = "withdraw"
    write(root / "runtime.yaml", runtime)
    host.cli("migrate")
    plan = host.cli("plan")
    assert plan["packageDigest"] == digest and plan["interpreterVersion"] == "2.1.0"
    wanted = {"register.read", "offices.review"}
    if conditional:
        wanted.add("register.action")
    assert set(plan["operations"]) == wanted
    steps = plan["processes"]["renewal"]["steps"]
    assert steps["read"]["settings"] == {"projection": "renewal"}
    assert steps["review"]["recovery"]["settlement"] == "by-key"
    if conditional:
        assert steps["renew"]["recovery"]["settlement"] == "by-key"
    for name, alias in [("read", "register"), ("review", "offices")]:
        assert steps[name]["providerDigest"] == config["providers"][alias]["expectedDigest"]
        assert steps[name]["native"]["project"] == "licensing"
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    print("Activated v2", digest, plan["planDigest"], flush=True)
    return host, owners


class Filing(NamedTuple):
    record: str
    reference: str
    admission: dict
    accepted: dict


def file(host, owners, index):
    record = register.file_renewal(owners, *register.CASES[index])
    _, reference, revision = hosted.committed_record(owners, host.hook["eventType"], index)
    assert revision == 2
    return record, reference, host.admitted(reference)


def tasks(owners):
    return owners.request("casework", "/v1/review-tasks?queue=licensing", "staff")[1]["items"]


def pending(owners, record, policy, db):
    [task] = wait_for(lambda: tasks(owners), 75)
    assert task["subject"]["id"] == record and task["subject"]["version"] == "2"
    path = "/v1/review-requests/" + task["requestId"]
    receipt = owners.request("casework", path + "/acceptance", office.WORKER)[1]
    accepted = receipt["accepted"]
    assert (accepted["requestId"], accepted["subject"], accepted["policy"]) == (
        task["requestId"], task["subject"], policy)
    assert "dueAt" not in receipt
    # Casework reserves the submission before creating a task. Each clock
    # has its own origin, including when a previous round delays admission.
    [(reserved, deadline)] = db.execute(
        "SELECT created_at, recovery_deadline FROM casework_review_submission_reservations "
        "WHERE request_id=%s", (accepted["requestId"],)).fetchall()
    assert deadline == datetime.fromisoformat(receipt["recoveryDeadline"])
    assert deadline - reserved == timedelta(days=90)
    assert reserved <= datetime.fromisoformat(receipt["createdAt"]) < deadline
    owners.request("casework", path + "/result", office.WORKER, expected=(202,))
    return accepted


def check_run(host, owners, filing, *, stopped):
    record, reference, admission, accepted = filing
    if stopped:
        final = host.completed(admission, "withdrawn", reference, terminal="cancelled")
        assert final["occurrences"]["byDisposition"] == {"committed": 1, "closed": 1}
    else:
        final = host.completed(admission, "done", reference)
        assert final["occurrences"]["byDisposition"] == {"committed": 2}
    assert host.output(final) == {} and not tasks(owners)
    path = "/v1/review-requests/" + accepted["requestId"] + "/result"
    result = owners.request("casework", path, office.WORKER)[1]
    assert all(result[field] == accepted[field] for field in accepted)
    assert (result["status"], result.get("outcome")) == (
        ("cancelled", None) if stopped else ("approved", "renew"))
    assert (datetime.fromisoformat(result["availableUntil"]) -
            datetime.fromisoformat(result["completedAt"])) == timedelta(days=90)
    row = register.inspect_licence(owners, record)
    assert row["recordId"] == record and int(row["revisionId"]) == 2
    assert row["domainData"]["status"] == "filed" and row["domainData"]["currentExpiry"] == register.CURRENT
    print("Owner settlement", result["status"], "receipt and result retention=90 days", flush=True)


def owner_database(owners):
    state = Path(owners.env["RSTACK_DEV_STATE_DIR"]) / owners.run
    runtime = urlsplit((state / "casework-runtime-url").read_text())
    url = owners.env["RSTACK_DEV_DATABASE_URL"]
    admin = urlsplit(url)
    assert runtime.hostname == admin.hostname == "127.0.0.1" and runtime.port == admin.port
    assert owners.run in runtime.path and runtime.path.endswith("_casework")
    return psycopg.connect(url, dbname=runtime.path[1:], sslmode="verify-full",
                           sslrootcert=owners.env["RSTACK_DEV_DATABASE_CA"], autocommit=True,
                           options="-c default_transaction_read_only=on -c lock_timeout=1500 "
                                   "-c idle_in_transaction_session_timeout=95000")


def lose_acceptance(host, owners, db, policy):
    """Stop only this child once Casework is accepting the dispatched submission."""
    with subprocess.Popen(host.command + ["serve"], env=host.env, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as child:
        try:
            def ready():
                assert child.poll() is None
                try:
                    exchange(host.origin, "/v1/capabilities", expected=(401,))
                except OSError:
                    return False
                return True

            wait_for(ready, 60)
            # Gate just the v2 work-key insertion in this disposable database.
            # No owner data changes. Rollback also releases the lock on errors.
            with db.transaction():
                db.execute("LOCK TABLE casework_review_work_keys IN SHARE MODE")
                record, reference, admission = file(host, owners, 1)
                wait_for(lambda: db.execute(
                    "SELECT 1 FROM pg_locks WHERE relation='casework_review_work_keys'::regclass "
                    "AND mode='RowExclusiveLock' AND NOT granted "
                    "AND pg_backend_pid()=ANY(pg_blocking_pids(pid))").fetchone(), 60)
                child.send_signal(signal.SIGSTOP)
                _, status = os.waitpid(child.pid, os.WUNTRACED)
                assert os.WIFSTOPPED(status)
            # Commit and check a real task while the caller cannot read a reply.
            accepted = pending(owners, record, policy, db)
            return Filing(record, reference, admission, accepted)
        finally:
            child.kill()


def check_records(ledger, db, first, second):
    """Compare work IDs and original keys in memory without logging them."""
    assert db.execute("SELECT (SELECT count(*) FROM casework_review_requests), "
                      "(SELECT count(*) FROM casework_review_tasks), "
                      "(SELECT count(*) FROM casework_review_work_keys)").fetchone() == (2, 2, 2)
    assert db.execute(
        "SELECT request_id::text,disposition,work_digest IS NOT NULL FROM casework_review_submission_closures "
        "LEFT JOIN casework_review_work_keys USING(key_digest)").fetchall() == [
            (second.accepted["requestId"], "cancelled", True)]
    work_ids = set()
    for attempt, lifecycle, task in [(first, "approved", "decided"), (second, "cancelled", "closed")]:
        record, _, admission, accepted = attempt
        [(key, work)] = ledger.execute(
            "SELECT operation_key,(request #>> '{protected,workId}')::uuid FROM registry_flow.flow_effects "
            "WHERE run_id=%s AND kind='review' AND attempts=1", (admission["run"],)).fetchall()
        assert work.int and work not in work_ids
        work_ids.add(work)
        assert db.execute(
            "SELECT subject_id,requester_reference,work_id,work_procedure,work_step,work_round,lifecycle,state "
            "FROM casework_review_requests JOIN casework_review_tasks USING(request_id) "
            "WHERE request_id=%s", (accepted["requestId"],)).fetchall() == [
                (record, key, work, "renewal", "review", 1, lifecycle, task)]
    # The first close recovers the missed acceptance, the second observes
    # its immutable settlement. Neither request creates a task. Require one
    # owner disposition (above), and count each transport separately.
    actions = ledger.execute(
        "SELECT action FROM registry_flow.flow_audit_intents WHERE run_id=%s AND action IN "
        "('owner-attempt','owner-lookup','owner-close') AND detail->>'operation'='offices.review' "
        "ORDER BY recorded_at", (second.admission["run"],)).fetchall()
    assert actions == [("owner-attempt",), ("owner-close",), ("owner-close",)], actions
    print("One review send, two by-key close calls, one owner closure row.", flush=True)


def exercise_conditional(args, *, prepare=None):
    """Reuse the licensing controls with work IDs and a guarded Action."""
    if not __debug__:
        raise RuntimeError("tests require assertions")
    with tempfile.TemporaryDirectory(prefix="flow-conditional-") as private, ExitStack() as stack:
        host, owners = install(args, Path(private), stack, conditional=True, prepare=prepare)
        with hosted.serving(host.command, host.env, host.origin):
            licensing.exercise("renewal", host, owners, hosted.committed_record)
            hosted.check_delivery(owners)
    print("Two exact guarded renewals and one decline. Teardown passed.")


def exercise(args):
    if not __debug__:
        raise RuntimeError("tests require assertions")
    with tempfile.TemporaryDirectory(prefix="flow-occurrences-") as private, ExitStack() as stack:
        root = Path(private)
        host, owners = install(args, root, stack)
        policy = licensing.policies(owners.source, owners.bin_dir)["licence_renewal"]
        office.staff_office(owners)
        db = stack.enter_context(owner_database(owners))
        ledger = stack.enter_context(psycopg.connect(
            host.env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
            autocommit=True, options="-c default_transaction_read_only=on"))
        for conn in (ledger, db):
            assert conn.pgconn.ssl_in_use
            assert conn.execute("SHOW transaction_read_only").fetchone() == ("on",)
        with hosted.serving(host.command, host.env, host.origin):
            record, reference, admission = file(host, owners, 0)
            accepted = pending(owners, record, policy, db)
            first = Filing(record, reference, admission, accepted)
            wait_for(lambda: host.status(admission)["occurrences"]["byState"] ==
                     {"accepted": 1, "confirmed": 1}, 60)
            number, _, proposed = register.CASES[0]
            display = dict(registrationNumber=number, currentExpiry=register.CURRENT, newExpiry=proposed)
            decision = office.decide(owners, policy, display, dict(type="approve", outcome="renew"))
            assert decision["requestId"] == accepted["requestId"]
            check_run(host, owners, first, stopped=False)

        second = lose_acceptance(host, owners, db, policy)
        assert first.record != second.record and first.reference != second.reference
        assert first.admission["run"] != second.admission["run"]
        assert first.accepted["requestId"] != second.accepted["requestId"]
        assert ledger.execute(
            "SELECT phase,attempts,acceptance IS NULL FROM registry_flow.flow_effects "
            "WHERE run_id=%s AND kind='review'", (second.admission["run"],)).fetchall() == [("reserved", 1, True)]
        print("Casework accepted a distinct task. Flow stopped before recording acceptance.", flush=True)
        with hosted.serving(host.command, host.env, host.origin):
            # The worker is back and records the acceptance at any moment.
            reply = withdraw(host, second.admission, changing=True)
            assert reply["reason"] == "withdrawal-pending" and reply["receipt"] is None
            check_run(host, owners, second, stopped=True)
            check_records(ledger, db, first, second)
            hosted.check_delivery(owners)
    print("Two work IDs, two tasks, one approval, one by-key closure, zero renewal writes. Teardown passed.")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    parser.add_argument("--expected-digest")
    parser.add_argument("--conditional", action="store_true")
    args = parser.parse_args()
    args.flow_bin_dir = args.bin_dir
    (exercise_conditional if args.conditional else exercise)(args)

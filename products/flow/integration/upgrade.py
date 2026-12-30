# SPDX-License-Identifier: Apache-2.0
"""Upgrade a stopped Flow host with a live Casework request on disposable services.

Run python3 upgrade.py --previous-host /path/to/old/flow-host --bin-dir /path/to/build
with FLOW_PG_BIN set. The current build supplies the checker and all owners.
"""

import argparse
import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from admission import check_single_run
from hosted import Host, POLICY, TIMED, installation, operator, run, runtime
from permit_runs import check_issued, deadline, inspection, pending, review
from permits import DAY, VENUE, check_projection, counter_action, read_application
from projects import read, write
from receiver import wait_for
from reviews import staff_queue
from services import STACK, database, exchange, launch


def build(flow, project, package, env):
    report = run([flow, "build", project, "--output", package, "--format", "json"], env)
    assert report["ok"]
    digest = report["digest"]
    verified = run([flow, "verify", package, "--digest", digest, "--format", "json"], env)
    assert verified["ok"] and verified["digest"] == digest
    return digest


def replacement(root, project):
    # The same level-five application now ends before any review or issuance.
    newer = root / "replacement"
    shutil.copytree(project, newer)
    manifest = read(newer / "flow.yaml")
    manifest["project"]["version"] = "2"
    write(newer / "flow.yaml", manifest)
    path = newer / "decisions/fee_band.dmn"
    rules = path.read_text()
    assert rules.count("&gt;= 6") == rules.count("[3..5]") == 1
    path.write_text(rules.replace("&gt;= 6", "&gt;= 5").replace("[3..5]", "[3..4]"))
    return newer


@contextmanager
def worker(host, plan, *options):
    # A timeout, forced kill or non-zero shutdown must abort the upgrade.
    command = host.command + ["serve", *options]
    with subprocess.Popen(command, env=host.env, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        def ready():
            if process.poll() is not None:
                raise RuntimeError("Flow exited during startup")
            try:
                return exchange(host.origin, "/v1/capabilities", host.headers)[1]
            except OSError:
                return None

        try:
            live = wait_for(ready, 60)
            for field in ("version", "packageDigest", "bindingRevision"):
                assert live[field] == plan[field]
            yield
            assert process.poll() is None
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                stdout, _ = process.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
        assert process.returncode == 0 and json.loads(stdout) == {"stopped": True}
        print("Graceful shutdown confirmed for version", plan["version"], flush=True)


def deliver(host, delivery):
    path, body, signed = delivery
    headers = {k: signed[k] for k in ("Content-Type", "webhook-id", "webhook-timestamp", "webhook-signature")}
    return exchange(host.origin, path, headers, method="POST", body=body, expected=(202,))[1]


def file_application(service, host, version):
    form = dict(venue=VENUE, day=DAY)
    record = counter_action(service, "save_draft", form, "draft-" + version)["recordId"]
    submitted = counter_action(service, "submit_application", dict(form, applicationId=record, socialLevel=5),
                               "submit-" + version)
    assert submitted["revision"] == 2 and submitted["recordId"] == record
    delivery = wait_for(lambda: next((item for item in service.events
                                      if json.loads(item[1])["data"]["recordId"] == record), None), 90)
    event = json.loads(delivery[1])
    assert event["source"] == host.hook["source"] and event["type"] == host.hook["eventType"]
    check_projection(event["data"], record, 2, None)
    reference = event["subject"]["recordReference"]
    assert not host.lookup(reference)
    admission = deliver(host, delivery)
    assert admission["version"] == version
    check_single_run(admission, host.status(admission), host.lookup(reference))
    print("Signed admission", version, admission["run"], admission["receipt"], flush=True)
    return record, reference, admission, delivery


def waiting(host, admission):
    status = host.status(admission)
    assert status["state"] in ("running", "waiting") and not status["receipt"]
    if status["waitingFor"] == "office" and status["checkExpectedAt"] and status["dueAt"]:
        assert status["reason"] == "checking-review-outcome"
        return status
    return None


def refuse(host, operation, code, *options):
    result = subprocess.run(host.command + [operation, *options], env=host.env,
                            capture_output=True, timeout=30, check=False)
    assert result.returncode == 1 and not result.stdout
    # A refused host must not announce a successful startup before its error.
    assert len(result.stderr.splitlines()) == 1, (operation, "expected one refusal record")
    error = json.loads(result.stderr)
    assert error.pop("code") == code
    if code == "flow.deployment.open-runs":
        assert "--prior" in error.pop("suggestedAction")
    assert not error
    print("Without prior", operation, code, flush=True)


def upgrade(old, new, prior, original, activation, admission):
    # The previous worker has exited. The same ledger, admission and active
    # predecessor must survive both the migration and its immediate repetition.
    before = old.cli("plan")["inventory"]
    assert before["active"] == activation and before["open"] == [admission["run"]]
    assert before["ledger"] == original["inventory"]["ledger"] and not before["incompatible"]

    def migrate(attempt):
        assert new.cli("migrate") == {"migrated": True}
        omitted = new.cli("plan")
        assert omitted["inventory"] == dict(before, incompatible=before["open"])
        assert omitted["openRunConflict"] == "prior-installation-mismatch"
        print("Migration", attempt, "preserved the open run on", activation, flush=True)
        return omitted

    omitted = migrate(1)
    assert migrate(2) == omitted
    approve = ["--operator", "supervisor", "--approved-plan"]
    refuse(new, "apply", "flow.deployment.open-runs", *approve, omitted["planDigest"])
    plan = new.cli("plan", "--prior", prior)
    assert plan["inventory"] == before
    assert plan["priorBindingRevisions"] == [original["bindingRevision"]]
    assert not plan.get("openRunConflict") and plan["planDigest"] != omitted["planDigest"]
    changed = new.cli("apply", *approve, plan["planDigest"], "--prior", prior)
    assert changed["version"] == "2" and changed["activation"] != activation
    assert new.cli("plan", "--prior", prior)["inventory"] == dict(before, active=changed["activation"])
    refuse(new, "serve", "flow.deployment.incompatible")
    print("Replacement", changed["activation"], plan["packageDigest"], plan["bindingRevision"], flush=True)
    return plan


def exercise(old, new, prior, service):
    staff_queue(service, "permits", "permit-office", ["staff"])
    assert not inspection(service) and not pending(service)
    assert old.cli("migrate") == {"migrated": True}
    original = old.cli("plan")
    assert original["packageDigest"] == TIMED and original["version"] == "1"
    activation = old.cli("apply", "--operator", "supervisor",
                         "--approved-plan", original["planDigest"])["activation"]
    print("Original", activation, original["packageDigest"], original["bindingRevision"], flush=True)
    with worker(old, original):
        record, reference, admission, delivery = file_application(service, old, "1")
        [task] = wait_for(lambda: pending(service), 90)
        assert task["subject"]["id"] == record
        path = "/v1/review-requests/" + task["requestId"]

        def producer(suffix, **options):
            return service.request("casework", path + suffix, "permit-worker", **options)[1]

        receipt = producer("/acceptance")
        binding = deadline(receipt, task["requestId"], POLICY, task["subject"])
        state = wait_for(lambda: waiting(old, admission), 60)
        assert datetime.fromisoformat(state["dueAt"]) == datetime.fromisoformat(receipt["dueAt"])
        producer("/result", expected=(202,))
        assert not inspection(service)
        print("Pending Casework request and deadline", task["requestId"], receipt["dueAt"], flush=True)

    plan = upgrade(old, new, prior, original, activation, admission)
    with worker(new, plan, "--prior", prior):
        assert deliver(new, delivery) == admission and pending(service) == [task]
        assert producer("/acceptance") == receipt
        resumed = wait_for(lambda: waiting(new, admission), 60)
        for field in ("admittedAt", "dueAt", "version", "run"):
            assert resumed[field] == state[field]
        result = review(service, new, admission, record, "higher", None, POLICY, timed=True)
        for key in ("requestId", "subject", "policy", "submissionDigest"):
            assert result[key] == receipt["accepted"][key]
        final = new.completed(admission, "issued", reference)
        assert final["version"] == "1" and final["receipt"] != admission["receipt"]
        permit = new.output(final)["permit"]
        rows = inspection(service)
        assert len(rows) == 1 and read_application(service, record)["status"] == "issued"
        check_issued(rows, record, "higher", result, permit)
        assert deliver(new, delivery) == admission
        assert not pending(service)

    # No open work remains. Restart solely on the new installation and prove
    # the old admission still resolves while new work uses the new decision.
    assert new.cli("plan")["inventory"]["open"] == []
    with worker(new, plan):
        other, target, second, _ = file_application(service, new, "2")
        assert second["run"] != admission["run"] and other != record
        new.completed(second, "unlisted", target)
        assert read_application(service, other)["status"] == "submitted"
        assert deliver(new, delivery) == admission
        assert new.completed(admission, "issued", reference)["receipt"] == final["receipt"]
        assert new.output(final)["permit"] == permit and producer("/result") == result
        assert deadline(producer("/acceptance"), task["requestId"], POLICY, task["subject"]) == binding
        assert inspection(service) == rows and not pending(service)
        print("Original receipts and one permit survived restart. New filing followed version 2.", flush=True)


def hashes(args):
    files = {"previous-host": args.previous_host}
    files.update({name: args.flow_bin_dir / name for name in ("flow", "flow-host")})
    owners = ("breg", "bregctl", "casework", "caseworkctl", "rstack")
    files.update({name: args.bin_dir / name for name in owners})
    result = {}
    for name, path in files.items():
        with path.open("rb") as stream:
            result[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    assert result["previous-host"] != result["flow-host"]
    return result


def main(args):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    binaries = hashes(args)
    print("SHA-256", json.dumps(binaries, sort_keys=True), flush=True)
    with tempfile.TemporaryDirectory(prefix="flow-upgrade-") as directory:
        root = Path(directory)
        project = STACK / "products/flow/examples/permit-timed"
        flow = args.flow_bin_dir / "flow"
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR") if k in os.environ}
        assert build(flow, project, root / "package", env) == TIMED
        digest = build(flow, replacement(root, project), root / "next", env)
        assert digest != TIMED
        pg = root / "database"
        pg.mkdir(mode=0o700)
        with (database(pg, args.postgres_bin_dir) as db,
              launch("permits", args.bin_dir, args.postgres_bin_dir) as service):
            env.update(operator(), DATABASE=db["RSTACK_DEV_DATABASE_URL"], AUDIT_KEY=secrets.token_hex(32),
                       CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text())
            config, roles, hook = installation("permits", service, project, env, None, timed=True)
            write(root / "installation.yaml", config)
            write(root / "service.yaml", dict(
                apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                kind="RStackService", roles=roles))
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                address = "127.0.0.1:" + str(sock.getsockname()[1])
            settings = runtime(root, TIMED, address)
            settings["maximumDelaySeconds"] = 120  # Planned maintenance within the monitoring margin.
            prior = root / "runtime.yaml"
            write(prior, settings)
            settings["package"] = dict(root=str(root / "next"), expectedDigest=digest)
            write(root / "runtime2.yaml", settings)

            def host(binary, path):
                command = [binary, "--posture", "development", "--runtime", path,
                           "--installation", root / "installation.yaml"]
                return Host("http://" + address, command, env, hook)

            old = host(args.previous_host, prior)
            new = host(args.flow_bin_dir / "flow-host", root / "runtime2.yaml")
            exercise(old, new, prior, service)
    assert hashes(args) == binaries
    print("Stopped-host migration, replay, owner checks, unchanged binary hashes and teardown passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous-host", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, default=STACK / "target/debug")
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    arguments = parser.parse_args()
    arguments.flow_bin_dir = arguments.flow_bin_dir or arguments.bin_dir
    main(arguments)

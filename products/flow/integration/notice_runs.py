# SPDX-License-Identifier: Apache-2.0
"""Exercise delayed arrivals on the two installed notification connections."""

import argparse
from contextlib import closing, ExitStack
from copy import deepcopy
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import uuid

import hosted
import move
import upgrade
from projects import write
from receiver import PATH, receiver, wait_for
from services import exchange, launch


def history(directory):
    """Observe the test receiver's own records, as in hosted.notify_pair."""
    uri = (directory / "inbox.db").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("BEGIN")
        rows = db.execute("SELECT event, record, operation, acknowledgement FROM notifications").fetchall()
        attempts = db.execute("SELECT method, operation FROM attempts ORDER BY rowid").fetchall()
    return rows, attempts


def still_absent(directory):
    # The held first request has reached the receiver but not its commit.
    # Require more than one negative result so a single lookup cannot pass.
    rows, attempts = history(directory)
    assert not rows and all(method == "GET" for method, _ in attempts)
    return len(attempts) >= 2


def lost_receipt(directory):
    if (directory / "lose-next-response").exists():
        return None
    rows, attempts = history(directory)
    original, = rows
    key = original[2]
    assert attempts[0] == ("GET", key)
    assert attempts.count(("POST", key)) == 1
    assert uuid.UUID(original[3]).int
    return original


def check_recovery(host, directory, original, sends):
    """Observe only Flow attempts before asking the receiver for independent confirmation."""
    rows, attempts = history(directory)
    assert rows == [original]
    event, record, key, ack = original
    assert all(operation == key for _, operation in attempts)
    methods = [method for method, _ in attempts]
    assert methods.count("POST") == sends
    assert "GET" in methods[methods.index("POST") + 1:]
    name = directory.name.upper()
    headers = {"Authorization": "Bearer " + host.env[name + "_TOKEN"]}
    proof = exchange(host.env[name + "_ORIGIN"], PATH + "/" + key, headers)[1]
    assert proof == dict(eventRef=event, record=record, acknowledgement=ack)
    print("Receiver", directory.name, "committed rows", len(rows), "attempts", ",".join(methods),
          "original acknowledgement verified", flush=True)


def refuse_relocation(host, config, replacement, activation):
    """A different endpoint cannot take over an already reserved notification."""
    before = host.cli("plan")
    inventory = before["inventory"]
    run, = inventory["open"]
    assert inventory["active"] == activation and inventory["incompatible"] == []
    changed = deepcopy(config)
    changed["providers"]["library"]["endpoint"] = replacement
    path = host.command[-1].with_name("relocated.yaml")
    write(path, changed)
    command = [*host.command[:-1], path]
    plan = hosted.run([*command, "plan"], host.env)
    assert plan["packageDigest"] == before["packageDigest"]
    assert plan["bindingRevision"] != before["bindingRevision"]
    assert plan["inventory"] == dict(inventory, incompatible=[run])
    assert plan["openRunConflict"] == "prior-installation-mismatch"
    denied = subprocess.run([*command, "apply", "--operator", "supervisor",
                             "--approved-plan", plan["planDigest"]],
                            env=host.env, capture_output=True, timeout=60, check=False)
    assert denied.returncode == 1 and not denied.stdout
    error = json.loads(denied.stderr)
    assert error["code"] == "flow.deployment.open-runs"
    assert host.cli("plan")["planDigest"] == before["planDigest"]
    print("Rejected changed-library-endpoint", error["code"], flush=True)
    return run


def prepare(root, stack, project, binaries, postgres):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
    origin = "http://" + address
    # rstack dev creates separate owner databases on this disposable TLS cluster.
    service = stack.enter_context(launch("move", binaries, postgres, hook_origin=origin))
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR") if k in os.environ}
    env.update(hosted.operator(), DATABASE=service.env["RSTACK_DEV_DATABASE_URL"],
               CA=Path(service.env["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
    # SQLx timing warnings share stdout with the host's JSON shutdown receipt.
    # Preserve the engine's default filters and errors on these two log targets.
    env["RUST_LOG"] = ("warn,duroxide::orchestration=info,duroxide::activity=info,"
                       "sqlx::query=error,sqlx::pool::acquire=error")
    for alias in ("library", "transit"):
        directory = root / alias
        directory.mkdir(mode=0o700)
        token = secrets.token_hex(32)
        port = stack.enter_context(receiver(directory, token, 86400))
        env[alias.upper() + "_TOKEN"] = token
        env[alias.upper() + "_ORIGIN"] = f"http://127.0.0.1:{port}"
        (directory / "hold-next").touch()
        (directory / "lose-next-response").touch()

    digest = upgrade.build(binaries / "flow", project, root / "package", env)
    config, roles, hook = hosted.installation("move-pair", service, project, env, None)
    runtime = hosted.runtime(root, digest, address)
    # Allow for deliberate downtime between workers without forcing an overdue wake.
    runtime["maximumDelaySeconds"] = 120
    write(root / "runtime.yaml", runtime)
    write(root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                      kind="RStackService", roles=roles))
    write(root / "installation.yaml", config)
    command = [binaries / "flow-host", "--posture", "development", "--runtime",
               root / "runtime.yaml", "--installation", root / "installation.yaml"]
    host = hosted.Host(origin, command, env, hook)
    assert host.cli("migrate")["migrated"]
    plan = host.cli("plan")
    assert plan["packageDigest"] == digest
    assert plan["operations"] == ["library.advise", "transit.forward"]
    steps = plan["processes"]["notify"]["steps"]
    for step, protection, attempts in (("advise", "none", 1), ("forward", "business-key", 3)):
        policy = steps[step]["recovery"]
        assert policy["protection"] == protection and policy["maximumAttempts"] == attempts
    activation = host.cli("apply", "--operator", "supervisor", "--approved-plan", plan["planDigest"])
    print("\nActivated notify-pair", digest, plan["planDigest"], flush=True)
    print("Operations", json.dumps(plan["operations"]), flush=True)
    return service, host, config, plan, activation["activation"]


def exercise(project, binaries, postgres):
    if not __debug__:
        raise RuntimeError("The notification check requires assertions")
    with tempfile.TemporaryDirectory(prefix="notice-pair-") as work, ExitStack() as stack:
        root = Path(work)
        library, transit = root / "library", root / "transit"
        service, host, config, plan, activation = prepare(root, stack, project, binaries, postgres)
        try:
            with upgrade.worker(host, plan):
                record, _, _, _ = move.change(service)
                wait_for((library / "held").exists, 90)
                wait_for(lambda: still_absent(library), 45)
                assert history(transit) == ([], [])
        finally:
            # Commit the original LookupOnly request with the worker stopped.
            (library / "release").touch()
        advice = wait_for(lambda: lost_receipt(library))
        assert advice[1] == record

        alternate = root / "relocated"
        alternate.mkdir(mode=0o700)
        with receiver(alternate, host.env["LIBRARY_TOKEN"], 86400) as port:
            run = refuse_relocation(host, config, f"http://127.0.0.1:{port}", activation)
            assert history(alternate) == ([], [])

        with upgrade.worker(host, plan):
            status = host.cli("call", "--token-ref", "secret:env/OPERATOR", "status", run)
            assert status["run"] == run and not status.get("receipt")
            try:
                wait_for((transit / "held").exists, 90)
                # With UniqueEvent, an absent lookup allows a repeat. Its commit
                # wins but its reply is lost. Now let the first arrival finish.
                forwarding = wait_for(lambda: lost_receipt(transit), 45)
                assert forwarding[:2] == advice[:2]
                assert forwarding[2] != advice[2] and forwarding[3] != advice[3]
            finally:
                (transit / "release").touch()
            wait_for(lambda: history(transit)[1].count(("POST", forwarding[2])) >= 2)
            terminal = host.completed(status, "acknowledged", None)
            assert terminal["lastConfirmedStep"] == "forward"
            # Verify settlement through a fresh operator plan before requesting
            # shutdown, and compare the same inventory after the worker exits.
            settled = host.cli("plan")["inventory"]
            assert settled["active"] == activation and settled["open"] == []
            assert host.status(terminal)["receipt"] == terminal["receipt"]

        check_recovery(host, library, advice, 1)
        check_recovery(host, transit, forwarding, 2)
        assert host.cli("plan")["inventory"] == settled


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable test assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, required=True)
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[1] / "examples/notify-pair"
    exercise(project, args.bin_dir.resolve(), args.postgres_bin_dir.resolve())

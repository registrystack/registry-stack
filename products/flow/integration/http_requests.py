# SPDX-License-Identifier: Apache-2.0
"""Exercise project-authored requests through two disposable private HTTP origins.

Set FLOW_PG_BIN and FLOW_TEST_EXTERNAL_IP (an existing private IPv4 on this
machine). Run python3 -B http_requests.py --flow-bin-dir FLOW_BIN.
"""

import argparse
from contextlib import closing, contextmanager, ExitStack
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import shutil
from socketserver import TCPServer
import sqlite3
import subprocess
import sys
import tempfile
from threading import Thread
from urllib.parse import urlencode
import uuid

from delivery import digest
from direct_booking import DIGEST, observer
from projects import read, write
from python_service import interface
from receiver import unique_fields, wait_for
from services import exchange

SOURCE = Path(__file__).resolve().with_suffix("")
PROVIDER = "contracts/providers/http.public.json"


def private_ipv4(address):
    ip = interface(address)
    if ip.version != 4:
        raise ValueError("Select an existing private IPv4 on the disposable test machine")
    return str(ip)


def installation(name, address, enabled):
    # The operator grants a network and bounded methods, never a target URL.
    search = name == "search"
    limits = dict(enabled=enabled, authentication="none", destination="unrestricted",
                  network="private", transport="private-network-plaintext",
                  allowedPrivateCidrs=[private_ipv4(address) + "/32"],
                  effect="read" if search else "write", recipient="depot",
                  purpose="directory" if search else "dispatch",
                  methods=["SEARCH"] if search else ["SUBMIT", "PATCH"],
                  connectTimeoutMilliseconds=500, attemptTimeoutMilliseconds=2000,
                  maximumRequestBytes=1024, maximumResponseBytes=256, maximumRequestsPerMinute=60)
    variant = dict(settings=dict(request=name, version="1"), directHttp=limits)
    grant = dict(role="http-worker", profile="direct", attemptTimeoutMilliseconds=2000, variants=[variant])
    raw = (SOURCE / name / PROVIDER).read_bytes()
    if not search:
        operation, = json.loads(raw)["operations"]["request"]
        recovery = operation["recovery"]
        assert (recovery["method"], recovery["protection"], recovery["settlement"],
                recovery["maximumAttempts"]) == ("reconcile", "none", "manual", 1)
        grant["reconciliationRole"] = "flow-operator"
    provider = dict(provider="http.public", contractRef="secret:env/HTTP_EXPORT",
                    expectedDigest=digest(raw), audience="depot", operations=dict(request=grant))
    return dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha2",
                kind="FlowInstallation", secretProviders=dict(environment={}),
                providers=dict(web=provider), hooks={})


def roles():
    from hosted import role

    return {"counter-intake": role(flow=["intake"]), "flow-operator": role(flow=["inspect"]),
            "http-worker": role(http=["direct"])}


def wire_item(method, path, headers, body):
    if method == "SEARCH":
        assert path == "/catalogue" and headers.get_content_type() == "multipart/form-data"
        raw = b"Content-Type: " + headers["Content-Type"].encode("ascii") + b"\r\n\r\n" + body
        form = BytesParser(policy=policy.strict).parsebytes(raw)
        item, scope = form.iter_parts()
        for part, name in ((item, "item"), (scope, "scope")):
            assert part.get_content_disposition() == "form-data"
            assert part.get_param("name", header="content-disposition") == name
            assert part.get_content_type() == "text/plain" and part.get_filename() is None
        assert scope.get_payload(decode=True) == b"local"
        return item.get_payload(decode=True).decode()
    assert method in ("SUBMIT", "PATCH") and headers["Content-Type"] == "application/json"
    value = json.loads(body, object_pairs_hook=unique_fields)
    item = value["parcel"]["name"]
    assert value == {"parcel": {"name": item, "count": 3}}
    assert path == "/parcels?" + urlencode([("tag", item), ("tag", "local")])
    return item


class Partner:
    """Record every delivery before responding, including a lost write reply."""

    def __init__(self, path):
        self.path = path
        self.rejected = 0
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE IF NOT EXISTS calls (k TEXT, origin TEXT, verb TEXT, item TEXT, status INTEGER)")

    def calls(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT k, origin, verb, item, status FROM calls ORDER BY rowid").fetchall()

    def receive(self, key, origin, method, item):
        assert DIGEST.fullmatch(key)
        status = 200
        with closing(sqlite3.connect(self.path)) as db, db:
            if method == "SEARCH":
                if item == "temporary" and not db.execute("SELECT 1 FROM calls WHERE k=?", (key,)).fetchone():
                    status = 503
                if item == "busy":
                    status = 429
            elif item == "lost":
                status = None
            db.execute("INSERT INTO calls VALUES (?,?,?,?,?)", (key, origin, method, item, status))
        return status


@contextmanager
def listener(address, partner):
    ip = private_ipv4(address)

    class Server(TCPServer):
        def verify_request(self, request, client):
            request.settimeout(5)
            if client[0] != ip:
                partner.rejected += 1
                print(f"Partner refused a peer from {client[0]}. It accepts only {ip}.", file=sys.stderr, flush=True)
                return False
            return True

        def handle_error(self, request, client):
            partner.rejected += 1

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send_error(self, *args, **kwargs):
            partner.rejected += 1
            super().send_error(*args, **kwargs)

        def do_SEARCH(self):
            assert sorted(h.lower() for h in self.headers) == [
                "accept", "content-length", "content-type", "host", "idempotency-key"]
            assert self.headers["Host"] == authority and self.headers["Accept"] == "application/json"
            length = int(self.headers["Content-Length"])
            assert 0 < length <= 1024
            item = wire_item(self.command, self.path, self.headers, self.rfile.read(length))
            status = partner.receive(self.headers["Idempotency-Key"], origin, self.command, item)
            if status is None:
                self.close_connection = True
                return
            # Unmapped owner-like fields must never become a decision or registry proof.
            value = dict(note="in stock" if self.command == "SEARCH" else "queued",
                         approval="approved", registryId="untrusted")
            if item == "oversize":
                value["extra"] = "x" * 256
            if item == "missing":
                del value["note"]
            body = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/plain" if item == "mislabeled" else "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_SUBMIT = do_PATCH = do_SEARCH

    with Server((ip, 0), Handler) as server:
        authority = f"{ip}:{server.server_address[1]}"
        origin = "http://" + authority
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield origin
        finally:
            server.shutdown()
            thread.join()


def project(root, name, origin):
    source = shutil.copytree(SOURCE / name, root / "source")
    if name == "search":
        path = source / "flow.yaml"
        config = read(path)
        config["httpRequests"]["search"]["url"] = {"value": origin + "/catalogue"}
        write(path, config)
    return source


def install(args, root, stack, name, origin):
    import hosted
    import issuance_runs
    import upgrade
    from dual import refused

    source = project(root, name, origin)
    flow = args.flow_bin_dir / "flow"
    result = subprocess.run([flow, "test", source, "--format", "json"], capture_output=True, timeout=60, check=False)
    report = json.loads(result.stdout)
    assert result.returncode == 0 and report["ok"], report["diagnostics"]
    assert report["simulation"]["passed"] == (2 if name == "search" else 1)
    assert report["simulation"]["liveCalls"] == 0
    procedure = "dispatch_parcel" if name == "submit" else name
    step = report["objects"][procedure + ".send"]
    assert step["reference"] == "web.request"
    assert step["settings"] == {"request": name, "version": "1"}
    assert {field["basis"] for field in step["outputs"].values()} == {"proposed"}
    address, local, env = issuance_runs.host_environment(args, root, stack)
    env.update(hosted.operator(documents=True, reconcile=True), HTTP_EXPORT=(SOURCE / name / PROVIDER).read_text())
    package = upgrade.build(flow, source, root / "package", env)
    assert package == report["digest"]
    config = installation(name, args.ip, True)
    write(root / "installation.yaml", config)
    host = issuance_runs.create_host(args, root, env, address, local, None, roles(), package)
    runtime = read(root / "runtime.yaml")
    runtime["clients"]["supervisor"]["scopes"]["flow:reconcile"] = "reconcile"
    runtime["clients"]["counter-intake"] = dict(
        role="counter-intake", scopes={"flow:start": "start", "flow:own": "read-own", "flow:result": "read-result"})
    write(root / "runtime.yaml", runtime)
    host.cli("migrate")
    refused(host, installation(name, args.ip, False), "flow.deployment.incompatible", "disabled HTTP")
    if name == "submit":
        missing = installation(name, args.ip, True)
        del missing["providers"]["web"]["operations"]["request"]["reconciliationRole"]
        refused(host, missing, "flow.deployment.incompatible", "manual write without a reconciliation role")
        # The original installation still describes the old request, but it
        # cannot grant PATCH after an operator narrows the current policy.
        narrowed = installation(name, args.ip, True)
        narrowed["providers"]["web"]["operations"]["request"]["variants"][0]["directHttp"]["methods"] = ["SUBMIT"]
        current = root / "narrowed.yaml"
        write(current, narrowed)
        hosted.run(host.command[:-1] + [current, "plan"], host.env)
        carry = host.command[:-1] + [current, "--prior-installation", host.command[-1],
                                     "plan", "--prior", root / "runtime.yaml"]
        result = subprocess.run(carry, capture_output=True, timeout=60, env=host.env, check=False)
        assert result.returncode == 1 and json.loads(result.stderr) == {"code": "flow.access.denied"}, (
            "prior HTTP methods", result.returncode, result.stderr)
        print("Prior HTTP grant refused after method change", flush=True)
    plan = host.cli("plan")
    assert plan["packageDigest"] == package and plan["operations"] == ["web.request"]
    installed = plan["processes"][procedure]["steps"]["send"]
    if name == "submit":
        assert plan["definitions"][procedure] == report["plan"]["composition"]["definitions"][procedure]
    assert installed["activity"] == "http-request" and installed["settings"] == step["settings"]
    assert installed["providerDigest"] == report["plan"]["providerDigests"]["web"] == config["providers"]["web"]["expectedDigest"]
    assert installed["outputFields"] == step["outputs"] and installed["recovery"] == step["recovery"]
    assert installed["recipient"] == step["recipient"] and installed["purpose"] == step["purpose"]
    assert installed["serviceRole"] == "http-worker" and installed["profile"] == "direct"
    host.cli("apply", "--operator", "supervisor", "--approved-plan", plan["planDigest"])
    print("Approved", name, package, "binding", plan["bindingRevision"], flush=True)
    return host, plan, observer(root, host, stack)


def admit(host, name, key, values, *, caller="INTAKE", expected=202):
    headers = {"Authorization": "Bearer " + host.env[caller], "Idempotency-Key": key}
    return exchange(host.origin, f"/v1/flows/{name}/runs", headers, method="POST",
                    body=dict(values, privateTag="local-only"), expected=(expected,))[1]


def effect(ledger, plan, admission, name, values, attempts):
    row, = ledger.execute("""
        SELECT a.package_digest, p.binding_revision, r.admission_receipt::text,
               e.operation_key, e.attempts, e.request, e.disposition, e.output, e.evidence,
               x.state->'completed', x.state #>> '{progress,end}'
        FROM registry_flow.flow_runs r JOIN registry_flow.flow_activations a USING (activation_id)
        JOIN registry_flow.flow_packages p USING (activation_id)
        JOIN registry_flow.flow_execution x USING (run_id)
        JOIN registry_flow.flow_effects e USING (run_id) WHERE r.run_id=%s
    """, (admission["run"],)).fetchall()
    package, binding, receipt, key, count, request, disposition, output, evidence, completed, end = row
    assert (package, binding, receipt) == (plan["packageDigest"], plan["bindingRevision"], admission["receipt"])
    assert count == attempts and request["bindingRevision"] == binding
    assert request["serviceRole"] == "http-worker" and request["destination"] == "http.public"
    assert request["call"] == dict(step="send", operation="web.request", version="1", request=name, values=values)
    scope = []
    if name == "submit":
        scope = [dict(kind="call", site="dispatch", target="dispatch_parcel",
                      digest=plan["definitions"]["dispatch_parcel"])]
        parent = {c["occurrence"]["step"] for c in completed.values() if not c["occurrence"]["scope"]}
        if disposition == "committed":
            assert parent == {"start", "dispatch", "received"} and end == "received"
        else:
            # An unresolved or unverified send cannot return from the child.
            assert disposition in (None, "unverified")
            assert parent == {"start"} and end is None
    occurrence = dict(run=admission["run"], scope=scope, step="send")
    assert request["protected"]["occurrence"] == occurrence
    project_id = "directory" if name == "search" else "dispatch"
    identity = ["flow.effect/2", "town", project_id, occurrence, "web.request", "http.public", "business"]
    expected_key = digest(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode())
    assert key == request["operationKey"] == expected_key
    prepared = request["protected"]["prepared"]["requestDigest"]
    assert DIGEST.fullmatch(prepared)
    print(name, key, "attempts", count, "disposition", disposition, flush=True)
    return key, prepared, disposition, output, evidence


def completed(host, ledger, plan, admission, name, values, outcome, attempts):
    # A retryable read can briefly report a block between attempts.
    def settled():
        status = host.status(admission)
        if status["state"] == "blocked":
            assert name == "search" and status["reason"] == "unknown", status["reason"]
        assert status["state"] not in ("failed", "cancelled")
        return status["state"] == "completed"

    wait_for(settled, 60)
    final = host.completed(admission, outcome, None)
    assert host.output(final) == {}
    key, prepared, disposition, output, evidence = effect(ledger, plan, admission, name, values, attempts)
    if outcome == "unavailable":
        assert disposition == "not-checked" and output == {"status": "not-checked"}
        assert evidence == {"possibleDisclosure": True, "attempts": attempts}
    else:
        assert disposition == "committed" and output == dict(
            status=outcome, note="in stock" if name == "search" else "queued")
        assert evidence["key"] == key and evidence["requestDigest"] == prepared
        assert evidence["recipient"] == "depot" and DIGEST.fullmatch(evidence["responseDigest"])
    assert final["occurrences"]["byDisposition"] == {disposition: 1}
    return key, final["receipt"]


def held(host, admission, *, lost=False, settled=False, reason="invalid-evidence"):
    def poll():
        status = host.status(admission)
        assert not status["receipt"] and not status["outcome"] and "output" not in status
        assert status["state"] not in ("failed", "cancelled", "completed")
        if status["state"] != "blocked":
            return None
        reasons = ("unknown", "recovery-expired") if lost else (reason,)
        assert status["reason"] in reasons, status["reason"]
        # Nobody can ask the owner of a manual write about its outcome.
        assert status["nextAction"] == ("operator-close-unverified" if lost else "operator-reconcile")
        assert status["occurrences"]["byDisposition"] == {}
        if lost:
            assert status["occurrences"]["byState"] == {"unknown": 1}
        if settled:
            # A null appointment is transient during a tick. Once the write is
            # held for the officer, the run still has its own deadline wake.
            detail, = status["occurrences"]["details"].values()
            if detail["nextAction"] != "await-operator" or not status["checkExpectedAt"]:
                return None
        return status

    return wait_for(poll, 45)


def officer_command(host, admission, *, close=False):
    # The recovery time can end while the negative role probes run, and the same
    # held write then has another reason. Nothing else may refuse the command.
    path = admission["statusLink"] + "/commands"
    headers = {"Authorization": "Bearer " + host.env["RECONCILER"]}
    blocked = held(host, admission, lost=True, settled=True)
    for _ in range(2):
        command = unverified_command(blocked) if close else dict(
            action="reconcile", commandId=str(uuid.uuid4()), reasonCode="incident",
            expectedRevision=blocked["revision"])
        exchange(host.origin, path, host.headers, method="POST", body=command, expected=(403,))
        if close:
            intake = {"Authorization": "Bearer " + host.env["INTAKE"]}
            exchange(host.origin, path, intake, method="POST", body=command, expected=(403,))
        code, result, _ = exchange(host.origin, path, headers, method="POST", body=command, expected=(200, 409))
        if code == 200:
            assert exchange(host.origin, path, headers, method="POST", body=command)[1] == result
            return command, result
        if not close and result["code"] == "flow.reconcile.nothing-to-ask":
            return command, result
        assert result["code"] == "flow.run.changed"
        fresh = held(host, admission, lost=True, settled=True)
        assert fresh["revision"] > blocked["revision"]
        assert (blocked["reason"], fresh["reason"]) == ("unknown", "recovery-expired")
        # The next action can change when the cutoff passes. The reservation cannot.
        assert held_write(fresh) == held_write(blocked)
        print("Stale officer revision", blocked["revision"], "now", fresh["revision"], flush=True)
        blocked = fresh
    raise AssertionError("officer command never acquired the current revision")


def reconcile(host, admission):
    # Rechecking a key cannot supply the owner's missing proof, and Flow says so.
    _, result = officer_command(host, admission)
    assert result["code"] == "flow.reconcile.nothing-to-ask"
    return held(host, admission, lost=True, settled=True)


def held_write(blocked):
    (occurrence, detail), = blocked["occurrences"]["details"].items()
    assert blocked["state"] == "blocked" and occurrence and detail["step"] == "send"
    assert detail["state"] == "unknown" and "disposition" not in detail
    return blocked["run"], occurrence, detail["cutoff"]


def unverified_command(blocked):
    _, occurrence, _ = held_write(blocked)
    # Synthetic officer record. Only its digest goes into the command.
    record = (f"Run {blocked['run']}\nOccurrence {occurrence}\n"
              "No authenticated dispatch receipt. Owner outcome unknown.\n").encode()
    return dict(action="close-unverified", commandId=str(uuid.uuid4()), reasonCode="incident",
                expectedRevision=blocked["revision"], report=dict(
                    occurrence=occurrence, evidenceDigest=digest(record), reportedDisposition="unknown"))


def remaining(ledger, blocked):
    # Compare the operator's cutoff to the original reservation on the database clock.
    detail, = blocked["occurrences"]["details"].values()
    [(seconds,)] = ledger.execute("""
        SELECT extract(epoch FROM recovery_until - clock_timestamp()) FROM registry_flow.flow_effects
        WHERE run_id=%s AND recovery_until=%s::timestamptz
    """, (blocked["run"], detail["cutoff"])).fetchall()
    return seconds


def move_cutoff(ledger, run, cutoff, seconds):
    with ledger.transaction():
        ledger.execute("SET TRANSACTION READ WRITE")
        [(moved,)] = ledger.execute("""
            UPDATE registry_flow.flow_effects SET recovery_until = recovery_until + %s * interval '1 second'
            WHERE run_id=%s AND recovery_until=%s::timestamptz RETURNING recovery_until::text
        """, (seconds, run, cutoff)).fetchall()
    return moved


def refuse_early_closure(host, ledger, admission):
    """Ask while the cutoff is certainly ahead, however slow this machine is."""
    def reservation():
        [row] = ledger.execute("""
            SELECT r.revision, e.lease_epoch, e.leased_until IS NULL OR e.leased_until <= clock_timestamp()
            FROM registry_flow.flow_runs r JOIN registry_flow.flow_effects e USING (run_id) WHERE r.run_id=%s
        """, (admission["run"],)).fetchall()
        return row

    headers = {"Authorization": "Bearer " + host.env["RECONCILER"]}
    _, _, cutoff = held_write(held(host, admission, lost=True))
    ahead = move_cutoff(ledger, admission["run"], cutoff, 3600)
    try:
        for _ in range(10):
            blocked = held(host, admission, lost=True)
            before = reservation()
            _, result, _ = exchange(host.origin, admission["statusLink"] + "/commands", headers, method="POST",
                                    body=unverified_command(blocked), expected=(409,))
            assert result["code"] == "flow.request.conflict"
            # A worker tick also causes a conflict. Without one, only the cutoff is left as the reason.
            if before == reservation() and before[0] == blocked["revision"] and before[2]:
                return
    finally:
        move_cutoff(ledger, admission["run"], ahead, -3600)
    raise AssertionError("the worker never left the write alone")


def close_unverified(host, ledger, admission, blocked):
    wait_for(lambda: remaining(ledger, blocked) <= 0, 30)
    command, result = officer_command(host, admission, close=True)
    assert result["run"] == admission["run"] and result["state"] != "completed" and "output" not in result
    final = host.completed(admission, "closed-unverified", None, terminal="cancelled")
    assert host.output(final) == {}
    assert final["occurrences"]["byDisposition"] == {"unverified": 1}
    (occurrence, detail), = final["occurrences"]["details"].items()
    assert occurrence == command["report"]["occurrence"] and detail["disposition"] == "unverified"
    print("Officer report", command["report"]["evidenceDigest"], "closed without a business result", flush=True)


def submit(args, root, stack, partner, first):
    import upgrade

    host, plan, ledger = install(args, root, stack, "submit", first)
    expected = []
    with upgrade.worker(host, plan):
        # This second origin did not even exist when the package was activated.
        second = stack.enter_context(listener(args.ip, partner))
        assert first != second
        parcel = dict(target=first + "/parcels", verb="SUBMIT", item="a/b %", count=3)
        admit(host, "submit", "inspect", parcel, caller="OPERATOR", expected=403)
        admit(host, "submit", "length", dict(parcel, target=first + "/" + "x" * 256), expected=422)
        assert not partner.calls()
        receipts = []
        for name, origin, verb in (("first", first, "SUBMIT"), ("second", second, "PATCH")):
            values = dict(parcel, target=origin + "/parcels", verb=verb)
            admission = admit(host, "submit", name, values)
            key, receipt = completed(host, ledger, plan, admission, "submit", values, "received", 1)
            expected.append((key, origin, verb, values["item"], 200))
            receipts.append((name, values, admission, receipt))
        lost = dict(parcel, target=second + "/parcels", item="lost")
        pending = admit(host, "submit", "lost", lost)
        refuse_early_closure(host, ledger, pending)
        print("Refused officer closure before the recovery cutoff", flush=True)
        before = effect(ledger, plan, pending, "submit", lost, 1)
        assert before[2:] == (None, None, None)
        expected.append((before[0], second, "SUBMIT", "lost", None))
        assert partner.calls() == expected
    with upgrade.worker(host, plan):
        for name, values, admission, receipt in receipts:
            assert admit(host, "submit", name, values) == admission
            assert host.status(admission)["receipt"] == receipt
        assert admit(host, "submit", "lost", lost) == pending
        blocked = reconcile(host, pending)
        assert ledger.execute("""
            SELECT r.check_expected_at=x.deadline AND e.next_check IS NULL AND e.leased_until IS NULL
            FROM registry_flow.flow_runs r JOIN registry_flow.flow_execution x USING(run_id)
            JOIN registry_flow.flow_effects e USING(run_id) WHERE r.run_id=%s
        """, (pending["run"],)).fetchall() == [(True,)]
        assert effect(ledger, plan, pending, "submit", lost, 1) == before
        close_unverified(host, ledger, pending, blocked)
        after = effect(ledger, plan, pending, "submit", lost, 1)
        assert after[:2] == before[:2] and after[2] == "unverified" and after[3] in (None, {})
    assert len({row[0] for row in expected}) == 3
    assert Partner(partner.path).calls() == expected and not partner.rejected
    print("Two origins, three sends, one unverified closure, zero replacement sends", flush=True)


def search(args, root, stack, partner, origin):
    import upgrade

    prior = partner.calls()
    host, plan, ledger = install(args, root, stack, "search", origin)
    expected = []
    with upgrade.worker(host, plan):
        for item, replies in (("paper", [200]), ("temporary", [503, 200]), ("busy", [429, 429])):
            values = dict(item=item)
            admission = admit(host, "search", item, values)
            outcome = "listed" if replies[-1] == 200 else "unavailable"
            key, _ = completed(host, ledger, plan, admission, "search", values, outcome, len(replies))
            expected.extend((key, origin, "SEARCH", item, code) for code in replies)
        # Anything in front of the partner can give such an answer, so the search is sent again.
        for item in ("missing", "mislabeled"):
            values = dict(item=item)
            admission = admit(host, "search", item, values)
            key, _ = completed(host, ledger, plan, admission, "search", values, "unavailable", 2)
            expected.extend([(key, origin, "SEARCH", item, 200)] * 2)
        # The approved package sets this limit, and the operator cannot raise it. Asking again
        # cannot help, so the run is held after one send and names reconcile as the way out.
        values = dict(item="oversize")
        admission = admit(host, "search", "oversize", values)
        held(host, admission)
        key, _, disposition, output, _ = effect(ledger, plan, admission, "search", values, 1)
        assert disposition is None and output in (None, {})
        expected.append((key, origin, "SEARCH", "oversize", 200))
        # A request over the approved limit is refused before it is handed over.
        admission = admit(host, "search", "x" * 12, dict(item="x" * 1025))
        held(host, admission, reason="binding-invalid")
        row, = ledger.execute("""
            SELECT attempts, first_handed_at IS NULL, disposition
            FROM registry_flow.flow_effects WHERE run_id=%s
        """, (admission["run"],)).fetchall()
        assert row == (0, True, None)
    assert len({row[0] for row in expected}) == 6
    assert Partner(partner.path).calls() == prior + expected and not partner.rejected
    print("Read sends", len(expected), "exhausted reads 3, invalid replies 2, oversized reply sends 1,"
          " oversized request sends 0", flush=True)


def exercise(args):
    if not __debug__:
        raise RuntimeError("Enable assertions for the acceptance checks")
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="flow-http-")))
        partner = Partner(root / "requests.sqlite")
        origin = stack.enter_context(listener(args.ip, partner))
        with ExitStack() as writers:
            submit(args, root / "submit", writers, partner, origin)
        with ExitStack() as readers:
            search(args, root / "search", readers, partner, origin)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, help="directory with all candidate binaries")
    parser.add_argument("--flow-bin-dir", type=Path, help="directory with flow and flow-host")
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.getenv("FLOW_PG_BIN"))
    options = parser.parse_args()
    if not (options.flow_bin_dir or options.bin_dir) or not options.postgres_bin_dir:
        parser.error("supply --flow-bin-dir or --bin-dir and set FLOW_PG_BIN")
    options.flow_bin_dir = (options.flow_bin_dir or options.bin_dir).resolve()
    try:
        options.ip = private_ipv4(os.getenv("FLOW_TEST_EXTERNAL_IP", ""))
    except ValueError:
        parser.error("set FLOW_TEST_EXTERNAL_IP to an existing nonloopback private IPv4 address")
    exercise(options)

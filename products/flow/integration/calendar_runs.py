# SPDX-License-Identifier: Apache-2.0
"""Run the weekly and manual stock checks against two disposable BReg installations.

Pass --expiry-clock with a trusted libfaketime.so.1. Only each site's new Flow
PostgreSQL process receives it. No example response stands in for a live read.
"""

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import date, datetime, timedelta
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import psycopg

import collection_runs as stock
import hosted
import issuance_runs
import register_runs
from control_runs import flow
from delivery import digest
from licensing import report
from projects import PRODUCTS, read, write
from receiver import wait_for
from services import STACK, exchange, launch
from test_owner_deadline import freeze

FIXTURE = Path(__file__).with_name("calendar_runs")
MONDAY = date(2027, 1, 4)
WORKER = "inventory-worker"
PROFILE = "inventory_read"


@dataclass(frozen=True)
class Site:
    zone: str
    scheduled: str
    offset: int
    observed: str
    outcome: str
    day: date = MONDAY

    def input(self):
        return dict(localDate=self.day.isoformat(), scheduledAt=self.scheduled)


# Independent UTC expectations. Tokyo's Monday occurrence is on Sunday in UTC.
TOKYO = Site("Asia/Tokyo", "2027-01-03T23:00:00Z", 32400, "2027-01-04T00:00:59Z", "admitted")
NEW_YORK = Site("America/New_York", "2027-01-04T13:00:00Z", -18000, "2027-01-04T14:01:00Z", "late")
NEXT_MONDAY = Site("America/New_York", "2027-01-11T13:00:00Z", -18000, "2027-01-11T13:00:00Z",
                   "admitted", date(2027, 1, 11))


def author(root, source, args, site):
    """Export the existing stocktaking snapshot against this owner's exact model."""
    supplier = shutil.copytree(FIXTURE / "procedure", root / "procedure")
    entries = shutil.copytree(FIXTURE / "entries", root / "entries")
    manifest = read(entries / "flow.yaml")
    manifest["processes"]["weekly"]["schedule"]["timezone"] = site.zone
    write(entries / "flow.yaml", manifest)
    request = Path("contracts/requests/request.schema.json")
    (entries / request).parent.mkdir(parents=True)
    shutil.copyfile(PRODUCTS / "flow/examples/blank" / request, entries / request)

    contract = Path("contracts/providers/breg.inventory.json")
    approved = read(stock.STOCK / contract)
    [snapshot] = [op for op in approved["operations"]["read"] if op["settings"] == {"projection": "snapshot"}]
    selection = dict(contract=snapshot, recordType="slot", inputs={}, outputs={})
    mapping = root / "snapshot.json"
    write(mapping, dict(apiVersion="id.registrystack.org/formats/flow/mapping/v1alpha2", kind="FlowMapping",
                        provider=approved["provider"], version=approved["version"],
                        owner=dict(product="breg", project="inventory"), operations=dict(read=[selection])))
    native = root / "owner.json"
    write(native, report(args.bin_dir / "bregctl", "explain", "model", source / "breg"))
    binaries = args.flow_bin_dir
    for target in (supplier, entries):
        (target / contract).parent.mkdir(parents=True)
        export = flow(binaries, "export", mapping, "--owner-report", native, "--output", target / contract)
        assert export["digest"] == digest((target / contract).read_bytes())
    assert (supplier / contract).read_bytes() == (entries / contract).read_bytes()

    package = root / "stock_check.flowpkg"
    pin = flow(binaries, "procedure", "export", supplier, "--output", package)["digest"]
    assert pin == digest(package.read_bytes())
    project = root / "checked"
    imported = flow(binaries, "procedure", "import", entries, "--source", package, "--process", "stock_check",
                    "--alias", "stock_check", "--output", project)
    assert read(project / "flow.yaml")["imports"]["stock_check"]["digest"] == pin
    assert (project / "vendor/stock_check.flowpkg").read_bytes() == package.read_bytes()
    checked = flow(binaries, "check", project)
    assert not checked["simulated"] and checked["simulation"]["discovered"] == 0
    approved_digest = checked["digest"]
    assert imported["digest"] == approved_digest
    assert flow(binaries, "build", project, "--output", root / "package")["digest"] == approved_digest
    assert flow(binaries, "verify", root / "package", "--digest", approved_digest)["digest"] == approved_digest
    return approved_digest, pin, (project / contract).read_bytes()


def installation(owners, endpoint, env, raw):
    """The host gets just the inventory read grant. The clerk and inspector stay outside it."""
    worker = read(owners.source / "dev.yaml")["people"]["read-worker"]
    assert worker == dict(client=WORKER, subject=WORKER, roles=[PROFILE])
    meta = owners.request("breg", "/v1/registry?accessProfile=inventory_case", "case-worker")[1]
    snapshot = register_runs.stocktaking_variants(meta)["snapshot"]
    assert snapshot["register"]["collection"]["request"] == dict(kind="query", snapshot=True, equals={})
    live = owners.request("breg", "/v1/registry?accessProfile=inventory_read", "read-worker")[1]
    [operation] = json.loads(raw)["operations"]["read"]
    assert live["id"] == operation["native"]["project"] == "inventory"
    assert live["revision"] == operation["native"]["revision"] == snapshot["register"]["registryRevision"]
    env["REGISTER_EXPORT"] = raw.decode()
    env["READ_TOKEN"] = owners.token("read-worker", "breg")["Authorization"].split(" ", 1)[1]
    grant = dict(hosted.grant(PROFILE, WORKER, "READ_TOKEN"), variants=[snapshot])
    register = dict(provider="breg.inventory", contractRef="secret:env/REGISTER_EXPORT", expectedDigest=digest(raw),
                    endpoint=endpoint, audience="urn:example:inventory", operations=dict(read=grant))
    # Schedules and the tagged collection request use the same v1alpha2 envelope.
    request = snapshot["register"]["collection"]["request"]
    request["type"] = request.pop("kind")
    return dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha2",
                kind="FlowInstallation", capabilityVersion=2, secretProviders=dict(environment={}),
                providers=dict(register=register), hooks={}, schedules=dict(monday_stock=dict(state="enabled")),
                workLimits=dict(rows=100, predicates=1000, tables=4, bytes=1048576))


def check_plan(plan, site, package, pin, raw):
    assert plan["packageDigest"] == package and plan["interpreterVersion"] == "2.0.0"
    assert plan["definitions"]["stock_check"] == pin
    assert plan["operations"] == ["register.read"] and not plan["eventTriggers"]
    schedules = plan["schedules"]
    assert schedules["state"] == {"monday_stock": "enabled"}
    assert schedules["definitions"] == dict(weekly=dict(
        id="monday_stock", weekdays=["monday"], at="08:00", timezone=site.zone, lateStartMinutes=60, overlap="skip"))
    selected = plan["requirements"]["stock_check"]["selections"]
    for entry in ("weekly", "manual"):
        requirements = plan["requirements"][entry]
        assert set(requirements["processes"]) == {entry, "stock_check"}
        assert requirements["operations"] == ["register.read"] and requirements["selections"] == selected
        assert not plan["processes"][entry]["steps"]
    [step] = plan["processes"]["stock_check"]["steps"].values()
    assert step["serviceRole"] == WORKER and step["profile"] == PROFILE
    assert step["providerDigest"] == digest(raw) and step["provider"] == "breg.inventory"
    [contract] = json.loads(raw)["operations"]["read"]
    assert step["native"] == contract["native"] and step["settings"] == {"projection": "snapshot"}
    assert step["operation"] == "register.read" and step["activity"] == "read-record"


def without_role(root, host, runtime, ledger):
    """Vary only the service role file, leaving the verified sources and installation untouched."""
    service = read(root / "service.yaml")
    del service["roles"][WORKER]
    write(root / "without-role.yaml", service)
    variant = root / "restricted.yaml"
    write(variant, dict(runtime, service=str(root / "without-role.yaml")))
    command = [variant if arg == root / "runtime.yaml" else arg for arg in host.command]
    refused = subprocess.run([*command, "plan"], capture_output=True, env=host.env, timeout=60)
    assert refused.returncode == 1 and json.loads(refused.stderr)["code"] == "flow.access.denied"
    assert ledger.execute("SELECT count(*) FROM registry_flow.flow_packages").fetchone() == (0,)
    assert ledger.execute("SELECT count(*) FROM registry_flow.flow_runs").fetchone() == (0,)


def at(stamp, ledger, instant):
    freeze(stamp, instant)
    assert ledger.execute("SELECT clock_timestamp()").fetchone() == (instant,)


def decision(ledger, site, revision):
    [slot] = wait_for(lambda: ledger.execute(
        "SELECT schedule_id,process_id,local_date,scheduled_at,offset_seconds,recorded_at,outcome,rules_revision,"
        "run_id::text FROM registry_flow.flow_schedule_slots WHERE local_date=%s", (site.day,)).fetchall(), 40)
    assert slot[:-1] == ("monday_stock", "weekly", site.day, datetime.fromisoformat(site.scheduled),
                         site.offset, datetime.fromisoformat(site.observed), site.outcome, revision)
    assert (slot[-1] is not None) == (site.outcome == "admitted")
    return slot[-1]


def start(host, entry, body, expected):
    headers = {"Authorization": "Bearer " + host.env["INTAKE"], "Idempotency-Key": "inventory-check"}
    return exchange(host.origin, f"/v1/flows/{entry}/runs", headers, method="POST", body=body,
                    expected=(expected,))[1]


def confirmed(host, ledger, run, entry, slot, pin, rows, trace, number):
    """Match the operator receipt and one committed child read to the actual BReg response."""
    def terminal():
        status = exchange(host.origin, "/v1/runs/" + run, host.headers)[1]
        assert status["state"] not in ("blocked", "cancelled", "failed"), status["reason"]
        return status if status["state"] == "completed" else None

    final = wait_for(terminal, 90)
    assert final["run"] == run and final["outcome"] == "done" and "output" not in final
    cli = host.cli("call", "--token-ref", "secret:env/OPERATOR", "status", run)
    assert cli["receipt"] == final["receipt"] and final["receipt"] and cli["state"] == "completed"
    assert final["occurrences"]["byState"] == {"confirmed": 1}
    assert final["occurrences"]["byDisposition"] == {"committed": 1}
    [detail] = final["occurrences"]["details"].values()
    assert detail["step"] == "snapshot"
    [(trigger, inputs, admitted_at, role, receipt)] = ledger.execute(
        "SELECT trigger_id,input,admitted_at,detail->>'role',terminal_receipt::text FROM registry_flow.flow_runs "
        "JOIN registry_flow.flow_audit_intents USING(run_id) WHERE run_id=%s AND action='admitted'", (run,)).fetchall()
    body = slot.input() if entry == "weekly" else {}
    assert (trigger, inputs, receipt) == (entry, body, final["receipt"])
    assert admitted_at == datetime.fromisoformat(slot.observed)
    assert role == (WORKER if entry == "weekly" else "counter-intake")
    [(kind, phase, disposition, attempts, protected, service, call, output, evidence)] = ledger.execute(
        "SELECT kind,phase,disposition,attempts,request->'protected',"
        "request->>'serviceRole',request->'call',output,evidence FROM registry_flow.flow_effects WHERE run_id=%s",
        (run,)).fetchall()
    assert (kind, phase, disposition, attempts) == ("read", "confirmed", "committed", 1)
    assert (protected["process"], protected["procedure"], service) == (entry, "stock_check", WORKER)
    frame = dict(kind="call", site="check", target="stock_check", digest=pin)
    assert protected["occurrence"] == dict(run=run, step="snapshot", scope=[frame])
    assert call == dict(step="snapshot", operation="register.read", projection="snapshot", values={})
    assert not trace.failures and not trace.altered and len(trace.pages) == number
    page = trace.pages[-1]
    assert page.kind == "snapshot" and page.snapshot
    stock.check_pages([page], [row["slot"] for row in rows])
    stock.check_binding("snapshot", output, evidence, rows, page.snapshot)
    assert evidence["source"] == "inventory" and evidence["recordType"] == "slot"
    return final["receipt"]


def inspect(owners):
    records = owners.request("breg", "/v1/records/slots", "inspector")[1]
    assert not records["pageInfo"]["nextCursor"]
    return [dict(slot=row["recordId"], version=int(row["revisionId"]),
                 **{key: row["domainData"][key] for key in ("label", "serial", "quantity")})
            for row in records["items"]]


def exercise(args, site):
    with tempfile.TemporaryDirectory(prefix="calendar-") as private, ExitStack() as stack:
        root = Path(private)
        stamp = root / "flow-clock"
        address, origin, env = issuance_runs.host_environment(args, root, stack, test_clock=(args.expiry_clock, stamp))
        env.update(hosted.operator(documents=True))
        ledger = stack.enter_context(psycopg.connect(
            env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
            autocommit=True, options="-c default_transaction_read_only=on"))
        assert ledger.pgconn.ssl_in_use and ledger.execute("SHOW transaction_read_only").fetchone() == ("on",)
        owners = stack.enter_context(launch("stocktaking", args.bin_dir, args.postgres_bin_dir, hook_origin=origin))
        endpoint, ca, trace = stack.enter_context(stock.endpoint(root, owners))
        env["SSL_CERT_FILE"] = str(ca)
        package, pin, raw = author(root, owners.source, args, site)
        print(site.zone, "BReg export", digest(raw), "procedure", pin, "package", package, flush=True)
        write(root / "installation.yaml", installation(owners, endpoint, env, raw))
        roles = {"counter-intake": hosted.role(flow=["intake"]), "flow-operator": hosted.role(flow=["inspect"]),
                 WORKER: hosted.role(breg=[PROFILE])}
        host = issuance_runs.create_host(args, root, env, address, origin, None, roles, package)
        runtime = read(root / "runtime.yaml")
        runtime["clients"]["counter-intake"] = dict(role="counter-intake", scopes={"flow:start": "start"})
        write(root / "runtime.yaml", runtime)
        host.cli("migrate")
        without_role(root, host, runtime, ledger)
        at(stamp, ledger, datetime.fromisoformat(site.scheduled) - timedelta(seconds=1))
        plan = host.cli("plan")
        check_plan(plan, site, package, pin, raw)
        assert trace.metadata > 0 and not trace.pages
        host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
        print(site.zone, "refused plan without worker, activated", plan["planDigest"], flush=True)

        # Use a nonempty snapshot in Tokyo and a genuinely empty one in New York.
        assert not inspect(owners)
        rows = []
        if site.outcome == "admitted":
            fields = dict(label="West", serial="X-10", quantity=1)
            created = owners.request("breg", "/v1/records/slots?accessProfile=inventory_clerk", "clerk",
                                     method="POST", key="slot", body=dict(data=fields), expected=(201,))[1]
            rows = [dict(slot=created["data"]["recordId"], version=1, **fields)]
            stock.check_output(inspect(owners), rows)

        with hosted.serving(host.command, host.env, host.origin):
            assert start(host, "weekly", site.input(), 403)["code"] == "flow.access.denied"
            assert ledger.execute("SELECT count(*) FROM registry_flow.flow_runs").fetchone() == (0,)
            assert not trace.pages
            print(site.zone, "direct weekly start refused with HTTP 403", flush=True)
            revision = plan["schedules"]["rulesRevision"]

            def weekly(slot):
                assert slot.zone == site.zone
                before = len(trace.pages)
                at(stamp, ledger, datetime.fromisoformat(slot.observed))
                scheduled = decision(ledger, slot, revision)
                if scheduled:
                    confirmed(host, ledger, scheduled, "weekly", slot, pin, rows, trace, before + 1)
                else:
                    assert not trace.pages
                    assert ledger.execute("SELECT count(*) FROM registry_flow.flow_runs").fetchone() == (0,)
                print(slot.zone, slot.day, "08:00 local, observed", slot.observed, slot.outcome,
                      "scheduled reads", len(trace.pages) - before, flush=True)
                return scheduled

            first = weekly(site)
            # The manual route still works in the excluded minute. Replay the very same request.
            expected = 1 if first is None else 2
            admitted = start(host, "manual", {}, 202)
            terminal = confirmed(host, ledger, admitted["run"], "manual", site, pin, rows, trace, expected)
            assert terminal != admitted["receipt"]
            assert start(host, "manual", {}, 202) == admitted
            assert host.status(admitted)["receipt"] == terminal
            assert len(trace.pages) == expected
            print(site.zone, "manual reads 1, replay reads 0, rows", len(rows), flush=True)

            # A real empty read next Monday distinguishes a late decision from an inactive worker.
            scheduled = weekly(NEXT_MONDAY) if first is None else first
            assert scheduled and admitted["run"] != scheduled

        assert not trace.failures and not trace.altered and len(trace.pages) == 2
        assert ledger.execute("SELECT count(*) FROM registry_flow.flow_runs").fetchone() == (2,)
        assert ledger.execute("SELECT count(*) FROM registry_flow.flow_effects").fetchone() == (2,)
        slots = 2 if first is None else 1
        assert ledger.execute("SELECT count(*) FROM registry_flow.flow_schedule_slots").fetchone() == (slots,)
        assert decision(ledger, site, revision) == first
        stock.check_output(inspect(owners), rows)
        print(site.zone, "2 completed runs, 2 committed snapshot reads, inventory unchanged", flush=True)
        return pin, digest(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=STACK / "target/debug")
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"))
    parser.add_argument("--expiry-clock", type=Path, required=True, help="Trusted libfaketime for Flow PostgreSQL")
    args = parser.parse_args()
    if not __debug__ or not args.postgres_bin_dir:
        parser.error("Enable assertions and supply --postgres-bin-dir or FLOW_PG_BIN")
    args.bin_dir = args.bin_dir.resolve(strict=True)
    args.flow_bin_dir = (args.flow_bin_dir or args.bin_dir).resolve(strict=True)
    args.postgres_bin_dir = args.postgres_bin_dir.resolve(strict=True)
    args.expiry_clock = args.expiry_clock.resolve(strict=True)
    tokyo = exercise(args, TOKYO)
    new_york = exercise(args, NEW_YORK)
    assert tokyo == new_york
    print("Both installations used the same pinned procedure and native BReg export")


if __name__ == "__main__":
    main()

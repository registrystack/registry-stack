# SPDX-License-Identifier: Apache-2.0
"""Run the excursion service using direct_booking's existing private TLS test office.

Set FLOW_PG_BIN, FLOW_TEST_EXTERNAL_IP and FLOW_TEST_EXTERNAL_TLS as for direct_booking.py.
"""

import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import secrets
import tempfile

import direct_booking as district
import hosted
import issuance_runs
import licensing
import upgrade
from projects import write
from services import exchange


SOURCE = Path(__file__).resolve().with_suffix("")


def install(args, root, stack, office):
    grant = district.grant(args.ip)
    flow = args.flow_bin_dir / "flow"
    report = licensing.report(flow, "test", SOURCE)
    assert report["simulation"]["passed"] == 3 and not report["simulation"]["liveCalls"]
    address, origin, env = issuance_runs.host_environment(args, root, stack)
    env.update(hosted.operator(documents=True, recovery=True), BOOKING_TOKEN=secrets.token_urlsafe(32),
               BOOKING_CA=(args.tls / "ca.pem").read_text(),
               INSPECTION=(SOURCE / "contracts/providers/partner.inspection.json").read_text())
    digest = upgrade.build(flow, SOURCE, root / "package", env)
    assert digest == report["digest"]
    endpoint = stack.enter_context(district.listener(args.ip, args.tls, env["BOOKING_TOKEN"], office))
    provider = dict(provider="partner.inspection", contractRef="secret:env/INSPECTION",
                    expectedDigest="sha256:" + hashlib.sha256(env["INSPECTION"].encode()).hexdigest(),
                    endpoint=endpoint, audience="partner", operations=dict(arrange=grant))
    write(root / "installation.yaml", dict(
        apiVersion="id.registrystack.org/formats/flow/installation/v1alpha2", kind="FlowInstallation",
        capabilityVersion=2, workLimits=dict(rows=1, predicates=1, tables=1, bytes=98),
        secretProviders=dict(environment={}), providers=dict(district=provider), hooks={}))
    roles = {"counter-intake": hosted.role(flow=["intake"]), "flow-operator": hosted.role(flow=["inspect"]),
             "booking-worker": hosted.role(partner=["direct"])}
    host = issuance_runs.create_host(args, root, env, address, origin, None, roles, digest)
    return district.activate(host, root, digest, ["district.arrange"])


def admit(host, key, trip, pupils=25, expected=202):
    headers = {"Authorization": "Bearer " + host.env["INTAKE"], "Idempotency-Key": key}
    return exchange(host.origin, "/v1/flows/excursion/runs", headers, method="POST", expected=(expected,),
                    body=dict(tripRef=trip, pupils=pupils, escorts=2))[1]


def verify(host, ledger, office, admission, trip, outcome, exchanges):
    final = district.terminal_run(host, admission, outcome, exchanges)
    row, = ledger.execute(
        "SELECT operation_key, attempts, request->'call', request #>> '{protected,prepared,requestDigest}', "
        "disposition, output, evidence FROM registry_flow.flow_effects WHERE run_id=%s",
        (admission["run"],)).fetchall()
    key, attempts, call, digest, disposition, output, evidence = row
    assert attempts == 1 and call["operation"] == "district.arrange" and call["values"] == {"trip": trip}
    assert evidence["key"] == key and evidence["requestDigest"] == digest and evidence["responseDigest"]
    assert office.events[key] == [(action, digest, code) for action, code in exchanges]
    assert final["occurrences"]["byDisposition"] == {disposition: 1}
    if outcome == "visit_arranged":
        owner_digest, reference, visit = office.record(key)
        assert (owner_digest, reference) == (digest, trip)
        assert disposition == "committed" and output == dict(status="scheduled", visit=visit)
        assert host.output(final) == {"appointment": visit}
    else:
        assert office.record(key) is None and host.output(final) == {}
        if outcome == "refer":
            assert disposition == "committed" and output == {"status": "full"}
        else:
            assert outcome == "withdrawn" and disposition == "prevented" and evidence["prevented"]
            assert office.deferred[key] == (key, digest, trip)
    print(outcome, "one dispatch", exchanges, disposition, flush=True)
    return final["receipt"]


def exercise(args):
    with tempfile.TemporaryDirectory(prefix="flow-trip-") as private, ExitStack() as stack:
        root = Path(private)
        office = district.Partner(root / "district.sqlite")
        host, plan = install(args, root, stack, office)
        ledger = district.observer(root, host, stack)
        assert ledger.pgconn.ssl_in_use and ledger.execute("SHOW transaction_read_only").fetchone() == ("on",)
        with upgrade.worker(host, plan):
            admit(host, "oversize", "museum", 121, expected=422)
            local = admit(host, "covered", "museum", 24)
            end = host.completed(local, "staffed", None)
            assert not end["occurrences"]["details"] and host.output(end) == {}
            assert not ledger.execute("SELECT 1 FROM registry_flow.flow_effects WHERE run_id=%s",
                                      (local["run"],)).fetchall()
            assert not office.events and not office.rejected
            print("Input bound enforced. Adequate staffing ended locally without a reservation or send.", flush=True)

            first = admit(host, "first", "gallery")
            receipt = verify(host, ledger, office, first, "gallery", "visit_arranged", [("send", 201)])
            full = admit(host, "second", "gallery")
            assert first["run"] != full["run"]
            verify(host, ledger, office, full, "gallery", "refer", [("send", 409)])
            office.drop.add("archive")
            lost = admit(host, "interrupted", "archive")
            key, prepared = district.unknown(ledger, lost)
        digest = prepared["requestDigest"]
        assert office.events[key] == [("send", digest, None)]
        assert district.Partner(office.path).record(key)[:2] == (digest, "archive")
        print("District committed before shutdown. The worker had no reply.", flush=True)
        with upgrade.worker(host, plan):
            assert admit(host, "first", "gallery") == first and host.status(first)["receipt"] == receipt
            assert admit(host, "interrupted", "archive") == lost
            recovered = verify(host, ledger, office, lost, "archive", "visit_arranged",
                               [("send", None), ("lookup", 200)])
            assert host.status(lost)["receipt"] == recovered
            office.defer.add("garden")
            stopped = district.withdraw_at_handoff(host, office, lambda: admit(host, "withdraw", "garden"))
            verify(host, ledger, office, stopped, "garden", "withdrawn", [("send", None), ("settle", 410)])
        district.check_counts(office, 4, [4, 1, 1], (2, 1))


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path)
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.getenv("FLOW_PG_BIN"))
    args = parser.parse_args()
    if not __debug__ or not (args.flow_bin_dir or args.bin_dir) or not args.postgres_bin_dir:
        parser.error("Enable assertions, supply --flow-bin-dir or --bin-dir and set FLOW_PG_BIN")
    args.flow_bin_dir = (args.flow_bin_dir or args.bin_dir).resolve()
    args.ip = os.getenv("FLOW_TEST_EXTERNAL_IP", "")
    if not args.ip or not os.getenv("FLOW_TEST_EXTERNAL_TLS"):
        parser.error("Set FLOW_TEST_EXTERNAL_IP and FLOW_TEST_EXTERNAL_TLS for the approved private interface")
    args.tls = Path(os.environ["FLOW_TEST_EXTERNAL_TLS"])
    exercise(args)

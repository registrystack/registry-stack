# SPDX-License-Identifier: Apache-2.0
"""Interrupt installed reads and office questions on either side of the send."""
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from uuid import uuid4

import psycopg

import hosted
import issuance_runs
import licensing
import reading_runs
import register_runs
from delivery_loss import Evidence, transport
from permit_loss import withdraw
from projects import PRODUCTS, read, write
from receiver import wait_for
from services import exchange, launch

REGISTER = {("GET", "/v1/registry"): "metadata", ("GET", "/v1/records/licences/[a-f0-9-]+"): "read"}
OFFICE = {
    ("GET", "/v1/review-policies/premises_inspection"): "policy",
    ("POST", "/v1/review-requests"): "create",
    ("GET", "/v1/review-submissions/acceptance"): "lookup",
    ("GET", "/v1/review-requests/[a-f0-9-]+/result"): "result",
}


class Loss(Evidence):
    def __init__(self):
        super().__init__()
        self.hold = Event()
        self.release = Event()
        self.fault = None
        self.lookup_checks = 0

    def counts(self):
        return Counter(tag for tag, *_ in self.events)

    def drop_reply(self, tag, status, path, request, reply):
        if self.fault == "policy":
            # The first policy check precedes reservation. Lose the second,
            # after reservation but before the submission can be sent.
            return tag == "policy" and self.counts()[tag] == 2
        if tag == "policy" and self.counts()["create"]:
            # The same outage during lookup cannot prove the create was unsent.
            self.lookup_checks += 1
            return self.lookup_checks == 2
        if tag == "read" and self.fault in ("stop", "stop-lost", "restart") and not self.hold.is_set():
            self.hold.set()
            self.release.wait(30)
            return self.fault != "stop"
        return tag == self.fault


def exercise(args):
    with TemporaryDirectory(prefix="recovery-") as work, ExitStack() as stack:
        root = Path(work)
        address, origin, env = issuance_runs.host_environment(args, root, stack)
        env.update(hosted.operator(recovery=True, reconcile=True))
        service = stack.enter_context(launch("enquiry", args.bin_dir, args.postgres_bin_dir, hook_origin=origin))
        flow = args.bin_dir / "flow"
        project = licensing.authored(root, PRODUCTS / "flow/examples/enquiry", service, flow)
        digest = licensing.report(flow, "build", project, "--output", root / "package")["digest"]
        if args.expected_digest:
            assert args.expected_digest == digest
        config, roles, hook = hosted.installation("enquiry", service, project, env, None)
        # Keep the read in flight beyond the host's graceful shutdown window.
        config["providers"]["register"]["operations"]["read"]["attemptTimeoutMilliseconds"] = 30000
        host = issuance_runs.create_host(args, root, env, address, origin, hook, roles, digest)
        settings = read(root / "runtime.yaml")
        settings["clients"]["supervisor"]["scopes"]["flow:withdraw"] = "withdraw"
        settings["clients"]["supervisor"]["scopes"]["flow:reconcile"] = "reconcile"
        write(root / "runtime.yaml", settings)
        loss = Loss()
        for alias, routes in (("register", REGISTER), ("offices", OFFICE)):
            provider = config["providers"][alias]
            provider["endpoint"] = stack.enter_context(transport(provider["endpoint"], routes, loss))
        write(root / "installation.yaml", config)
        host.cli("migrate")
        plan = host.cli("plan")
        host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
        db = stack.enter_context(psycopg.connect(env["DATABASE"], sslmode="verify-full",
                                                sslrootcert=root / "ca.pem", autocommit=True,
                                                options="-c default_transaction_read_only=on"))
        assert db.pgconn.ssl_in_use

        def submit(index, fault):
            loss.events.clear()
            loss.hold.clear()
            loss.release.clear()
            loss.fault = fault
            register_runs.file_renewal(service, f"R-{100 + index}", "retail", "2028-01-31")
            _, reference, _ = hosted.committed_record(service, hook["eventType"], index)
            return host.admitted(reference)

        def effect(run, step):
            return db.execute("SELECT phase, attempts FROM registry_flow.flow_effects "
                              "WHERE run_id=%s AND step=%s", (run["run"], step)).fetchone()

        def recheck(run, expected_reason):
            command = dict(action="reconcile", commandId=str(uuid4()), reasonCode="incident",
                           expectedRevision=host.status(run)["revision"])
            headers = {"Authorization": "Bearer " + host.env["RECONCILER"]}
            result = exchange(host.origin, run["statusLink"] + "/commands", headers,
                              method="POST", body=command)[1]
            assert result["reason"] == "reconciling"
            wait_for(lambda: host.status(run)["state"] == "blocked" or loss.counts()["read"] > 3, 30)
            assert loss.counts()["read"] == 3, loss.counts()
            assert host.status(run)["reason"] == expected_reason

        with hosted.serving(host.command, env, origin):
            for index, fault in enumerate(("stop", "stop-lost")):
                stopped = submit(index, fault)
                assert loss.hold.wait(60)
                withdraw(host, stopped)
                loss.release.set()
                host.completed(stopped, "withdrawn", None, terminal="cancelled")
                assert effect(stopped, "read") == ("closed", 1), effect(stopped, "read")
                assert db.execute("SELECT evidence, output FROM registry_flow.flow_effects "
                                  "WHERE run_id=%s AND step='read'", (stopped["run"],)).fetchone() == (
                                      {"condition": "read-stopped"}, None)
                assert loss.counts()["read"] == 1 and not loss.counts()["create"]

            exhausted = submit(2, "read")
            wait_for(lambda: host.status(exhausted)["state"] == "blocked", 60)
            assert host.status(exhausted)["reason"] == "attempts-exhausted"
            assert effect(exhausted, "read") == ("reserved", 3)
            assert loss.counts()["read"] == 3
            loss.fault = None
            recheck(exhausted, "attempts-exhausted")
            # Expire only this run's recovery window in the disposable Flow database.
            with psycopg.connect(env["DATABASE"], sslmode="verify-full", sslrootcert=root / "ca.pem") as clock:
                assert clock.execute("UPDATE registry_flow.flow_effects SET recovery_until=clock_timestamp() "
                                     "WHERE run_id=%s AND step='read'", (exhausted["run"],)).rowcount == 1
            recheck(exhausted, "recovery-expired")

            unsent = submit(3, "policy")
            wait_for(lambda: effect(unsent, "inspect") in (("unsent", 1), ("unknown", 1)), 60)
            assert effect(unsent, "inspect") == ("unsent", 1), effect(unsent, "inspect")
            assert host.status(unsent)["reason"] == "attempts-exhausted"
            assert loss.counts()["create"] == loss.counts()["lookup"] == 0

            interrupted = submit(4, "restart")
            assert loss.hold.wait(60)
        assert effect(interrupted, "read") == ("reserved", 1), effect(interrupted, "read")
        loss.fault = "create"
        loss.release.set()
        with hosted.serving(host.command, env, origin):
            wait_for(lambda: effect(interrupted, "inspect") == ("accepted", 1), 100)
            assert effect(interrupted, "read") == ("confirmed", 2), (effect(interrupted, "read"), loss.counts())
            assert loss.counts()["read"] == 2 and loss.counts()["create"] == 1 and loss.lookup_checks >= 4
            [(key, status)] = [(k, s) for tag, k, _, s in loss.events if tag == "create"]
            assert key and status == 201
            assert ("lookup", key, 200) in [(tag, k, s) for tag, k, _, s in loss.events]
            hosted.check_delivery(service)
            print("Verified bounded read recovery, withdrawal, unsent policy failure and receipt-only recovery")


if __name__ == "__main__":
    exercise(reading_runs.arguments())

# SPDX-License-Identifier: Apache-2.0
"""Recover a saved message after interruption on both acceptance and delivery paths."""
import argparse
from collections import Counter
from contextlib import ExitStack
from datetime import datetime, timezone
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory

import psycopg

import delivery_loss
import delivery_outcomes
import delivery_runs as delivery
import hosted
from projects import read, write
from receiver import wait_for
from services import database


class LostReplies(delivery_loss.Evidence):
    hold_reports = False

    def drop_reply(self, tag, status, path, request, reply):
        # A saved ID alone cannot stand in for a live status read.
        return 200 <= status < 300 and (tag == "send" or (
            tag == "report-read" and (self.hold_reports or self.counts()[tag] == 1)))

    def counts(self):
        return Counter(tag for tag, *_ in self.events)


def occurrence_sms(root):
    """Use the same SMS template, directory and owner as the original procedure."""
    journey = delivery.build_project(root, "sms")
    for path in [root / "flow.yaml", *(root / "contracts/providers").glob("*.json")]:
        document = read(path)
        document["apiVersion"] = document["apiVersion"].replace("/v1alpha1", "/v1alpha2")
        del document["capabilityVersion"]
        if "operations" in document:
            [notice] = document["operations"]["deliver"]
            notice["recovery"]["settlement"] = "by-key"
            journey.providers["outbox"]["deliver"] = [notice]
        write(path, document)
    return journey


def restart_after_loss(worker, next_worker, evidence, gateway, service):
    wait_for(lambda: evidence.counts()["report-read"] >= 1, 60)
    if evidence.hold_reports:
        # Keep polling on schedule while the relay withholds reports. Only
        # the original send deadline should elapse during this wait.
        [(msg, _)] = wait_for(lambda: gateway.requests, 60)
        expires = datetime.fromisoformat(delivery.message(service, msg)["expiresAt"])
        wait_for(lambda: datetime.now(timezone.utc) >= expires, 65)
    worker.close()
    reports_before_restart = evidence.counts()["report-read"]
    evidence.hold_reports = False
    worker.enter_context(next_worker)
    return reports_before_restart


def exercise(args, case, *, occurrences=False):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    with TemporaryDirectory(prefix="late-report-") as private, ExitStack() as stack:
        root = Path(private)
        journey = (occurrence_sms(root / "flow") if occurrences
                   else delivery.build_project(root / "flow", case))
        db = stack.enter_context(database(root, args.postgres_bin_dir))
        # Use the short send deadline with a gateway that accepts the
        # message immediately and waits for our authenticated callback.
        service = stack.enter_context(delivery.owners(args.bin_dir, args.postgres_bin_dir,
                                                       "delivery-expired" if case == "sms" else None))
        if case == "sms":
            gateway = stack.enter_context(delivery_outcomes.provision(service, root, "late-report"))
        evidence = LostReplies()
        evidence.hold_reports = occurrences
        origin = service.origins["messaging"]
        relay = stack.enter_context(delivery_loss.transport(origin, delivery_loss.MESSAGING, evidence))
        env = {name: os.environ[name] for name in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
               if name in os.environ}
        env.update(hosted.operator(documents=True), DATABASE=db["RSTACK_DEV_DATABASE_URL"],
                   CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
        service.origins["messaging"] = relay
        host, _ = delivery.hosted_setup(args, service, root, env, journey, None, stack)
        service.origins["messaging"] = origin
        worker = stack.enter_context(ExitStack())
        if case == "mail":
            # Interrupt only the first parent confirmation, after the child
            # receipt commits. Sequence advances survive transaction failure.
            with psycopg.connect(env["DATABASE"], sslmode="verify-full",
                                 sslrootcert=db["RSTACK_DEV_DATABASE_CA"]) as conn:
                conn.execute("CREATE SEQUENCE registry_flow.acceptance_writes")
                conn.execute(
                    "ALTER TABLE registry_flow.flow_delivery_attempts ADD CONSTRAINT interrupt_once "
                    "CHECK (CASE WHEN receipt->>'status' = 'accepted' "
                    "THEN nextval('registry_flow.acceptance_writes') > 1 ELSE true END)")
            worker.enter_context(hosted.serving(host.command, env, host.origin))
            output = delivery.submit(host, journey.process, delivery.values(journey, None))
            assert delivery.message(service, output["message"])["channel"] == "email"
            evidence.verify(case)
            counts = evidence.counts()
            assert counts["send-read"] == 1 and counts["report-read"] == 2, counts
            return
        worker.enter_context(hosted.serving(host.command, env, host.origin))

        reports_before_restart = 0

        def restart():
            nonlocal reports_before_restart
            reports_before_restart = restart_after_loss(
                worker, hosted.serving(host.command, env, host.origin), evidence, gateway, service)

        def observe(admission):
            [(msg, text)] = wait_for(lambda: gateway.requests, 60)
            assert text == "Reminder Atlas 2"
            wait_for(lambda: evidence.counts()["report-read"] >= reports_before_restart + 2, 60)
            assert evidence.counts()["send-read"] == 1, evidence.counts()
            with psycopg.connect(env["DATABASE"], sslmode="verify-full",
                                 sslrootcert=db["RSTACK_DEV_DATABASE_CA"],
                                 options="-c default_transaction_read_only=on") as conn:
                deadline, identity, attempts, scoped = conn.execute(
                    "SELECT (acceptance->>'availableUntil')::timestamptz, "
                    "acceptance #>> '{binding,receipt,receipt,id}', attempts, occurrence_id IS NOT NULL "
                    "FROM registry_flow.flow_effects WHERE run_id=%s AND "
                    "(step='notify' OR request #>> '{protected,step}'='notify')",
                    (admission["run"],)).fetchone()
            assert scoped == occurrences
            view = delivery.message(service, msg)
            assert identity == msg and attempts == 1 and view["status"] == "submitted"
            assert deadline == datetime.fromisoformat(view["expiresAt"])
            assert datetime.fromisoformat(view["acceptedAt"]) < deadline
            wait_for(lambda: datetime.now(timezone.utc) >= deadline, 65)
            if occurrences:
                # The recovered submission remains pending across another restart.
                worker.close()
                worker.enter_context(hosted.serving(host.command, env, host.origin))
            before = evidence.counts()["report-read"]
            wait_for(lambda: evidence.counts()["report-read"] > before, 15)
            delivery_outcomes.callback(service, gateway, "delivered")
            result = host.completed(admission, "completed", None)
            report = delivery.message(service, msg)
            assert report["status"] == "delivered" and datetime.fromisoformat(report["reportedAt"]) >= deadline
            assert host.output(result) == {"message": msg}
            assert len(gateway.requests) == 1
            evidence.verify("sms")
            assert evidence.counts()["send-read"] == 1, evidence.counts()

        delivery.submit(host, journey.process, delivery.values(journey, None), restart, observe)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--flow-bin-dir", required=True, type=Path)
    parser.add_argument("--postgres-bin-dir", required=True, type=Path)
    options = parser.parse_args()
    for fixture in ("mail", "sms"):
        exercise(options, fixture)
    exercise(options, "sms", occurrences=True)

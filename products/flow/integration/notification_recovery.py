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
import formal_return as filing
import hosted
import renewal_sites
from projects import read, write
from receiver import wait_for
from services import database


NOTIFY = "(step='notify' OR request #>> '{protected,step}'='notify')"


class LostReplies(delivery_loss.Evidence):
    hold_reports = False

    def drop_reply(self, tag, status, path, request, reply):
        # A saved ID alone cannot stand in for a live status read.
        return 200 <= status < 300 and (tag == "send" or (
            tag == "report-read" and (self.hold_reports or self.counts()[tag] == 1)))

    def counts(self):
        return Counter(tag for tag, *_ in self.events)


def occurrence_sms(root, binaries, scenario):
    """Keep the real correction template and shorten only Notifications’ send window."""
    source = filing.notifications(root, binaries, scenario)
    path = source / "notifications.yaml"
    model = read(path)
    model["senderProfiles"]["counter"]["defaultExpirySeconds"] = 60
    write(path, model)
    return source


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


def next_report(conn, run):
    """Seconds until a stopped worker's successor may ask for the report again.

    A stop can interrupt a poll. Its reservation stays until it expires.
    """
    (seconds,) = conn.execute(
        "SELECT greatest(0, extract(epoch FROM greatest(leased_until, next_check) - clock_timestamp())) "
        f"FROM registry_flow.flow_effects WHERE run_id=%s AND {NOTIFY}", (run,)).fetchone()
    return float(seconds)


def exercise(args, case, *, occurrences=False):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    with TemporaryDirectory(prefix="late-report-") as private, ExitStack() as stack:
        root = Path(private)
        # Use the short send deadline with a gateway that accepts the
        # message immediately and waits for our authenticated callback.
        if occurrences:
            assert case == "sms"
            service = stack.enter_context(delivery.owners(args.bin_dir, args.postgres_bin_dir, prepare=occurrence_sms))
        else:
            journey = delivery.build_project(root / "flow", case)
            db = stack.enter_context(database(root, args.postgres_bin_dir))
            service = stack.enter_context(delivery.owners(args.bin_dir, args.postgres_bin_dir,
                                                          "delivery-expired" if case == "sms" else None))
        if case == "sms":
            gateway = stack.enter_context(delivery_outcomes.provision(service, root, "late-report"))
        evidence = LostReplies()
        evidence.hold_reports = occurrences
        origin = service.origins["notifications"]
        relay = stack.enter_context(delivery_loss.transport(origin, delivery_loss.NOTIFICATIONS, evidence))
        service.origins["notifications"] = relay
        if occurrences:
            # The occurrence worker requires an owner-backed notice. Exercise
            # the signed BReg filing and the Casework release that authorizes it.
            channel = renewal_sites.Renewal()
            owners, _, host, pin, rules, record = filing.prepare(
                args, root, stack, channel, renewal_sites.LostVisit(), sms=service)
            env = host.env
        else:
            env = {name: os.environ[name] for name in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
                   if name in os.environ}
            env.update(hosted.operator(documents=True), DATABASE=db["RSTACK_DEV_DATABASE_URL"],
                       CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
            host, _ = delivery.hosted_setup(args, service, root, env, journey, None, stack)
        service.origins["notifications"] = origin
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

        def readonly(**options):
            return psycopg.connect(env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
                                   options="-c default_transaction_read_only=on", **options)

        def observe(admission, expected="Reminder Atlas 2"):
            [(msg, text)] = wait_for(lambda: gateway.requests, 60)
            assert text == expected
            wait_for(lambda: evidence.counts()["report-read"] >= reports_before_restart + 2, 60)
            assert evidence.counts()["send-read"] == 1, evidence.counts()
            with readonly() as conn:
                deadline, identity, attempts, scoped = conn.execute(
                    "SELECT (acceptance->>'availableUntil')::timestamptz, "
                    "acceptance #>> '{binding,receipt,receipt,id}', attempts, occurrence_id IS NOT NULL "
                    f"FROM registry_flow.flow_effects WHERE run_id=%s AND {NOTIFY}",
                    (admission["run"],)).fetchone()
            assert scoped == occurrences
            view = delivery.message(service, msg)
            assert identity == msg and attempts == 1 and view["status"] == "submitted"
            assert deadline == datetime.fromisoformat(view["expiresAt"])
            assert datetime.fromisoformat(view["acceptedAt"]) < deadline
            wait_for(lambda: datetime.now(timezone.utc) >= deadline, 65)
            earliest = 0
            if occurrences:
                # The recovered submission remains pending across another restart.
                worker.close()
                with readonly() as conn:
                    earliest = next_report(conn, admission["run"])
                worker.enter_context(hosted.serving(host.command, env, host.origin))
            before = evidence.counts()["report-read"]
            wait_for(lambda: evidence.counts()["report-read"] > before, earliest + 15)
            delivery_outcomes.callback(service, gateway, "delivered")
            result = host.completed(admission, filing.RETURN if occurrences else "completed", None)
            report = delivery.message(service, msg)
            assert report["status"] == "delivered" and datetime.fromisoformat(report["reportedAt"]) >= deadline
            assert host.output(result) == ({} if occurrences else {"message": msg})
            assert len(gateway.requests) == 1
            evidence.verify("sms")
            assert evidence.counts()["send-read"] == 1, evidence.counts()

        if occurrences:
            ledger = stack.enter_context(readonly(autocommit=True))
            filed, display = filing.submit(owners, record, 2, None)
            _, reference, _ = hosted.committed_record(owners, host.hook["eventType"], 0)
            admission = host.admitted(reference)
            before = filing.register.inspect_licence(owners, record)
            held = filing.claim(owners, host, ledger, admission, "licensing", "staff", pin, filed, display, None)
            decision, result = filing.decide(held, rules, 1, 1)
            restart()
            observe(admission, filing.notice(decision))
            rows = filing.effects(ledger, admission["run"], True)
            output = rows["outbox.deliver"][3]
            assert output == {"status": "delivered", "message": gateway.requests[0][0]}
            filing.check_registry(owners, before, result, channel, rows.get("register.action"))
        else:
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

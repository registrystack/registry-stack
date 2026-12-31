# SPDX-License-Identifier: Apache-2.0
"""Check shared render custody and certificate recovery without a repeated mutation on loopback."""
import argparse
from collections import Counter
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
from tempfile import NamedTemporaryFile, TemporaryDirectory
from unittest.mock import patch

import psycopg

import delivery_loss
import delivery_runs as delivery
import hosted
from services import database, exchange
from verifier import REJECT, verified_store


def project(root):
    journey = delivery.Journey("membership_twice")
    journey.render("compose", delivery.LETTER)
    journey.store("keep", "compose")
    journey.store("preserve", "compose")
    journey.end("completed", document="keep.document", version="keep.version",
                copy="preserve.document", edition="preserve.version")
    journey.write(root)
    return journey


def mutations(events, *, stored, issued=0):
    """Match successful lost replies to exact owner reads without logging bodies."""
    counts = Counter(op for op, *_ in events)
    for name, total in (("reserve", stored), ("upload", stored), ("grant", issued), ("send", issued)):
        assert counts[name] == total, counts
        seen = set()
        for index, (tag, key, body, code) in enumerate(events):
            if tag != name:
                continue
            assert key and key not in seen and 200 <= code < 300
            seen.add(key)
            later = events[index + 1:]
            if tag == "upload":
                assert any(op == "document-read" and status == 200 for op, _, _, status in later)
            else:
                assert (tag + "-read", key, body, 200) in later
    print("Owner calls after reply loss", dict(counts), flush=True)


def check_attempts(rows):
    """Compare each step with its audited sends and its receipts at Document Store."""
    print("Attempts, audited sends, store requests and receipts",
          {step: (attempts, sent, asked, received) for step, attempts, _, sent, asked, received in rows}, flush=True)
    assert sorted(step for step, *_ in rows) == [
        "allow", "compose", "keep", "notify", "preserve", "represent", "summarize"]
    for step, attempts, phase, sent, asked, received in rows:
        assert phase == "confirmed" and sent == attempts, step
        if step in ("keep", "preserve"):
            # The reservation and the upload each lost their reply. A lookup settles
            # the reservation before the next attempt sends the upload. The restart can
            # use up one attempt between the two. The contract allows three.
            assert attempts in (2, 3), (step, attempts)
            assert (asked, received) == (2, 2), (step, asked, received)
        else:
            assert attempts == 1, (step, attempts)


def check_journal(host, run, *, resumed=False):
    """Read only this disposable run. A terminal receipt must not retain PDF bytes."""
    with NamedTemporaryFile(mode="w") as ca:
        ca.write(host.env["CA"])
        ca.flush()
        with psycopg.connect(host.env["DATABASE"], sslmode="verify-full", sslrootcert=ca.name,
                             options="-c default_transaction_read_only=on") as db:
            assert db.pgconn.ssl_in_use
            assert db.execute(
                "SELECT count(*), count(f.content), count(f.cleared_at) "
                "FROM registry_flow.flow_delivery_content f "
                "JOIN registry_flow.flow_delivery_children c ON c.child_key=f.operation_key "
                "JOIN registry_flow.flow_effects e ON e.operation_key=c.parent_key "
                "WHERE e.run_id=%s", (run,)).fetchone() == ((2, 0, 2) if resumed else (1, 0, 1))
            assert db.execute(
                "SELECT count(*) FROM registry_flow.flow_effects "
                "WHERE run_id=%s AND (request::text || coalesce(output::text,'') || "
                "coalesce(evidence::text,'')) ~ %s", (run, "(%PDF-|JVBERi0)")).fetchone() == (0,)
            if resumed:
                check_attempts(db.execute(
                    "SELECT e.request #>> '{call,step}', e.attempts, e.phase, "
                    "(SELECT count(*) FROM registry_flow.flow_audit_intents i WHERE i.run_id=e.run_id "
                    "AND i.action='owner-attempt' AND i.detail->>'key'=e.step), "
                    "s.asked, s.received FROM registry_flow.flow_effects e CROSS JOIN LATERAL ("
                    "SELECT count(*) AS asked, count(nullif(a.receipt, 'null'::jsonb)) AS received "
                    "FROM registry_flow.flow_delivery_children c "
                    "JOIN registry_flow.flow_delivery_attempts a ON a.operation_key=c.child_key "
                    "WHERE c.parent_key=e.operation_key) s WHERE e.run_id=%s", (run,)).fetchall())


def exercise(args):
    with TemporaryDirectory(prefix="render-reuse-") as private, ExitStack() as stack:
        root = Path(private)
        journey = project(root / "flow")
        db = stack.enter_context(database(root, args.postgres_bin_dir))
        service = stack.enter_context(delivery.owners(args.bin_dir, args.postgres_bin_dir))
        env = {name: os.environ[name] for name in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
               if name in os.environ}
        env.update(hosted.operator(documents=True), DATABASE=db["RSTACK_DEV_DATABASE_URL"],
                   CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
        verdicts = stack.enter_context(verified_store(service, root, expected="Membership"))
        letter = delivery.reference_pdf(service, delivery.LETTER)
        options = argparse.Namespace(**vars(args), case="archive", loss=True)
        host, loss = delivery.hosted_setup(options, service, root, env, journey, stack)
        worker = stack.enter_context(ExitStack())

        def restart():
            worker.close()
            worker.enter_context(hosted.serving(host.command, env, host.origin))

        def submit(key, name, outcome):
            path = "/v1/flows/" + journey.process + "/runs"
            headers = {"Authorization": "Bearer " + env["INTAKE"], "Idempotency-Key": key}
            body = dict(delivery.values(journey), name=name)

            def begin():
                return exchange(host.origin, path, headers, method="POST", body=body, expected=(202,))[1]

            admission = begin()
            assert begin() == admission
            if outcome == "completed":
                assert loss.interrupted.wait(timeout=60)
                restart()
            status = host.completed(admission, outcome, None)
            assert begin() == admission
            output = host.output(status)
            delivery.reject_leaks([admission, status, output], name, delivery.PHONE, delivery.APPLICATION)
            check_journal(host, admission["run"])
            return output

        restart()
        output = submit("approved", delivery.SUBJECT, "completed")
        assert output["document"] != output["copy"] and output["version"] != output["edition"]
        for doc, version in (("document", "version"), ("copy", "edition")):
            delivery.verify_doc(service, output[doc], output[version], letter, verdicts)
            delivery.download(service, output[doc], output[version], "documents-staff", expected=(404,))
        mutations(loss.events, stored=2)
        assert [body for tag, _, body, _ in loss.events if tag == "upload"] == [delivery.digest(letter)] * 2
        offset = len(loss.events)
        assert submit("rejected", REJECT, "keep_rejected") == {}
        mutations(loss.events[offset:], stored=1)
        documents = service.request("documents", "/v1/documents", "documents-reader")[1]
        assert not documents.get("nextCursor")
        states = Counter(item["version"]["status"] for item in documents["items"])
        assert states == {"ready": 2, "rejected": 1}
        assert verdicts[-1][1] == "rejected" and delivery.inbox(service) == []
        print("Verified two independent versions, one rejected branch and no staged bytes", flush=True)


def certificate_loss(args):
    """Lose mutation replies and the first report after both grants commit."""
    class CertificateLoss(delivery_loss.Evidence):
        lost_report = False

        def drop_reply(self, tag, status, path, request, reply):
            # The host has saved the queued message but the worker has
            # not seen its first status. Force recovery from the journal.
            if tag == "report-read" and status == 200 and not self.lost_report:
                self.lost_report = True
                return True
            return super().drop_reply(tag, status, path, request, reply)

    evidence = CertificateLoss()
    options = argparse.Namespace(**vars(args), case="combined", loss=True, scenario=None)
    submit = delivery.submit

    def verify(host, process, body, restart, observe):
        output = submit(host, process, body, restart, observe)
        reads = [tag for tag, _, _, code in evidence.events if code == 200]
        assert evidence.lost_report and reads.count("report-read") >= 2
        assert reads.count("send-read") == 1
        assert reads[:reads.index("report-read")].count("access-read") >= 2
        # The same admission must still refer to the recovered run.
        headers = {"Authorization": "Bearer " + host.env["INTAKE"], "Idempotency-Key": "request-21"}
        admission = exchange(host.origin, f"/v1/flows/{process}/runs", headers, method="POST",
                             body=body, expected=(202,))[1]
        assert host.output(host.completed(admission, "completed", None)) == output
        check_journal(host, admission["run"], resumed=True)
        return output

    with patch.object(delivery_loss, "Evidence", return_value=evidence), patch.object(delivery, "submit", verify):
        delivery.exercise(options)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=hosted.STACK / "target/debug")
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    parser.add_argument("--certificate-loss", action="store_true")
    args = parser.parse_args()
    args.flow_bin_dir = args.flow_bin_dir or args.bin_dir
    if not __debug__:
        parser.error("checks require Python assertions")
    if args.certificate_loss:
        certificate_loss(args)
    else:
        exercise(args)


if __name__ == "__main__":
    main()

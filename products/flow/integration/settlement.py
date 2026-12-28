# SPDX-License-Identifier: Apache-2.0
"""Stop the same installed renewal both before and after BReg commits."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading

import hosted
import occurrences as occurrence
import register_runs


class LostReply:
    """Deliver the original once or lose it, then lose the first actual settlement reply."""

    def __init__(self, commit):
        self.commit = commit
        self.waiting = threading.Event()
        self.release = threading.Event()
        self.digest = None
        self.committed = None
        self.settled = []
        self.dispatched = 0

    def before(self, key, raw):
        payload = json.loads(raw)
        original = payload.get("settleReceipt", payload)
        digest = hashlib.sha256(key.encode() + b"\0" +
                                json.dumps(original, sort_keys=True).encode()).digest()
        if self.digest is None:
            self.digest = digest
        assert digest == self.digest
        if "settleReceipt" in payload:
            assert self.waiting.is_set()
            return False
        assert "input" in payload
        self.dispatched += 1
        assert self.dispatched == 1
        if self.commit:
            return False
        self.waiting.set()
        assert self.release.wait(30)
        return True

    def after(self, raw, status, reply):
        assert status == 200
        answer = json.loads(reply)
        if "settleReceipt" in json.loads(raw):
            if self.commit:
                assert answer == self.committed
            else:
                assert answer == {"settlement": "prevented"}
            self.settled.append(answer)
            return len(self.settled) == 1
        assert answer["action"] == "renew_licence"
        self.committed = answer
        self.waiting.set()
        assert self.release.wait(30)
        return True


def exercise(args, commit):
    loss = LostReply(commit)
    with tempfile.TemporaryDirectory(prefix="flow-settlement-") as private, ExitStack() as stack:
        host, owners = occurrence.install(args, Path(private), stack, conditional=True, loss=loss)
        occurrence.office.staff_office(owners)
        policy = occurrence.licensing.policies(owners.source, owners.bin_dir)["licence_renewal"]
        db = stack.enter_context(occurrence.owner_database(owners))
        with hosted.serving(host.command, host.env, host.origin):
            record, reference, admission = occurrence.file(host, owners, 0)
            accepted = occurrence.pending(owners, record, policy, db)
            number, _, proposed = register_runs.CASES[0]
            display = dict(registrationNumber=number, currentExpiry=register_runs.CURRENT, newExpiry=proposed)
            decision = occurrence.office.decide(owners, policy, display, dict(type="approve", outcome="renew"))
            assert decision["requestId"] == accepted["requestId"]
            try:
                assert loss.waiting.wait(75), host.status(admission)["reason"]
                reply = occurrence.withdraw(host, admission)
                assert reply["reason"] == "withdrawal-pending" and reply["receipt"] is None
            finally:
                loss.release.set()
            final = host.completed(admission, "withdrawn", reference, terminal="cancelled")
            assert loss.dispatched == 1 and len(loss.settled) == 2
            expected = {"committed": 3} if commit else {"committed": 2, "prevented": 1}
            assert final["occurrences"]["byDisposition"] == expected
            assert host.output(final) == {}
            row = register_runs.inspect_licence(owners, record)
            assert int(row["revisionId"]) == (3 if commit else 2)
            assert row["domainData"]["currentExpiry"] == (proposed if commit else register_runs.CURRENT)
            with hosted.register_observer(owners) as db:
                receipts = db.execute(
                    "SELECT application_id::text FROM registry_internal.registry_immediate_action_applications "
                    "WHERE action_id='renew_licence'").fetchall()
                assert receipts == ([(loss.committed["applicationId"],)] if commit else [])
            print(f"Dispatches=1 close attempts=2 matching renewal applications={len(receipts)}", flush=True)
            hosted.check_delivery(owners)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("tests require assertions")
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"))
    args = parser.parse_args()
    args.flow_bin_dir = args.bin_dir
    args.expected_digest = None
    for committed in (False, True):
        exercise(args, committed)

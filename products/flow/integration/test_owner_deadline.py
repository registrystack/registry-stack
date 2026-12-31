# SPDX-License-Identifier: Apache-2.0
"""Run with --bin-dir, --postgres-bin-dir and --expiry-clock for the live deadline checks."""

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest

from delivery import reject_leaks
from permit_expiry import check_approval, check_expiry, shift
from permit_runs import (accepted_review, check_context, check_issued, check_review_kept, deadline, inspection,
                         pending, watched)
from permits import DAY, VENUE, check_projection, counter_action, read_application
from projects import read, write
from receiver import wait_for
from reviews import staff_queue
from services import STACK, launch


class DeadlineTests(unittest.TestCase):
    def test_owner_result_has_to_land_on_the_requested_instant(self):
        accepted = dict(requestId="request", submissionDigest="digest", subject=dict(id="one"),
                        policy=dict(id="street_event"))
        binding = dict(accepted=accepted, createdAt="2026-06-01T00:00:00Z", dueAt="2026-07-01T00:00:00Z")
        result = dict(accepted, status="expired", resultId="result", completedAt=binding["dueAt"])
        check_settlement(binding, result, 0)
        for change in (dict(completedAt="2026-07-01T00:00:00.000001Z"),
                       dict(completedAt="2026-06-30T23:59:59.999999Z"),
                       dict(status="approved", outcome="approved"), dict(requestId="other")):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                check_settlement(binding, dict(result, **change), 0)

    def test_clock_file_cannot_round_a_deadline(self):
        with tempfile.TemporaryDirectory() as root:
            stamp = Path(root) / "owner-clock"
            instant = datetime(2026, 6, 1, tzinfo=timezone.utc)
            freeze(stamp, instant)
            self.assertEqual(stamp.read_text(), "2026-06-01 00:00:00\n")
            for value in (instant.replace(microsecond=1), instant.replace(tzinfo=None)):
                with self.assertRaises(ValueError):
                    freeze(stamp, value)
                self.assertEqual(stamp.read_text(), "2026-06-01 00:00:00\n")


def freeze(stamp, instant):
    """Set just the disposable owners' existing clock fixture, with no rounding."""
    if instant.utcoffset() != timedelta(0) or instant.microsecond:
        raise ValueError("the clock fixture needs an exact whole UTC second")
    temporary = stamp.with_suffix(".new")
    temporary.write_text(instant.strftime("%Y-%m-%d %H:%M:%S\n"))
    temporary.replace(stamp)


def check_settlement(binding, result, seconds):
    due = datetime.fromisoformat(binding["dueAt"])
    assert due - datetime.fromisoformat(binding["createdAt"]) == timedelta(hours=720)
    assert datetime.fromisoformat(result["completedAt"]) == due + timedelta(seconds=seconds)
    if seconds < 0:
        check_approval(binding, result)
    else:
        check_expiry(binding, result)


@dataclass
class Review:
    record: str
    reference: str
    admission: dict
    task: str
    revision: int
    binding: dict

    @property
    def due(self):
        return datetime.fromisoformat(self.binding["dueAt"])

    def producer(self, owners, suffix, **options):
        path = "/v1/review-requests/" + self.binding["accepted"]["requestId"]
        return owners.request("casework", path + suffix, "permit-worker", **options)[1]

    def settle(self, owners, stamp, name, seconds):
        freeze(stamp, self.due - timedelta(seconds=1))
        self.producer(owners, "/expire", method="POST", body=self.binding, expected=(202,))
        self.producer(owners, "/result", expected=(202,))
        freeze(stamp, self.due + timedelta(seconds=seconds))
        if name == "settle":
            result = self.producer(owners, "/expire", method="POST", body=self.binding)
        else:
            decision = dict(decision=dict(type="approve", outcome="approved"))
            owners.request("casework", self.task + "/decisions", "staff", method="POST",
                           key="decide-" + name, revision=self.revision, body=decision,
                           expected=(204,) if seconds < 0 else (404,))
            result = self.producer(owners, "/result")
        check_settlement(self.binding, result, seconds)
        assert self.producer(owners, "/expire", method="POST", body=self.binding) == result
        assert self.producer(owners, "/result") == result
        print("Casework", name, result["status"], result["requestId"], result["resultId"],
              self.binding["createdAt"], self.binding["dueAt"], result["completedAt"], flush=True)
        return result


def file_order(owners, host, index):
    """Receive the original signed delivery while the owner's outbox clock runs."""
    form = dict(venue=VENUE, day=DAY)
    record = counter_action(owners, "save_draft", form, f"draft-{index}")["recordId"]
    submitted = counter_action(owners, "submit_application", dict(form, applicationId=record, socialLevel=3),
                               f"submit-{index}")
    assert submitted["revision"] == 2 and submitted["recordId"] == record
    delivery = wait_for(lambda: next((item for item in owners.events
                                      if json.loads(item[1])["data"]["recordId"] == record), None), 90)
    event = json.loads(delivery[1])
    assert event["source"] == host.hook["source"] and event["type"] == host.hook["eventType"]
    check_projection(event["data"], record, 2, None)
    return record, event["subject"]["recordReference"], delivery


def open_review(owners, host, filing, index, instant):
    import hosted
    from upgrade import deliver

    record, reference, delivery = filing
    admission = deliver(host, delivery)
    assert host.admitted(reference)["run"] == admission["run"]
    assert deliver(host, delivery) == admission
    task, = wait_for(lambda: [entry for entry in pending(owners) if entry["subject"]["id"] == record], 90)
    request = task["requestId"]
    path = "/v1/review-tasks/" + task["taskId"]
    claim = owners.request("casework", path + "/claim", "staff", method="POST",
                           key="claim-" + str(index), revision=task["revision"])[1]
    context = owners.request("casework", path + "/context", "staff")[1]
    check_context(context["context"]["snapshot"], "higher")
    assert context["subject"]["id"] == record and context["subject"]["version"] == "2"
    assert context["policy"] == hosted.POLICY
    receipt = owners.request("casework", "/v1/review-requests/" + request + "/acceptance", "permit-worker")[1]
    binding = deadline(receipt, request, hosted.POLICY, context["subject"])
    assert datetime.fromisoformat(binding["createdAt"]) == instant, (binding["createdAt"], instant)
    state = wait_for(lambda: accepted_review(host.status(admission)), 60)
    assert datetime.fromisoformat(state["checkExpectedAt"]) <= datetime.fromisoformat(binding["dueAt"])
    check_review_kept(host, admission, binding["dueAt"])
    return Review(record, reference, admission, path, claim["revision"], binding)


def exercise(owners, host, stamp):
    import hosted

    cases = (("before", -1), ("at", 0), ("settle", 0), ("after", 1))
    staff_queue(owners, "permits", "permit-office", ["staff"])
    filings = [file_order(owners, host, index) for index in range(len(cases))]
    print("Four signed BReg submissions received before fixing owner instants", flush=True)
    with hosted.serving(host.command, host.env, host.origin):
        work = []
        for index, filing in enumerate(filings):
            # Keep deadlines distinct while forwarding each signed delivery unchanged.
            instant = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(seconds=5)
            if work:
                instant = max(instant, datetime.fromisoformat(work[-1].binding["createdAt"]) + timedelta(seconds=2))
            freeze(stamp, instant)
            item = open_review(owners, host, filing, index, instant)
            assert not work or item.due > work[-1].due + timedelta(seconds=1)
            work.append(item)
        assert not inspection(owners)

    # Hold the worker offline while the real owner evaluates each deadline.
    # A decision on one request must leave each unrelated request pending.
    results = []
    for index, (name, seconds) in enumerate(cases):
        results.append(work[index].settle(owners, stamp, name, seconds))
        for other in work[index + 1:]:
            other.producer(owners, "/result", expected=(202,))
    assert len({result["resultId"] for result in results}) == len(cases)
    assert not pending(owners) and not inspection(owners)
    with hosted.serving(host.command, host.env, host.origin):
        receipts = set()
        for item, result in zip(work, results, strict=True):
            issued = result["status"] == "approved"
            final = host.completed(item.admission, "issued" if issued else "timed_out", item.reference)
            assert datetime.now(timezone.utc) < item.due
            reject_leaks(final, VENUE, DAY, "socialLevel")
            receipts.add(final["receipt"])
            assert item.producer(owners, "/result") == result
            accepted = item.producer(owners, "/acceptance")
            assert all(accepted[k] == v for k, v in item.binding.items())
            output = host.output(final)
            if issued:
                check_issued(inspection(owners), item.record, "higher", result, output["permit"])
            else:
                assert output == {} and read_application(owners, item.record)["status"] == "submitted"
        assert len(receipts) == len(cases) and len(inspection(owners)) == 1
        print("Four original owner results, one permit and three empty timeout outputs", flush=True)


def main(args):
    import hosted
    from issuance_runs import create_host, host_environment
    from upgrade import build

    if not __debug__:
        raise RuntimeError("deadline checks require assertions")
    with tempfile.TemporaryDirectory(prefix="deadline-") as work, ExitStack() as stack:
        root = Path(work)
        address, origin, env = host_environment(args, root, stack)
        project = watched(root, STACK / "products/flow/starters/permit-timed")
        package = build(args.bin_dir / "flow", project, root / "package", env)
        hosted.permit_digest(package, timed=True)
        stamp = root / "owner-clock"
        owners = stack.enter_context(launch("permits", args.bin_dir, args.postgres_bin_dir,
                                            test_clock=(args.expiry_clock, stamp)))
        config, roles, hook = hosted.installation("permits", owners, project, env, timed=True)
        host = create_host(args, root, env, address, origin, hook, roles, package)
        # Allow a planned worker outage while all four owner requests settle.
        runtime = root / "runtime.yaml"
        write(runtime, dict(read(runtime), maximumDelaySeconds=120))
        write(root / "installation.yaml", config)
        host.cli("migrate")
        plan = host.cli("plan")
        assert plan["packageDigest"] == package
        host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
        print("Activated permit-timed", package, plan["planDigest"], flush=True)
        print("Operations", json.dumps(plan["operations"]), flush=True)
        try:
            exercise(owners, host, stamp)
        finally:
            shift(stamp, 0)
    print("Flow, owners and database teardown passed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    parser.add_argument("--expiry-clock", type=Path, required=True)
    args = parser.parse_args()
    args.flow_bin_dir = args.bin_dir
    main(args)

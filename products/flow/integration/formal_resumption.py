# SPDX-License-Identifier: Apache-2.0
"""Run signed two-stage corrections with real Casework, Flow and BReg."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import re
import tempfile
from unittest.mock import patch

import psycopg

import formal_return as filing
from formal_return import office_policy as original_policy, POLICY, RETURN
import hosted
import human_runs as office
from projects import read, write
from receiver import wait_for
import register_runs as register
import renewal_sites
import signed_runs

CASES = ("resume", "changed", "excluded")


def office_policy(root):
    """Split the test office's work into eligibility and final authorization."""
    original_policy(root)
    location = root / "casework/casework.yaml"
    model = read(location)
    policy = model["reviewPolicies"][POLICY]
    review, = policy["stages"]
    check = dict(review, id="check", outcomes=["renew"])
    review["excludePreviousStageReviewers"] = True
    policy.update(stages=[check, review], resubmission="resume-at-returning-stage", correctable=["category"])
    write(location, model)
    return policy


def check_carried(rows, first, second, case):
    assert case in CASES
    expected = (0, "staff", first["requestId"], first["subject"]["digest"], second["subject"]["digest"])
    assert rows == ([expected] if case == "resume" else [])


def amend(owners, record, first, display, case):
    """Use the same clerk, record and filing time. The office named only category."""
    path = "/v1/actions/amend_renewal"
    target = dict(licenceId=record)
    conditions = owners.request("breg", path + "/target-conditions", "clerk", method="POST",
                                body=dict(input=target))[1]["preconditions"]
    expiry = "2029-01-31" if case == "changed" else display["proposedExpiry"]
    fields = dict(target, proposedExpiry=expiry, category="professional")
    command = dict(input=fields, preconditions=conditions)
    options = dict(method="POST", key="correct-category")
    receipt = owners.request("breg", path, "clerk", body=command, **options)[1]
    assert receipt == owners.request("breg", path, "clerk", body=dict(lookupReceipt=command), **options)[1]
    item = receipt["results"]["licence"]
    assert item["recordId"] == record and item["revision"] == 3
    route = f"/v1/records/licences/{record}?accessProfile=licensing_read"
    row = owners.request("breg", route, "read-worker")[1]["data"]
    binding = filing.identity(row, 3, first)
    corrected = {field: row["domainData"][field] for field in register.FILED}
    assert corrected == dict(display, category="professional", proposedExpiry=expiry)
    differences = {name for name in corrected if corrected[name] != display[name]}
    assert differences == ({"category", "proposedExpiry"} if case == "changed" else {"category"})
    return binding, corrected


def replace_staff(owners):
    """The earlier signer no longer serves the queue when the corrected filing arrives."""
    revision = owners.request("casework", "/v1/directory", "administrator")[1]["revision"]
    roster = [dict(issuer=signed_runs.ISSUER, subject=s) for s in ("relief", "deputy", "licensing-clerk")]
    result = owners.request("casework", "/v1/directory/teams/licensing-office", "administrator",
                            method="PUT", key="change-eligibility", revision=revision,
                            body=dict(staff=roster, supervisors=[], servedQueues=["licensing"]))[1]
    assert result["revision"] > revision


def approve_check(held):
    task = held.call("")
    assert (task["stageIndex"], task["stageId"]) == (0, "check")
    options = dict(method="POST", key="check-" + task["taskId"], revision=task["revision"],
                   body=dict(decision=dict(type="approve", outcome="renew")), expected=(204,))
    held.call("/decisions", **options)
    held.call("/decisions", **options)
    held.producer("/result", expected=(202,))


def check_predecessor(owners, key, body, result):
    """Replay the first accepted submission. A late withdrawal cannot replace its result."""
    route = "/v1/review-submissions/"
    digest = renewal_sites.submission_digest(body)
    assert digest == result["submissionDigest"]
    args = dict(method="POST", key=key, headers={"Registry-Review-Submission-Digest": digest})
    original = owners.request("casework", route + "work", office.WORKER, body=body, **args)[1]
    assert original["accepted"]["requestId"] == result["requestId"]
    selector = dict(producer="flow", source="licensing", policy=body["request"]["policy"])
    closed = owners.request("casework", route + "close", office.WORKER, body=selector, **args)[1]
    assert closed["disposition"] == "already-terminal" and closed["acceptance"] == original
    assert closed["result"] == result and closed["result"]["status"] == RETURN


def check_renewal(owners, before, result, channel, action):
    assert before["revisionId"] == result["subject"]["version"] == "3"
    assert before["domainData"]["status"] == "filed"
    assert channel.key == action[0] and len(channel.replies) == 1
    status, receipt = channel.replies[0]
    assert status == 200 and receipt["action"] == "renew_licence"
    assert receipt["applicationId"] == action[4]["applicationId"]
    values = channel.command["input"]
    assert values["approvalRequestId"] == result["requestId"] and values["approvalResultId"] == result["resultId"]
    assert values["licenceId"] == before["recordId"] and values["proposedExpiry"] == before["domainData"]["proposedExpiry"]
    after = register.inspect_licence(owners, before["recordId"])
    assert after["recordId"] == before["recordId"] and after["revisionId"] == "4"
    assert after["domainData"] == dict(before["domainData"], status="renewed", currentExpiry=values["proposedExpiry"],
                                       approvalRequestId=result["requestId"], approvalResultId=result["resultId"])


def office_history(owners, first, second, case):
    name = read(owners.source.parent / "casework/runtime.yaml")["identity"]["databaseId"]
    assert re.fullmatch(r"group-[0-9a-f]{12}", name)
    with psycopg.connect(owners.env["RSTACK_DEV_DATABASE_URL"], dbname="cw_" + name[6:],
                         sslmode="verify-full", sslrootcert=owners.env["RSTACK_DEV_DATABASE_CA"],
                         options="-c default_transaction_read_only=on") as db:
        assert db.pgconn.ssl_in_use and db.execute("SHOW transaction_read_only").fetchone() == ("on",)
        assert db.execute("SELECT count(*) FROM casework_review_requests").fetchone() == (2,)
        assert db.execute(
            "SELECT previous_request_id::text,previous_result_id::text,previous_digest,request_id::text "
            "FROM casework_review_successors"
        ).fetchall() == [(first["requestId"], first["resultId"], first["submissionDigest"], second["requestId"])]
        carried = db.execute(
            "SELECT stage_index,actor_subject,from_request_id::text,approved_digest,carried_digest "
            "FROM casework_review_carried_approvals WHERE request_id=%s", (second["requestId"],)).fetchall()
        check_carried(carried, first, second, case)
        resumed = db.execute(
            "SELECT detail->>'stageId' FROM casework_review_history WHERE kind='review-resumed-at-stage' "
            "AND request_id=%s", (second["requestId"],)).fetchall()
        assert resumed == ([("review",)] if case == "resume" else [])
        decisions = db.execute(
            "SELECT r.work_round,d.stage_index,d.actor_subject,d.decision FROM casework_review_decisions d "
            "JOIN casework_review_requests r USING(request_id) ORDER BY r.work_round,d.stage_index").fetchall()
        expected = [(1, 0, "staff", "approve"), (1, 1, "relief", RETURN)]
        if case != "resume":
            expected.append((2, 0, "deputy" if case == "excluded" else "staff", "approve"))
        expected.append((2, 1, "relief", "approve"))
        assert decisions == expected
        assert db.execute("SELECT count(*) FROM casework_review_tasks").fetchone() == (len(expected),)
        assert db.execute("SELECT count(*) FROM casework_review_results").fetchone() == (2,)
    print("Casework verified", len(carried), "carried approval(s),", len(expected), "fresh decisions and one successor.")


def exercise(args, case):
    with tempfile.TemporaryDirectory(prefix="formal-resumption-") as private, ExitStack() as stack:
        root = Path(private)
        channel, deliveries = renewal_sites.Renewal(), renewal_sites.LostVisit()
        # Select the test project and roster before native checks and activation.
        # No owner, transport response, policy digest or runtime observation is replaced.
        with patch.object(filing, "office_policy", office_policy), patch.dict(signed_runs.STAFF, {"deputy": "casework:staff"}):
            owners, sms, host, pin, rules, record = filing.prepare(args, root, stack, channel, deliveries)
        ledger = stack.enter_context(psycopg.connect(
            host.env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
            autocommit=True, options="-c default_transaction_read_only=on"))
        assert ledger.pgconn.ssl_in_use and ledger.execute("SHOW transaction_read_only").fetchone() == ("on",)
        stack.enter_context(hosted.serving(host.command, host.env, host.origin))
        results, runs, notices = [], set(), []
        print("Case", case, "office policy", pin["digest"])
        for number in (1, 2):
            if number == 1:
                filed, display = filing.submit(owners, record, 2, None)
            else:
                if case == "excluded":
                    replace_staff(owners)
                filed, display = amend(owners, record, filed, display, case)
            _, reference, revision = hosted.committed_record(owners, host.hook["eventType"], number - 1)
            assert revision == number + 1
            admission, = wait_for(lambda: [r for r in host.lookup(reference) if r["run"] not in runs], 90)
            runs.add(admission["run"])
            before = register.inspect_licence(owners, record)

            def claim(person):
                return filing.claim(owners, host, ledger, admission, "licensing", person, pin, filed, display, None)

            if number == 1 or case != "resume":
                check = claim("deputy" if number == 2 and case == "excluded" else "staff")
                approve_check(check)
                assert channel.key is None and register.inspect_licence(owners, record) == before
            review = claim("relief")
            task = review.call("")
            assert (task["stageIndex"], task["stageId"]) == (1, "review")
            if number == 1 or case != "resume":
                assert review.accepted == check.accepted and review.task != check.task
            if number == 2:
                assert review.accepted["requestId"] != results[0]["requestId"]
                assert review.accepted["subject"] == filed["subject"] and channel.key is None
                # An obsolete first round arriving under a fresh key cannot replace the successor.
                refusal = owners.request(
                    "casework", "/v1/review-submissions/work", office.WORKER, method="POST", key="late-first",
                    body=initial, headers={"Registry-Review-Submission-Digest": results[0]["submissionDigest"]},
                    expected=(409,))[1]
                assert refusal["code"] == "review.submission-conflict"
                review.producer("/result", expected=(202,))
            decision = (filing.changes(rules, ["category"]) if number == 1
                        else dict(type="approve", outcome="renew"))
            result = review.settle(decision)
            terminal = host.completed(admission, RETURN if number == 1 else "done", None)
            filing.check_private(terminal, decision)
            hosted.check_delivery(owners)
            effects = filing.effects(ledger, admission["run"], number == 1)
            key, proof, accepted, output, evidence = effects["offices.review"]
            assert accepted == review.accepted and evidence["result"] == result
            assert deliveries.keys == ([key] if number == 1 else [requester, key])
            if number == 1:
                work, requester, initial = proof["workId"], key, evidence["request"]
            filing.check_submission(evidence["request"], proof, result, filed, display, number,
                                    results[0] if results else None, work, requester)
            filing.check_projection(output, result)
            results.append(result)
            if number == 1:
                filing.check_release(decision, result)
                filing.check_registry(owners, before, result, channel, None)
                filing.verify_notice(sms, notices, decision, effects["outbox.deliver"][3])
                check_predecessor(owners, key, initial, result)
            else:
                assert result["status"] == "approved" and result["resultId"] != results[0]["resultId"]
                check_renewal(owners, before, result, channel, effects["register.action"])
                office_history(owners, *results, case)
            assert {r["run"] for r in host.lookup(reference)} == runs
        assert len(runs) == 2 and len(notices) == 1
    print("Formal resumption", case, "passed. One guarded renewal after fresh final approval.")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.getenv("FLOW_PG_BIN"))
    parser.add_argument("--expected-digest")
    parser.add_argument("--scenario", choices=CASES)
    args = parser.parse_args()
    if not args.postgres_bin_dir:
        parser.error("set FLOW_PG_BIN or --postgres-bin-dir")
    args.flow_bin_dir = (args.flow_bin_dir or args.bin_dir).resolve()
    args.bin_dir, args.postgres_bin_dir = args.bin_dir.resolve(), args.postgres_bin_dir.resolve()
    for case in (args.scenario,) if args.scenario else CASES:
        exercise(args, case)

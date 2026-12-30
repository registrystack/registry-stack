# SPDX-License-Identifier: Apache-2.0
"""Drive the checked two-site renewal on disposable Flow, Casework and BReg hosts."""

import argparse
import json
import os
import re
import tempfile
import threading
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import psycopg

import filing_order
import group_register
import group_runs
import hosted
import human_runs as office
import issuance_runs
import licensing
import permit_loss
import register_loss
import register_runs as register
import rich_reviews as reviews
import signed_runs
import successor
from delivery import reject_leaks
from permit_expiry import shift
from projects import PRODUCTS, read, write
from receiver import wait_for
from services import exchange, launch
from test_owner_deadline import freeze

SOURCE = PRODUCTS / "flow/examples/renewal-sites"
DELAYED = ("revisit", "exhausted", "revisit-amended")
CORRECTED = "2030-07-29"


def question(policy, pin):
    assert policy["purpose"] == "answer" and policy["version"] == pin["version"] == "1"
    assert all(o["settlement"] == "answered" for o in policy["outcomes"].values())
    human = dict(producerId="flow", source="licensing", subjectType="licence", policy=pin,
                 subject="subject", initiatorIssuer=signed_runs.ISSUER, initiatorClaim="sub",
                 display={k: k for k in policy["displaySchema"]["properties"]}, outcome="finding",
                 outcomes={k: dict(settlement=o["settlement"], code="answered")
                           for k, o in policy["outcomes"].items()})
    return dict(settings=dict(office="licensing", policy=pin["id"], version=pin["version"]), human=human)


def configuration(owners, project, env, pins):
    # Reuse the separately provisioned office's grants, audience and register
    # variants. This decision uses answer roles, with no signed file or form.
    config, roles, hook = hosted.installation("renewal-files", owners, project, env, None)
    config["hooks"] = dict(renewal=hook)
    breg = config["providers"]["register"]["operations"]
    [lookup] = breg["read"]["variants"]
    meta = dict(id=lookup["register"]["source"], revision=lookup["register"]["registryRevision"])
    breg["read"]["variants"].append(group_register.sites_variant(meta))
    [action] = breg["action"]["variants"]
    approval = action["register"]["action"]["approval"]
    del approval["resultFields"], approval["resultFiles"]
    assert approval["policy"] == pins["licence_renewal"] and "answers" not in approval

    offices = config["providers"]["offices"]
    assert offices["audience"] == signed_runs.AUDIENCE
    policies = read(owners.source / "casework/casework.yaml")["reviewPolicies"]
    review = office.human_variant(pins["licence_renewal"])
    review["human"]["initiatorIssuer"] = signed_runs.ISSUER
    ops = offices["operations"]
    ops["review"]["variants"] = [review]
    choices = [question(policies[name], pins[name]) for name in ("check_file", "visit")]
    ops["ask"] = dict(ops["review"], variants=choices)
    return config, roles, hook


def check_step(actual, expected, contract, digest, pins):
    ref = expected["reference"]
    alias, op = ref.split(".")
    profiles = dict(read="licensing_read", action="licensing_write",
                    ask="licensing_producer", review="licensing_producer")
    assert actual["operation"] == ref and actual["serviceRole"] == office.WORKER
    assert actual["provider"] == contract["provider"] and actual["profile"] == profiles[op]
    assert actual["providerDigest"] == digest
    [variant] = [v for v in contract["operations"][op] if v["settings"] == expected["settings"]]
    for key in ("settings", "native", "recovery"):
        assert actual[key] == variant[key], (ref, key)
    assert actual["inputBindings"] == expected["inputs"]
    assert actual["inputFields"] == variant["inputs"] and actual["outputFields"] == variant["outputs"]
    assert actual["native"]["project"] == "licensing"
    if alias == "offices":
        settings = actual["settings"]
        assert pins[settings["policy"]] == dict(id=settings["policy"], version=settings["version"],
                                               digest=actual["native"]["revision"])
    if op != "read":
        assert actual["recovery"]["settlement"] == "by-key"


def check_plan(plan, tested, config, pins):
    checked = tested["plan"]
    assert plan["packageDigest"] == tested["digest"] and plan["interpreterVersion"] == "2.1.0"
    assert plan["eventTriggers"] == ["renewal"] and config["hooks"]["renewal"]["provider"] == "register"
    assert set(plan["operations"]) == {"register.read", "register.action", "offices.ask", "offices.review"}
    assert plan["processes"].keys() == checked["processes"].keys()
    for name, process in checked["processes"].items():
        steps = plan["processes"][name]["steps"]
        calls = {k: v for k, v in process["steps"].items() if v["kind"] in ("service", "user")}
        assert steps.keys() == calls.keys()
        for step, expected in calls.items():
            alias = expected["reference"].split(".")[0]
            digest = checked["providerDigests"][alias]
            assert config["providers"][alias]["expectedDigest"] == digest
            check_step(steps[step], expected, checked["contracts"][alias], digest, pins)
    roles = plan["processes"]["renewal"]["steps"]["decide"]["native"]["answerRoles"]
    assert set(roles) == {"file", "sites"}
    assert roles["file"]["policy"] == pins["check_file"] and roles["sites"]["policy"] == pins["visit"]


def install(args, root, stack, channel, stamp, loss=None):
    if stamp:
        address, origin, env = issuance_runs.host_environment(args, root, stack,
                                                             test_clock=(args.expiry_clock, stamp))
        env.update(hosted.operator(wake=True))
    else:
        address, origin, env = issuance_runs.host_environment(args, root, stack)
    if args.scenario == "owner-schema":
        env.update(hosted.operator(reconcile=True))
    candidate = None
    if args.scenario == "revisit-amended":
        candidate = root
        source = root / "owners"
        group_runs.project(source, origin, args.bin_dir)
        filing_order.amendable(source)
        # The same filed record changes in place. As in file_currency, only
        # entering filed status starts a run, so this isolates the old timer.
        path = source / "breg/registry.yaml"
        model = read(path)
        [hook] = model["recordTypes"]["licence"]["hooks"]
        hook["when"]["changed"] = ["status"]
        write(path, model)
    owners = stack.enter_context(launch("grouped", args.bin_dir, args.postgres_bin_dir,
                                        hook_origin=origin, candidate=candidate))
    flow = args.flow_bin_dir / "flow"
    project = licensing.authored(root, SOURCE, owners, flow)
    tested = licensing.report(flow, "test", project)
    simulation = tested["simulation"]
    assert simulation["discovered"] == simulation["passed"] == simulation["run"] > 0
    assert not (simulation["failed"] or simulation["skipped"] or simulation["liveCalls"])
    digest = tested["digest"]
    if args.expected_digest and digest != args.expected_digest:
        raise ValueError("unexpected two-site renewal package")
    package = root / "package"
    build = licensing.report(flow, "build", project, "--output", package)
    assert build["digest"] == licensing.report(flow, "verify", package, "--digest", digest)["digest"] == digest
    print("Verified package", digest, "offline examples", simulation["passed"], flush=True)

    pins = licensing.policies(owners.source, owners.bin_dir)
    for name, pin in pins.items():
        _, policy, headers = owners.request("casework", "/v1/review-policies/" + name, office.WORKER)
        assert policy["identity"] == pin
        assert headers.get_all("registry-review-work") == ["registry.review.work.v1"]
        assert headers.get_all("registry-review-group") == ["registry.review.group.v1"]
    config, roles, hook = configuration(owners, project, env, pins)
    if channel:
        endpoint, *_ = stack.enter_context(register_loss.interrupt(owners, None, loss=channel))
        config["providers"]["register"]["endpoint"] = endpoint
    if loss:
        endpoint, _, (_, loss.lookups) = stack.enter_context(
            permit_loss.lose_replies(owners, review_ack=True, work_reply=loss))
        config["providers"]["offices"]["endpoint"] = endpoint
    write(root / "installation.yaml", config)
    host = issuance_runs.create_host(args, root, env, address, origin, hook, roles, digest)
    if args.scenario == "owner-schema":
        runtime = read(root / "runtime.yaml")
        runtime["clients"]["supervisor"]["scopes"]["flow:reconcile"] = "reconcile"
        write(root / "runtime.yaml", runtime)
    if stamp:
        runtime = read(root / "runtime.yaml")
        runtime["clients"]["supervisor"]["scopes"]["flow:wake"] = "wake"
        # The file task is still polling throughout the two-day wait. Advance
        # the disposable clock in two one-day steps, within the supported margin.
        runtime["maximumDelaySeconds"] = 86400
        write(root / "runtime.yaml", runtime)
    host.cli("migrate")
    plan = host.cli("plan")
    check_plan(plan, tested, config, pins)
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    print("Activated native grouped renewal", plan["planDigest"], flush=True)
    office.staff_office(owners)
    return host, owners, pins


def opening(held, number, pins):
    assert len(held) == 3
    for field in ("requestId", "submissionDigest"):
        assert len({h.accepted[field] for h in held}) == 3
    questions = {}
    for h in held:
        display = dict(registrationNumber=number)
        if h.accepted["policy"] == pins["check_file"]:
            name = "file"
        else:
            assert h.accepted["policy"] == pins["visit"]
            name = display["name"] = h.snapshot["name"]
        assert h.snapshot == display and "findings" not in h.context
        reject_leaks(h.context, "workId", "resultId", "submissionDigest")
        questions[name] = h
    assert set(questions) == {"file", "A", "B"}
    return questions


def claim(host, admission, owners, pins, subject, count, person, *, held_request=None):
    def ready():
        status = host.status(admission)
        assert status["state"] not in ("failed", "blocked", "completed", "cancelled"), status["reason"]
        tasks = [t for t in reviews.pending(owners, person) if t["requestId"] != held_request]
        assert len(tasks) <= count
        return tasks if len(tasks) == count else None

    tasks = wait_for(ready, 90)
    for field in ("taskId", "requestId"):
        assert len({task[field] for task in tasks}) == count
    held = []
    for task in tasks:
        assert task["subject"] == subject
        path = "/v1/review-requests/" + task["requestId"] + "/acceptance"
        accepted = owners.request("casework", path, office.WORKER)[1]["accepted"]
        h = reviews.Held(owners, person, task, pins[accepted["policy"]["id"]])
        assert h.accepted == accepted
        held.append(h)
    return held


class LostVisit:
    """Withhold only the second accepted A visit, until the file answer commits."""

    def __init__(self):
        self.armed = False
        self.accepted = threading.Event()
        self.release = threading.Event()
        self.keys = []
        self.lookups = []

    def after(self, key, status, reply):
        self.keys.append(key)
        if not self.armed:
            return False
        self.armed = False
        assert status == 201 and key
        self.key = key
        self.receipt = reply["accepted"]
        self.accepted.set()
        assert self.release.wait(15)
        return True

    def verified(self, accepted, lookups):
        assert len(lookups) == 1 and self.receipt == accepted
        assert self.keys.count(self.key) == 1
        permit_loss.check_lookup([self.key], lookups, accepted)


class Renewal:
    """Observe the guarded Action at the existing loopback transport boundary."""

    def __init__(self, *, lose=False):
        self.key = None
        self.command = None
        self.replies = []
        self.lose = lose
        self.lost = threading.Event()

    def before(self, key, raw):
        payload = json.loads(raw)
        if self.key is None:
            assert key and "input" in payload and "preconditions" in payload
            self.key, self.command = key, payload
        else:
            assert self.lost.is_set() and self.key == key and payload == {"observeReceipt": self.command}
        return False

    def after(self, raw, status, reply):
        self.replies.append((status, json.loads(reply)))
        if self.lose and len(self.replies) == 1:
            assert status == 200 and self.replies[0][1]["action"] == "renew_licence"
            self.lost.set()
            return True
        return False


def distinct(proofs):
    for key in ("workId", "requestId", "resultId", "submissionDigest"):
        assert len({proof[key] for proof in proofs}) == len(proofs)


def selected(filing, proofs):
    distinct(proofs.values())
    assert set(proofs) == {"file", "A", "B"}
    sites = [dict(item=group_runs.identity(s), proof=proofs[s.name]) for s in filing.sites]
    return dict(file=dict(entries=[dict(proof=proofs["file"])]),
                sites=dict(relationship="sites", entries=sites))


def check_review(held, filing, display, pins):
    assert held.accepted["policy"] == pins["licence_renewal"]
    assert held.snapshot == display
    reject_leaks(held.context, "workId", "resultId", "submissionDigest")
    assert held.context["findings"] == dict(file=[dict(outcome="clear")], sites=[
        dict(item=group_runs.identity(s), outcome="clear") for s in filing.sites])


def check_licence(before, after, committed):
    assert before["revisionId"] == "2" and before["domainData"]["status"] == "filed"
    if not committed:
        assert after == before
        return
    assert committed["status"] == "approved"
    assert after["recordId"] == before["recordId"] and after["revisionId"] == "3"
    assert after["domainData"] == dict(before["domainData"], status="renewed",
                                       currentExpiry=before["domainData"]["proposedExpiry"],
                                       approvalRequestId=committed["requestId"],
                                       approvalResultId=committed["resultId"])


def check_reads(rows, filing, identity):
    assert len(rows) == 2 and {row[0] for row in rows} == {"read", "members"}
    for step, attempts, inputs, output, evidence in rows:
        assert attempts == 1
        if step == "read":
            assert inputs == dict(recordId=filing.record, revision=2) and output["licence"] == filing.record
            assert evidence["submission"] == identity
        else:
            assert inputs == dict(licence=filing.record)
            assert output["sites"] == [dict(site=s.key, version=s.version, name=s.name) for s in filing.sites]
            assert evidence["members"] == [dict(recordId=s.key, revision=s.version) for s in filing.sites]


def submission_digest(body):
    return group_runs.digest_of(dict(producer="flow", sourceNamespace="licensing", request=body))


def check_command(inputs, decision, before):
    assert decision["status"] == "approved"
    assert inputs["approvalRequestId"] == decision["requestId"] and inputs["approvalResultId"] == decision["resultId"]
    assert inputs["licenceId"] == before["recordId"] and inputs["newExpiry"] == before["domainData"]["proposedExpiry"]
    assert submission_digest(json.loads(inputs["approvalSubmission"])) == decision["submissionDigest"]


def check_tasks(owners, filing, results):
    """This office is independently provisioned in the fixture's private cluster."""
    runtime = read(owners.source.parent / "casework/runtime.yaml")
    name = runtime["identity"]["databaseId"]
    assert re.fullmatch(r"group-[0-9a-f]{12}", name)
    with psycopg.connect(owners.env["RSTACK_DEV_DATABASE_URL"], dbname="cw_" + name[6:],
                         sslmode="verify-full", sslrootcert=owners.env["RSTACK_DEV_DATABASE_CA"],
                         options="-c default_transaction_read_only=on") as db:
        assert db.pgconn.ssl_in_use and db.execute("SHOW transaction_read_only").fetchone() == ("on",)
        assert db.execute("SELECT (SELECT count(*) FROM casework_review_requests), "
                          "(SELECT count(*) FROM casework_review_tasks), "
                          "(SELECT count(*) FROM casework_review_work_keys)").fetchone() == (len(results),) * 3
        rows = db.execute("SELECT r.request_id::text,r.work_id::text,r.requester_reference,r.lifecycle,t.state "
                          "FROM casework_review_requests r JOIN casework_review_tasks t USING(request_id) "
                          "WHERE r.subject_id=%s AND r.subject_version='2'", (filing.record,)).fetchall()
    assert len(rows) == len(results)
    return {request: (work, key, state, task) for request, work, key, state, task in rows}


def check_work(ledger, run, filing, identity, owners, results, decision, pins):
    """Follow original work, task and receipt IDs, including the decision's exact answer set."""
    tasks = check_tasks(owners, filing, results)
    rows = ledger.execute(
        "SELECT operation_key,request #>> '{protected,workId}',evidence->'request',evidence->'result' "
        "FROM registry_flow.flow_effects WHERE run_id=%s AND kind IN ('answer','review') "
        "AND attempts=1 AND disposition='committed'", (run,)).fetchall()
    assert len(rows) == len(results)
    effects = {result["requestId"]: (key, work, body, result) for key, work, body, result in rows}
    sites = {s.name: group_runs.identity(s) for s in filing.sites}
    proofs, latest = [], {}
    for name, result in results:
        request = result["requestId"]
        key, work, body, recorded = effects[request]
        assert result == recorded and work == body["workId"]
        assert tasks[request] == (work, key, result["status"], "decided")
        original = body["request"]
        assert original["requesterReference"] == key
        assert original["subject"] == identity["subject"] and original["initiator"] == identity["initiator"]
        assert datetime.fromisoformat(original["firstSubmittedAt"]) == datetime.fromisoformat(identity["firstSubmittedAt"])
        assert submission_digest(body) == result["submissionDigest"]
        snapshot = original["context"]["snapshot"]
        assert snapshot["decisionPolicy"] == pins["licence_renewal"]
        if name == "decision":
            assert decision == result
            assert original["work"] == dict(procedure="renewal", step="decide", round=1)
            assert snapshot["work"] == dict(type="decision", answers=selected(filing, latest))
        else:
            assert original["work"] == dict(procedure=result["policy"]["id"], step="ask", round=1)
            expected = dict(type="answer", role="file")
            if name in sites:
                expected.update(role="sites", item=sites[name])
            if name in latest:
                expected["previous"] = latest[name]
            assert snapshot["work"] == expected
        proof = dict(workId=work, requestId=request, round=1, resultId=result["resultId"],
                     submissionDigest=result["submissionDigest"])
        proofs.append(proof)
        latest[name] = proof
    distinct(proofs)
    assert not reviews.pending(owners, "staff") and not reviews.pending(owners, "relief")
    print("Casework distinct tasks and receipts", len(results) - int(bool(decision)), "answers,",
          int(bool(decision)), "decision. Original filing matched.", flush=True)


def check_register(owners, ledger, run, filing, before, decision, channel, changed, *, amended=False):
    committed = decision if decision and decision["status"] == "approved" and not changed else None
    after = register.inspect_licence(owners, filing.record)
    if amended:
        assert not decision and before["revisionId"] == "2" and after["revisionId"] == "3"
        assert after["recordId"] == before["recordId"] == filing.record
        assert after["domainData"] == dict(before["domainData"], proposedExpiry=CORRECTED)
        assert group_register.members(owners, filing.record) == filing.sites
    else:
        check_licence(before, after, committed)
    effects = ledger.execute("SELECT operation_key, attempts, evidence FROM registry_flow.flow_effects "
                             "WHERE run_id=%s AND request->>'operation'='register.action'", (run,)).fetchall()
    with hosted.register_observer(owners) as db:
        rows = db.execute(
            "SELECT a.application_id::text,r.target_record_id::text,r.target_record_revision,r.mutation_kind,a.result_count "
            "FROM registry_internal.registry_immediate_action_results r JOIN "
            "registry_internal.registry_immediate_action_applications a USING(key_reference, action_id) "
            "WHERE r.action_id='renew_licence'").fetchall()
        assert db.execute("SELECT count(*) FROM registry_internal.registry_immediate_action_applications "
                          "WHERE action_id='renew_licence'").fetchone() == (int(bool(committed)),)
    if not committed and not changed:
        assert not effects and not rows and channel.key is None and not channel.replies
        print("No renewal request or write. Current expiry unchanged.", flush=True)
        return
    [(key, attempts, evidence)] = effects
    assert key == channel.key and attempts == 1
    command = channel.command
    check_command(command["input"], decision, before)
    path = "/v1/actions/renew_licence?accessProfile=licensing_write"
    if changed:
        [(status, problem)] = channel.replies
        assert status == 412 and problem["code"] == "precondition.failed" and not rows
        absent = owners.request("breg", path, "write-worker", method="POST", key=key,
                                body=dict(observeReceipt=command), expected=(409,))[1]
        assert absent["code"] == "action.receipt-absent"
        print("BReg HTTP 412 for changed membership. No receipt or licence write.", flush=True)
    else:
        status, receipt = channel.replies[0]
        assert len(channel.replies) == 1 + int(channel.lose)
        assert all(reply == (status, receipt) for reply in channel.replies)
        assert status == 200 and receipt["action"] == "renew_licence"
        assert evidence["applicationId"] == receipt["applicationId"]
        assert rows == [(receipt["applicationId"], filing.record, 3, "patch", 1)]
        recovered = owners.request("breg", path, "write-worker", method="POST", key=key,
                                   body=dict(lookupReceipt=command))[1]
        assert recovered == receipt
        print("One guarded patch, original-key BReg receipt", group_runs.digest_of(receipt), flush=True)


def observed(host, admission, **counts):
    def ready():
        status = host.status(admission)
        assert status["state"] not in ("failed", "blocked", "cancelled"), status["reason"]
        return status["occurrences"]["byState"] == counts

    wait_for(ready, 75)


def answer(questions, name, outcome, results):
    result = questions[name].settle(dict(type="answer", outcome=outcome))
    assert result["status"] == "answered"
    results.append((name, result))
    print("Casework", name, outcome, flush=True)


def hint(host, admission, *, duplicate=False):
    headers = {"Authorization": "Bearer " + host.env["WAKER"]}
    event = dict(eventId=str(uuid4()))
    for _ in range(2 if duplicate else 1):
        exchange(host.origin, admission["statusLink"] + "/wake", headers, method="POST",
                 body=event, expected=(204,))


def revisit_due(state, site, number):
    [timer] = [w["pass"] for scope in state["scopes"] if isinstance(w := scope["waiting"], dict)
               and "pass" in w and w["pass"]["due"] is not None]
    prior = state["completed"][timer["prior"]]
    assert prior["receipt"] and prior["output"]["finding"] == "revisit"
    assert prior["occurrence"]["step"] == "ask"
    assert [f["key"] for f in prior["occurrence"]["scope"] if f["kind"] == "item"] == [site]
    assert timer["pass"] == number and timer["due"] - prior["at"] == 172800000
    return datetime.fromtimestamp(timer["due"] / 1000, timezone.utc)


def check_windows(acceptance, results, due):
    assert "dueAt" not in acceptance and datetime.fromisoformat(acceptance["recoveryDeadline"]) > due
    for result in results:
        assert datetime.fromisoformat(result["availableUntil"]) > due


def revisit(host, admission, owners, pins, filing, ledger, stamp, questions, results, restart,
            *, exhaust, loss, amended=False):
    """Keep the original file open across a restart. No owner or process clock is shifted."""
    run = admission["run"]
    [site] = [s for s in filing.sites if s.name == "A"]
    file = questions["file"]
    acceptance = file.producer("/acceptance")

    def at(instant):
        freeze(stamp, instant)
        assert ledger.execute("SELECT clock_timestamp()").fetchone() == (instant,)

    def waiting():
        status = host.status(admission)
        assert status["state"] not in ("blocked", "cancelled", "completed", "failed"), status["reason"]
        return status if status["state"] == "waiting" else None

    def signals():
        return ledger.execute("SELECT count(*) FROM registry_flow.flow_signals WHERE run_id=%s", (run,)).fetchone()[0]

    answer(questions, "B", "clear", results)
    observed(host, admission, accepted=2, confirmed=3)
    wait_for(waiting, 45)
    now = ledger.execute("SELECT clock_timestamp()").fetchone()[0].astimezone(timezone.utc)
    instant = now.replace(microsecond=0) + timedelta(seconds=2)
    at(instant)
    for number in range(2, 4 if exhaust else 3):
        previous = questions["A"]
        answer(questions, "A", "revisit", results)
        hint(host, admission)
        observed(host, admission, accepted=1, confirmed=number+2)
        wait_for(waiting, 45)
        state = ledger.execute("SELECT state FROM registry_flow.flow_execution WHERE run_id=%s",
                               (run,)).fetchone()[0]
        due = revisit_due(state, site.key, number)
        assert due == instant + timedelta(days=2)
        assert state["deadline"] > int(due.timestamp()) * 1000
        check_windows(acceptance, [result for _, result in results], due)
        halfway = instant + timedelta(days=1)
        at(halfway)
        hint(host, admission)

        def rechecked():
            status = waiting()
            return status and datetime.fromisoformat(status["checkedAt"]) == halfway

        wait_for(rechecked, 45)
        if amended:
            # All three original answers are genuine and final before the
            # clerk changes the filing halfway through A's two-day wait.
            answer(questions, "file", "clear", results)
            hint(host, admission)
            observed(host, admission, confirmed=5)
            assert datetime.fromisoformat(wait_for(waiting, 45)["checkExpectedAt"]) == due
            successor.amend(owners, filing.record, CORRECTED)
            assert previous.producer("/result") == results[-2][1]
            at(due)
            hint(host, admission)
            return due
        restart()
        at(due - timedelta(seconds=1))
        hint(host, admission)

        def still_waiting():
            status = waiting()
            return status and datetime.fromisoformat(status["checkExpectedAt"]) == due

        wait_for(still_waiting, 45)
        observed(host, admission, accepted=1, confirmed=number+2)
        file.producer("/result", expected=(202,))
        assert not [task for task in reviews.pending(owners, "staff")
                    if task["requestId"] != file.accepted["requestId"]]
        print("Restarted. Original file pending and no new visit one second before due.", flush=True)
        count = signals()
        if loss:
            loss.armed = True
        at(due)
        hint(host, admission, duplicate=True)
        assert signals() == count + 1
        if loss:
            try:
                assert loss.accepted.wait(30)
                answer(questions, "file", "clear", results)
                assert previous.producer("/result") == results[-2][1]
            finally:
                loss.release.set()
            # Advance the same database clock so the pending original-key
            # lookup can run, without rewriting the reservation.
            shift(stamp, int((due - datetime.now(timezone.utc)).total_seconds()) + 2)
            hint(host, admission)

            def reconciled():
                if loss.lookups:
                    rows = ledger.execute(
                        "SELECT x.state->'holds'->e.step FROM registry_flow.flow_effects e "
                        "JOIN registry_flow.flow_execution x USING (run_id) WHERE e.run_id=%s "
                        "AND e.acceptance #>> '{binding,receipt,accepted,requestId}'=%s",
                        (run, loss.receipt["requestId"])).fetchall()
                    if rows:
                        assert len(rows) == 1 and "unknown" not in (rows[0][0] or []), (
                            "original acceptance recovered but its unknown hold remained")
                status = host.status(admission)
                assert status["state"] not in ("failed", "cancelled", "completed")
                if status["state"] == "blocked":
                    assert status["reason"] == "unknown", status["reason"]
                    return False
                return loss.lookups and status["occurrences"]["byState"] == {
                    "accepted": 1, "confirmed": number + 3}

            wait_for(reconciled, 75)
        [visit] = claim(host, admission, owners, pins, file.subject, 1, "staff",
                        held_request=file.accepted["requestId"])
        assert visit.accepted["policy"] == pins["visit"] and visit.snapshot == previous.snapshot
        assert visit.accepted["requestId"] != previous.accepted["requestId"]
        # Once the file settles, Casework adds the result's availability
        # window to the unchanged reservation and acceptance.
        expected = dict(acceptance, availableUntil=results[-1][1]["availableUntil"]) if loss else acceptance
        assert file.producer("/acceptance") == expected
        assert questions["B"].producer("/result") == results[0][1]
        if loss:
            observed(host, admission, accepted=1, confirmed=number+3)
            loss.verified(visit.accepted, loss.lookups)
            assert len(loss.keys) == 4 and len(set(loss.keys)) == 4
            print("File committed during the second A send. One lost acceptance recovered by its original key.",
                  flush=True)
        else:
            assert previous.producer("/result") == results[-1][1]
            file.producer("/result", expected=(202,))
            observed(host, admission, accepted=2, confirmed=number+2)
        assert ledger.execute(
            "SELECT reserved_at FROM registry_flow.flow_effects WHERE run_id=%s "
            "AND acceptance #>> '{binding,receipt,accepted,requestId}'=%s",
            (run, visit.accepted["requestId"])).fetchall() == [(due,)]
        questions["A"] = visit
        instant = due
        print("Duplicate wake at exactly two days. One new A visit, pass", number, flush=True)

    # Resume the same running database clock for human settlement and recovery.
    if not loss:
        shift(stamp, int((instant - datetime.now(timezone.utc)).total_seconds()) + 2)
        answer(questions, "file", "clear", results)
        observed(host, admission, accepted=1, confirmed=2+len(results))
    answer(questions, "A", "revisit" if exhaust else "clear", results)
    assert len(results) == (5 if exhaust else 4)
    return None


def recover_receipt(channel, ledger, host, admission, stop, start):
    """Only the live BReg reply was lost. Demand recovery by lookup after a real restart."""
    assert channel.lost.wait(75), host.status(admission)["reason"]
    stop()
    assert len(channel.replies) == 1
    [(phase, attempts, missing)] = ledger.execute(
        "SELECT phase,attempts,evidence IS NULL FROM registry_flow.flow_effects "
        "WHERE run_id=%s AND operation_key=%s", (admission["run"], channel.key)).fetchall()
    assert phase in ("unknown", "reserved") and attempts == 1 and missing
    print("BReg committed, reply lost. Flow stopped before recording a receipt.", flush=True)
    start()

    def recovered():
        status = host.status(admission)
        assert status["state"] not in ("cancelled", "failed")
        if status["state"] == "blocked":
            assert status["reason"] == "unknown", status["reason"]
        return status["state"] == "completed"

    wait_for(recovered, 90)
    assert len(channel.replies) == 2 and channel.replies[0] == channel.replies[1]
    print("Original command and key observed once after restart. No second dispatch.", flush=True)


def replace_schema(owners, host, admission, review, ledger):
    """Replace the live owner schema while the original decision is held."""
    pin = review.accepted["policy"]
    project = owners.source.parent / "office-v2"
    model = read(owners.source / "casework/casework.yaml")
    policy = model["reviewPolicies"][pin["id"]]
    assert policy["version"] == pin["version"] == "1"
    policy["version"] = "2"
    schema = policy["displaySchema"]
    schema["properties"]["officeReference"] = dict(type="string", minLength=1, maxLength=32)
    schema["required"].append("officeReference")
    write(project / "casework/casework.yaml", model)
    replacement = licensing.policies(project, owners.bin_dir)[pin["id"]]
    assert replacement["digest"] != pin["digest"]
    owners.activate_office(project / "casework")
    path = "/v1/review-policies/" + pin["id"]
    _, current, _ = owners.request("casework", path, office.WORKER)
    assert current["identity"] == replacement and "officeReference" in current["displaySchema"]["required"]
    held = review.call("/context")
    assert held["policy"] == pin and held["context"]["snapshot"] == review.snapshot
    assert "officeReference" not in review.snapshot and held["findings"] == review.context["findings"]
    assert review.producer("/acceptance")["accepted"] == review.accepted
    review.producer("/result", expected=(202,))

    def blocked():
        status = host.status(admission)
        assert status["state"] not in ("completed", "failed", "cancelled")
        return status if status["state"] == "blocked" else None

    def reconcile(status):
        assert status["nextAction"] == "operator-reconcile" and not status["receipt"]
        command = dict(action="reconcile", commandId=str(uuid4()), reasonCode="incident",
                       expectedRevision=status["revision"])
        headers = {"Authorization": "Bearer " + host.env["RECONCILER"]}
        _, result, _ = exchange(host.origin, admission["statusLink"] + "/commands", headers,
                                method="POST", body=command)
        assert result["run"] == admission["run"] and result["reason"] == "reconciling"

    status = wait_for(blocked, 75)
    if status["reason"] == "owner-unavailable":
        # A scheduled observation may have coincided with the office restart.
        # Require a fresh check against the live replacement before counting the hold.
        reconcile(status)
        status = wait_for(blocked, 75)
    assert status["reason"] == "authority-denied" and not status["outcome"]
    [(attempts, accepted, reasons)] = ledger.execute(
        "SELECT e.attempts,e.acceptance #> '{binding,receipt,accepted}',x.state->'holds'->e.step "
        "FROM registry_flow.flow_effects e JOIN registry_flow.flow_execution x USING (run_id) "
        "WHERE e.run_id=%s AND e.kind='review' AND e.disposition IS NULL", (admission["run"],)).fetchall()
    assert attempts == 1 and accepted == review.accepted and "authority-denied" in reasons
    print("Held original decision", pin["digest"], "under new live schema", replacement["digest"], flush=True)
    return reconcile


def exercise(args):
    scenario = args.scenario
    loss = LostVisit() if scenario == "revisit" else None
    changed = scenario == "changed"
    amended = scenario == "revisit-amended"
    sends = None
    if amended:
        # The existing passive observer forwards every Casework reply.
        from renewal_batches import Sends
        sends = Sends()
    channel = None if scenario == "initial" else Renewal(lose=scenario == "revisit")
    number, category, proposed = register.CASES[0]
    with tempfile.TemporaryDirectory(prefix="flow-sites-") as private, ExitStack() as stack:
        root = Path(private)
        stamp = root / "flow-clock" if scenario in DELAYED else None
        host, owners, pins = install(args, root, stack, channel, stamp, sends if amended else loss)
        ledger = stack.enter_context(psycopg.connect(
            host.env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
            autocommit=True, options="-c default_transaction_read_only=on"))
        assert ledger.pgconn.ssl_in_use and ledger.execute("SHOW transaction_read_only").fetchone() == ("on",)
        running = stack.enter_context(ExitStack())

        def start():
            running.enter_context(hosted.serving(host.command, host.env, host.origin))

        def restart():
            running.close()
            start()

        start()
        filing = group_register.file_renewal(owners, number, category, proposed)
        _, reference, revision = hosted.committed_record(owners, host.hook["eventType"], 0)
        assert revision == 2
        admission = host.admitted(reference)
        identity = group_runs.filing_identity(owners, filing)
        before = register.inspect_licence(owners, filing.record)
        held = claim(host, admission, owners, pins, identity["subject"], 3, "staff")
        questions = opening(held, number, pins)
        observed(host, admission, accepted=3, confirmed=2)
        reads = ledger.execute(
            "SELECT request #>> '{call,step}', attempts, request #> '{call,values}', output, evidence "
            "FROM registry_flow.flow_effects WHERE run_id=%s AND kind='read' AND disposition='committed'",
            (admission["run"],)).fetchall()
        check_reads(reads, filing, identity)
        print("Two confirmed reads, file and both site checks accepted together", flush=True)
        hosted.check_delivery(owners)
        if scenario == "initial":
            return

        results, decision = [], None
        ready = scenario in ("approve", "reverse", "changed", "decline", "revisit", "owner-schema")
        if stamp:
            due = revisit(host, admission, owners, pins, filing, ledger, stamp, questions, results, restart,
                          exhaust=scenario == "exhausted", loss=loss, amended=amended)
        else:
            order = ["file", "A", "B"] if scenario == "approve" else ["B", "A", "file"]
            for i, name in enumerate(order):
                target = "file" if scenario.startswith("file-") else "A"
                outcome = scenario.removeprefix("file-") if not ready and name == target else "clear"
                answer(questions, name, outcome, results)
                if i < 2:
                    observed(host, admission, accepted=2-i, confirmed=3+i)
        if ready:
            [review] = claim(host, admission, owners, pins, identity["subject"], 1, "relief")
            display = dict(registrationNumber=number, currentExpiry=register.CURRENT, newExpiry=proposed)
            check_review(review, filing, display, pins)
            observed(host, admission, accepted=1, confirmed=2+len(results))
            if changed:
                running.close()
            if scenario == "owner-schema":
                reconcile = replace_schema(owners, host, admission, review, ledger)
            if scenario == "decline":
                decision = review.settle(dict(type="reject", outcome="decline", reason=reviews.NOTES,
                                              publicReason="Unresolved finding"))
                assert decision["status"] == "rejected"
            else:
                decision = review.settle(dict(type="approve", outcome="renew"))
                assert decision["status"] == "approved"
            results.append(("decision", decision))
            print("Casework decision", decision["outcome"], flush=True)
            if scenario == "owner-schema":
                assert decision["policy"] == pins["licence_renewal"]
                check_register(owners, ledger, admission["run"], filing, before, None, channel, False)
                owners.activate_office()
                current = owners.request("casework", "/v1/review-policies/licence_renewal", office.WORKER)[1]
                assert current["identity"] == decision["policy"] and review.producer("/result") == decision
                reconcile(host.status(admission))
            if changed:
                group_register.add_site(owners, filing)
                print("Clerk added site C after approval. Licence remains at revision two.", flush=True)
                start()
            if channel.lose:
                recover_receipt(channel, ledger, host, admission, running.close, start)
        if changed or amended:
            def refused():
                status = host.status(admission)
                assert status["state"] not in ("completed", "failed", "cancelled")
                return status if status["state"] == "blocked" else None

            final = wait_for(refused, 75)
            assert not final["receipt"] and not final["outcome"]
            if amended:
                assert final["reason"] == "invalid-evidence", final["reason"]
                [(key, protected, reserved, attempts, acceptance)] = ledger.execute(
                    "SELECT operation_key,request->'protected',reserved_at,attempts,acceptance "
                    "FROM registry_flow.flow_effects WHERE run_id=%s AND kind='answer' AND disposition IS NULL",
                    (admission["run"],)).fetchall()
                assert (reserved, attempts, acceptance) == (due, 1, None)
                [prior] = protected["roles"]["@previous"]
                assert protected["steps"][prior]["evidence"]["result"] == results[-2][1]
                assert sends is not None
                assert len(sends.replies) == 4 and sends.replies[-1] == (key, 400, None, "request.invalid")
                assert not ledger.execute("SELECT 1 FROM registry_flow.flow_effects WHERE run_id=%s "
                                          "AND kind='review'", (admission["run"],)).fetchall()
                print("Casework refused the revision 2 revisit after the clerk filed revision 3.", flush=True)
            else:
                assert final["reason"] == "condition-refused", final["reason"]
        else:
            outcome = ("review_rejected" if scenario == "decline" else "done" if ready else
                       "refer" if scenario.endswith("blocked") or scenario == "exhausted" else "incomplete")
            final = host.completed(admission, outcome, reference)
            assert host.output(final) == {}
            assert final["occurrences"]["byDisposition"] == {"committed": 2 + len(results) + int(outcome == "done")}
        check_work(ledger, admission["run"], filing, identity, owners, results, decision, pins)
        check_register(owners, ledger, admission["run"], filing, before, decision, channel, changed, amended=amended)
    print("Disposable services stopped.", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("tests require assertions")
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    parser.add_argument("--expected-digest")
    parser.add_argument("--expiry-clock", type=Path, help="Trusted libfaketime for the disposable Flow database")
    parser.add_argument("--scenario", choices=("initial", "approve", "reverse", "decline", "changed", "owner-schema",
                                                "blocked", "unavailable", "file-blocked", "file-unavailable",
                                                *DELAYED),
                        required=True)
    args = parser.parse_args()
    if args.scenario in DELAYED and not args.expiry_clock:
        parser.error(f"{args.scenario} requires --expiry-clock")
    args.flow_bin_dir = args.flow_bin_dir or args.bin_dir
    exercise(args)

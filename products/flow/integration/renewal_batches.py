# SPDX-License-Identifier: Apache-2.0
"""Check bounded grouped renewals, restart and withdrawal on disposable hosts.

From this directory run python3 -u renewal_batches.py --bin-dir DIR --scenario eight
with FLOW_PG_BIN set. Each scenario gets its own two TLS clusters and owners.
"""

import argparse
import os
import re
import shutil
import tempfile
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path

import psycopg

import group_office
import group_register
import group_runs
import hosted
import human_runs as office
import issuance_runs
import licensing
import permit_loss
import register_loss
import register_runs as register
import renewal_sites as sites
import rich_reviews as reviews
import signed_runs
from delivery import reject_leaks
from projects import read, write
from receiver import wait_for
from services import launch

LIMIT = 8
SLOTS = 2
SIZE = {"zero": 0, "one": 1, "eight": LIMIT, "ninth": LIMIT + 1, "duplicate": 1, "withdraw": 4}
NUMBER, CATEGORY, PROPOSED = register.CASES[0]


def definitions(root, origin, binaries):
    """Expand the native role and guard together, before either owner is packaged."""
    source = root / "owners"
    service, dev, _ = group_office.findings_office(source, binaries, issuer=signed_runs.ISSUER)
    path = source / "casework/casework.yaml"
    model = read(path)
    roles = model["reviewPolicies"]["licence_renewal"]["answerRoles"]
    assert set(roles) == {"file", "sites"} and roles["sites"]["maximumItems"] == 2
    roles["sites"]["maximumItems"] = LIMIT
    write(path, model)
    pins = licensing.policies(source, binaries)
    assert set(pins) == {"check_file", "visit", "licence_renewal"}
    for role, name in (("file", "check_file"), ("sites", "visit")):
        assert roles[role]["policy"] == pins[name]

    group_register.licensing(source, origin, service, dev, pins["licence_renewal"]["digest"])
    path = source / "breg/registry.yaml"
    model = read(path)
    guard = model["actions"]["renew_licence"]["commitGuards"]["approval"]
    assert guard["policy"] == pins["licence_renewal"] and guard["requiredAnswers"] == ["file", "sites"]
    assert guard["answerGroups"] == {"sites": dict(relationship="sites", maximumItems=2)}
    guard["answerGroups"]["sites"]["maximumItems"] = LIMIT
    write(path, model)
    return pins


def sources(root):
    """Keep the original graph and rules. Change only the source mapping's item bound."""
    source = root / "examples" / sites.SOURCE.name
    shutil.copytree(sites.SOURCE, source, ignore=shutil.ignore_patterns("providers"))
    for name in ("breg", "casework"):
        path = Path("mappings", source.name, name + ".json")
        mapping = read(sites.SOURCE.parents[1] / path)
        if name == "breg":
            _, members = mapping["operations"]["read"]
            field = members["contract"]["outputs"]["sites"]
            assert field["identity"] == "site" and field["maximumItems"] == 2
            field["maximumItems"] = LIMIT
        write(root / path, mapping)
    return source


def package(root, flow, project, expected):
    tested = licensing.report(flow, "test", project)
    simulation = tested["simulation"]
    assert simulation["discovered"] == simulation["passed"] == simulation["run"] > 0
    assert not (simulation["failed"] or simulation["skipped"] or simulation["liveCalls"])
    digest = tested["digest"]
    if expected and digest != expected:
        raise ValueError("unexpected batch package")
    output = root / "package"
    assert licensing.report(flow, "build", project, "--output", output)["digest"] == digest
    assert licensing.report(flow, "verify", output, "--digest", digest)["digest"] == digest
    print("Verified package", digest, "offline examples", simulation["passed"], flush=True)
    return tested


def check_plan(plan, tested, config, pins):
    sites.check_plan(plan, tested, config, pins)
    assert set(config["providers"]) == {"register", "offices"}
    register_ops = config["providers"]["register"]["operations"]
    office_ops = config["providers"]["offices"]["operations"]
    assert set(register_ops) == {"read", "action"} and set(office_ops) == {"ask", "review"}
    assert set(config["hooks"]) == {"renewal"}
    assert [v["settings"]["projection"] for v in register_ops["read"]["variants"]] == ["renewal", "sites"]
    assert [v["settings"]["action"] for v in register_ops["action"]["variants"]] == ["renew_licence"]
    assert [v["settings"]["policy"] for v in office_ops["ask"]["variants"]] == ["check_file", "visit"]
    assert [v["settings"]["policy"] for v in office_ops["review"]["variants"]] == ["licence_renewal"]
    steps = plan["processes"]["renewal"]["steps"]
    field = steps["members"]["outputFields"]["sites"]
    assert (field["identity"], field["maximumItems"], field["maximumBytes"]) == ("site", LIMIT, 32768)
    role = steps["decide"]["native"]["answerRoles"]["sites"]
    assert (role["relationship"], role["cardinality"], role["maximumItems"]) == ("sites", "each", LIMIT)
    assert (role["procedure"], role["step"], role["outcomes"]) == ("visit", "ask", ["clear"])
    assert role["revisit"] == dict(outcome="revisit", maximumPasses=3)
    survey = tested["plan"]["processes"]["renewal"]["steps"]["survey"]
    assert survey["reference"] == "inspect_site" and survey["control"]["concurrency"] == SLOTS


class Sends:
    """Observe each real work reply at the existing loopback relay. Drop none."""

    def __init__(self):
        self.replies = []

    def after(self, key, status, reply):
        self.replies.append((key, status, reply.get("accepted"), reply.get("code")))
        return False

    def check(self, accepted):
        assert len(self.replies) == len(accepted)
        assert all(key and status == 201 and not code for key, status, _, code in self.replies)
        assert {k: a for k, _, a, _ in self.replies} == accepted


def install(args, root, stack, channel, sends):
    address, origin, env = issuance_runs.host_environment(args, root, stack)
    pins = definitions(root, origin, args.bin_dir)
    owners = stack.enter_context(launch("grouped", args.bin_dir, args.postgres_bin_dir,
                                        hook_origin=origin, candidate=root))
    assert licensing.policies(owners.source, args.bin_dir) == pins
    for name, pin in pins.items():
        _, policy, headers = owners.request("casework", "/v1/review-policies/" + name, office.WORKER)
        assert policy["identity"] == pin
        assert headers.get_all("registry-review-work") == ["registry.review.work.v1"]
        assert headers.get_all("registry-review-group") == ["registry.review.group.v1"]
    flow = args.bin_dir / "flow"
    project = licensing.authored(root, sources(root), owners, flow)
    tested = package(root, flow, project, args.expected_digest)
    config, roles, hook = sites.configuration(owners, project, env, pins)
    assert roles == {"flow-operator": hosted.role(flow=["inspect"]),
                     office.WORKER: hosted.role(breg=["licensing_read", "licensing_write"],
                                                casework=["licensing_producer"])}
    providers = config["providers"]
    _, members = providers["register"]["operations"]["read"]["variants"]
    collection = members["register"]["collection"]
    assert collection["maximumPages"] == 1 and collection["request"]["path"] == "sites"
    collection.update(maximumItems=LIMIT, pageSize=LIMIT)
    providers["register"]["endpoint"], *_ = stack.enter_context(register_loss.interrupt(owners, None, loss=channel))
    providers["offices"]["endpoint"], *_ = stack.enter_context(
        permit_loss.lose_replies(owners, review_ack=True, work_reply=sends))
    write(root / "installation.yaml", config)
    if args.scenario == "withdraw":
        env.update(hosted.operator(recovery=True))
    host = issuance_runs.create_host(args, root, env, address, origin, hook, roles, tested["digest"])
    if args.scenario == "withdraw":
        runtime = read(root / "runtime.yaml")
        runtime["clients"]["supervisor"]["scopes"]["flow:withdraw"] = "withdraw"
        write(root / "runtime.yaml", runtime)
    host.cli("migrate")
    if args.scenario == "eight":
        hosted.compare_target(root, project, args.bin_dir, env, config, host.command, tested["digest"])
    plan = host.cli("plan")
    check_plan(plan, tested, config, pins)
    host.cli("apply", "--approved-plan", "different", "--operator", "supervisor", denied=True)
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    print("Activated plan", plan["planDigest"], "site limit", LIMIT, "slots", SLOTS, flush=True)
    office.staff_office(owners)
    return host, owners, pins


def file_renewal(owners, scenario):
    """Use a fresh clerk operation key for the duplicate, before any filing event."""
    def post(path, body, key=None):
        return owners.request("breg", "/v1/actions/" + path, "clerk", method="POST", key=key, body=body)[1]

    def invoke(action, command):
        key = action + "-" + NUMBER
        receipt = post(action, command, key)
        assert post(action, dict(lookupReceipt=command), key) == receipt
        return receipt["results"]["licence"]

    initial = dict(registrationNumber=NUMBER, category=CATEGORY, currentExpiry=register.CURRENT)
    created = invoke("create_licence", dict(input=initial))
    record = created["recordId"]
    assert created["revision"] == 1
    added = [group_register._link(owners, record, f"Site-{i}") for i in range(SIZE[scenario])]
    members = group_register.members(owners, record)
    assert members == tuple(sorted(added))
    filing = group_register.Filing(record, members)
    target = dict(licenceId=record)
    if scenario == "duplicate":
        before = register.inspect_licence(owners, record)
        path = "/v1/records/licence-sites?accessProfile=licensing_clerk"
        body = dict(data=dict(target, siteId=members[0].key))
        _, refusal, _ = owners.request("breg", path, "clerk", method="POST", key="same-link",
                                       body=body, expected=(409,))
        assert refusal["code"] == "mutation.conflict"
        assert group_register.members(owners, record) == members
        assert register.inspect_licence(owners, record) == before and before["revisionId"] == "1"
        return filing
    conditions = post("file_renewal/target-conditions", dict(input=target))
    command = dict(input=dict(target, proposedExpiry=PROPOSED), preconditions=conditions["preconditions"])
    filed = invoke("file_renewal", command)
    assert (filed["recordId"], filed["revision"]) == (record, 2)
    assert group_register.members(owners, record) == members
    return filing


def check_window(state, members, done):
    """Flow refills a slot as soon as one child finishes. Slots include waits."""
    keys = [site.key for site in members]
    opened = min(len(keys), len(done) + SLOTS)
    active = set(keys[:opened]) - done
    assert len(active) <= SLOTS
    [window] = [w["items"] for s in state["scopes"] if isinstance(w := s["waiting"], dict) and "items" in w]
    assert window["keys"] == keys and window["next"] == opened and window["slots"] == SLOTS
    assert set(window["results"]) == done
    assert all(r["output"] == {"outcome": "clear"} for r in window["results"].values())
    waiting = [frame["key"] for intent in state["pending"].values()
               for frame in intent["occurrence"]["scope"] if frame["kind"] == "item"]
    assert len(waiting) == len(active) and set(waiting) == active


def check_questions(held, members, pins, *, file=False):
    wanted = {site.name for site in members}
    if file:
        wanted.add("file")
    out = {}
    for task in held:
        display = dict(registrationNumber=NUMBER)
        name = "file"
        if task.accepted["policy"] == pins["visit"]:
            name = display["name"] = task.snapshot["name"]
        else:
            assert task.accepted["policy"] == pins["check_file"]
        assert task.snapshot == display and name not in out and "findings" not in task.context
        reject_leaks(task.context, "workId", "resultId", "submissionDigest")
        out[name] = task
    assert set(out) == wanted
    return out


def proofs_for(filing, proofs):
    sites.distinct(proofs.values())
    assert set(proofs) == {"file", *(s.name for s in filing.sites)}
    items = [dict(item=group_runs.identity(s), proof=proofs[s.name]) for s in filing.sites]
    return dict(file=dict(entries=[dict(proof=proofs["file"])]), sites=dict(relationship="sites", entries=items))


def owner_results(owners, results):
    """Count even unexpected rows, including closures in the office's own database."""
    config = read(owners.source.parent / "casework/runtime.yaml")
    name = config["identity"]["databaseId"]
    assert re.fullmatch(r"group-[0-9a-f]{12}", name)
    with psycopg.connect(owners.env["RSTACK_DEV_DATABASE_URL"], dbname="cw_" + name[6:],
                         sslmode="verify-full", sslrootcert=owners.env["RSTACK_DEV_DATABASE_CA"],
                         options="-c default_transaction_read_only=on") as db:
        assert db.pgconn.ssl_in_use and db.execute("SHOW transaction_read_only").fetchone() == ("on",)
        rows = db.execute(
            "SELECT request_id::text,result_id::text,status,outcome FROM casework_review_results").fetchall()
        grouped = db.execute(
            "SELECT submission_digest,decision,pass_number,predecessor_digest IS NULL "
            "FROM casework_review_group_work").fetchall()
        visits = db.execute(
            "SELECT r.created_at,t.completed_at FROM casework_review_requests r "
            "JOIN casework_review_results t USING (request_id) WHERE r.policy_id='visit'").fetchall()
        closes = db.execute("SELECT request_id::text,disposition FROM casework_review_submission_closures").fetchall()
    assert sorted(grouped) == sorted((r["submissionDigest"], name == "decision", 1, True)
                                     for name, r in results.items())
    # A slot stays occupied while an officer holds a task. Measure every
    # overlap on the same owner clock, including both sides of each restart.
    assert len(visits) == len(results.keys() - {"decision", "file"})
    for start, finish in visits:
        assert start < finish
        assert sum(a <= start < b for a, b in visits) <= SLOTS
    assert sorted(rows) == sorted((r["requestId"], r["resultId"], r["status"], r.get("outcome"))
                                  for r in results.values())
    assert sorted(closes) == sorted((r["requestId"], "cancelled") for r in results.values()
                                    if r["status"] == "cancelled")


def check_work(ledger, run, filing, identity, owners, questions, results, pins, sends):
    """Match the exact work, acceptance, terminal result and selected proofs on both sides."""
    tasks = sites.check_tasks(owners, filing, results)
    owner_results(owners, results)
    rows = ledger.execute(
        "SELECT operation_key,attempts,phase,disposition,request #>> '{protected,workId}',"
        "acceptance #> '{binding,receipt,accepted}',evidence->'request',evidence->'result' "
        "FROM registry_flow.flow_effects WHERE run_id=%s AND kind IN ('answer','review')", (run,)).fetchall()
    assert len(rows) == len(tasks) == len(results) and results.keys() == questions.keys()
    sends.check({key: accepted for key, _, _, _, _, accepted, _, _ in rows})
    effects = {row[5]["requestId"]: row for row in rows}
    by_name = {s.name: group_runs.identity(s) for s in filing.sites}
    proofs = {}
    for name, result in results.items():
        rid = result["requestId"]
        key, attempts, phase, disposition, work, accepted, body, saved = effects[rid]
        closed = result["status"] == "cancelled"
        assert attempts == 1
        assert (phase, disposition) == (("closed", "closed") if closed else ("confirmed", "committed"))
        assert tasks[rid] == (work, key, result["status"], "closed" if closed else "decided")
        assert accepted == questions[name].accepted and saved == result == questions[name].producer("/result")
        assert work == body["workId"] and sites.submission_digest(body) == result["submissionDigest"]
        original = body["request"]
        assert original["requesterReference"] == key and original["policy"] == accepted["policy"]
        assert original["subject"] == identity["subject"] and original["initiator"] == identity["initiator"]
        first = datetime.fromisoformat(identity["firstSubmittedAt"])
        assert datetime.fromisoformat(original["firstSubmittedAt"]) == first
        snapshot = original["context"]["snapshot"]
        assert snapshot["display"] == questions[name].snapshot
        assert snapshot["decisionPolicy"] == pins["licence_renewal"]
        if name == "decision":
            assert original["work"] == dict(procedure="renewal", step="decide", round=1)
            assert snapshot["work"] == dict(type="decision", answers=proofs_for(filing, proofs))
        else:
            assert original["work"] == dict(procedure=result["policy"]["id"], step="ask", round=1)
            expected = dict(type="answer", role="file") if name == "file" else dict(
                type="answer", role="sites", item=by_name[name])
            assert snapshot["work"] == expected
        proofs[name] = dict(workId=work, requestId=rid, round=1, resultId=result["resultId"],
                            submissionDigest=result["submissionDigest"])
    sites.distinct(proofs.values())
    assert not reviews.pending(owners, "staff") and not reviews.pending(owners, "relief")
    print("Matched Casework requests, tasks and results", len(results),
          "closed", sum(r["status"] == "cancelled" for r in results.values()), flush=True)


def state_of(ledger, run):
    [(state,)] = ledger.execute("SELECT state FROM registry_flow.flow_execution WHERE run_id=%s", (run,)).fetchall()
    return state


def check_reads(ledger, run, filing, identity):
    rows = ledger.execute(
        "SELECT request #>> '{call,step}',attempts,request #> '{call,values}',output,evidence "
        "FROM registry_flow.flow_effects WHERE run_id=%s AND kind='read' AND disposition='committed'",
        (run,)).fetchall()
    sites.check_reads(rows, filing, identity)
    [(_, _, _, output, evidence)] = [r for r in rows if r[0] == "members"]
    assert evidence["projectionDigest"] == group_runs.digest_of(output["sites"])
    assert evidence["relationship"] == "sites" and evidence["pages"] == 1


def refused(host, admission):
    def ready():
        status = host.status(admission)
        assert status["state"] not in ("failed", "completed", "cancelled")
        return status if status["state"] == "blocked" else None

    final = wait_for(ready, 75)
    assert final["reason"] == "invalid-evidence" and not final["receipt"], final["reason"]
    return final


def no_work(owners, filing, channel):
    assert not sites.check_tasks(owners, filing, [])
    owner_results(owners, {})
    assert not reviews.pending(owners, "staff") and not reviews.pending(owners, "relief")
    assert channel.key is None and not channel.replies


def overflow(host, owners, ledger, filing, admission, before, channel, sends):
    # The complete path has nine identities. The installed read may see only
    # one page of eight, so a continuation makes the entire result unusable.
    path = f"/v1/records/licences/{filing.record}/sites?accessProfile=licensing_read&limit={LIMIT}"
    page = owners.request("breg", path, "read-worker")[1]
    assert [r["recordId"] for r in page["items"]] == [s.key for s in filing.sites[:LIMIT]]
    assert page["pageInfo"]["nextCursor"]
    refused(host, admission)
    run = admission["run"]
    rows = ledger.execute("SELECT request #>> '{call,step}',attempts,disposition,output IS NULL,evidence IS NULL "
                          "FROM registry_flow.flow_effects WHERE run_id=%s ORDER BY 1", (run,)).fetchall()
    assert rows == [("members", 1, None, True, True), ("read", 1, "committed", False, False)]
    sends.check({})
    no_work(owners, filing, channel)
    sites.check_register(owners, ledger, run, filing, before, None, channel, False)
    print("Ninth site blocked at members. Zero office sends and no partial collection.", flush=True)


def empty_check(host, owners, ledger, filing, admission, before, channel, sends):
    """Keep the no_sites → incomplete journey red if the file check itself is refused."""
    wait_for(lambda: sends.replies, 75)
    if sends.replies[0][1] == 201:
        return
    [(key, status, accepted, code)] = sends.replies
    assert key and (status, accepted, code) == (400, None, "request.invalid")
    run = admission["run"]
    refused(host, admission)
    check_reads(ledger, run, filing, group_runs.filing_identity(owners, filing))
    rows = ledger.execute("SELECT operation_key,request #>> '{protected,procedure}',attempts,acceptance IS NULL "
                          "FROM registry_flow.flow_effects WHERE run_id=%s AND kind<>'read'", (run,)).fetchall()
    assert rows == [(key, "check_file", 1, True)]
    no_work(owners, filing, channel)
    sites.check_register(owners, ledger, run, filing, before, None, channel, False)
    raise AssertionError("Zero sites: both reads committed, Casework refused check_file at "
                         "POST /v1/review-submissions/work (400 request.invalid). No task or site send.")


def stop(host, ledger, filing, admission, reference, questions, results, restart, verify):
    """One finished visit, both active slots and one item that must never start."""
    first, second, third, last = filing.sites
    assert set(questions) == {"file", first.name, second.name, third.name}
    assert set(results) == {"file", second.name}
    late = questions[first.name]
    claim = late.call("")
    assert claim["heldByCaller"]
    for site in (first, third):
        questions[site.name].producer("/result", expected=(202,))
    reply = permit_loss.withdraw(host, admission)
    assert reply["reason"] == "withdrawal-pending" and reply["receipt"] is None
    final = host.completed(admission, "withdrawn", reference, terminal="cancelled")
    assert final["occurrences"]["byDisposition"] == {"committed": 4, "closed": 2}
    assert host.output(final) == {}
    for site in (first, third):
        task = questions[site.name]
        cancelled = task.producer("/result")
        assert all(cancelled[k] == v for k, v in task.accepted.items())
        assert cancelled["status"] == "cancelled" and not cancelled.get("outcome")
        results[site.name] = cancelled

    def stopped():
        assert last.name not in questions
        state = state_of(ledger, admission["run"])
        assert state["stopping"]
        assert not any(c["occurrence"]["step"] in ("decide", "renew", "survey") for c in state["completed"].values())
        assert not any(frame.get("key") == last.key for scope in state["scopes"] for frame in scope["path"])
        verify()

    stopped()
    restart()
    # A real, previously valid answer against the original held revision.
    failure = late.call("/decisions", method="POST", key="late-clear", revision=claim["revision"],
                        body=dict(decision=dict(type="answer", outcome="clear")), expected=(404,))
    assert failure["code"] == "request.not-found"
    print("Casework refused late answer", failure["code"], flush=True)
    again = host.completed(admission, "withdrawn", reference, terminal="cancelled")
    assert again["receipt"] == final["receipt"] and again["occurrences"] == final["occurrences"]
    assert host.output(again) == {}
    stopped()
    print("Withdrawal preserved one answer, closed two visits and left one unsent after restart.", flush=True)


def exercise(args):
    if not __debug__:
        raise RuntimeError("tests require assertions")
    channel, sends = sites.Renewal(), Sends()
    with tempfile.TemporaryDirectory(prefix="batches-") as directory, ExitStack() as stack:
        root = Path(directory)
        host, owners, pins = install(args, root, stack, channel, sends)
        ledger = stack.enter_context(psycopg.connect(
            host.env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
            autocommit=True, options="-c default_transaction_read_only=on"))
        assert ledger.pgconn.ssl_in_use and ledger.execute("SHOW transaction_read_only").fetchone() == ("on",)
        running = stack.enter_context(ExitStack())

        def restart():
            running.close()
            running.enter_context(hosted.serving(host.command, host.env, host.origin))

        restart()
        filing = file_renewal(owners, args.scenario)
        if args.scenario == "duplicate":
            with hosted.register_observer(owners) as db:
                assert db.execute("SELECT count(*) FROM registry_internal.registry_outbox WHERE event_type=%s",
                                  (host.hook["eventType"],)).fetchone() == (0,)
            assert ledger.execute("SELECT count(*) FROM registry_flow.flow_runs").fetchone() == (0,)
            sends.check({})
            no_work(owners, filing, channel)
            print("BReg refused duplicate link with 409 mutation.conflict. Zero events, runs or sends.", flush=True)
            return None
        _, reference, revision = hosted.committed_record(owners, host.hook["eventType"], 0)
        assert revision == 2
        admission = host.admitted(reference)
        hosted.check_delivery(owners)
        run = admission["run"]
        members = filing.sites
        before = register.inspect_licence(owners, filing.record)
        if args.scenario == "ninth":
            return overflow(host, owners, ledger, filing, admission, before, channel, sends)
        if not members:
            empty_check(host, owners, ledger, filing, admission, before, channel, sends)
        identity = group_runs.filing_identity(owners, filing)
        questions, results, done = {}, {}, set()

        def verify():
            check_reads(ledger, run, filing, identity)
            check_work(ledger, run, filing, identity, owners, questions, results, pins, sends)
            sites.check_register(owners, ledger, run, filing, before, results.get("decision"), channel, False)
            assert group_register.members(owners, filing.record) == members

        def claim(batch, *, file=False, exclude=None):
            held = sites.claim(host, admission, owners, pins, identity["subject"], len(batch) + int(file), "staff",
                               held_request=exclude)
            new = check_questions(held, batch, pins, file=file)
            assert questions.keys().isdisjoint(new)
            questions.update(new)

        def answer(name):
            result = questions[name].settle(dict(type="answer", outcome="clear"))
            assert result["status"] == "answered" and name not in results
            results[name] = result

        def window():
            active = min(SLOTS, len(members) - len(done))
            sites.observed(host, admission, accepted=active, confirmed=3 + len(done))

            def settled():
                status = host.status(admission)
                assert status["state"] not in ("failed", "blocked", "cancelled", "completed"), status["reason"]
                return status["state"] == "waiting"

            wait_for(settled, 30)
            check_window(state_of(ledger, run), members, done)
            assert len(sends.replies) == 1 + len(done) + active
            assert len(reviews.pending(owners, "staff")) == active

        claim(members[:SLOTS], file=True)
        sites.observed(host, admission, accepted=len(questions), confirmed=2)
        check_reads(ledger, run, filing, identity)
        answer("file")
        if members:
            window()
        for start in range(0, len(members), SLOTS):
            batch = members[start:start + SLOTS]
            if start:
                # The next pair is already accepted. Neither request may be resent.
                before_restart = state_of(ledger, run)
                restart()
                window()
                restored = state_of(ledger, run)
                assert restored["pending"] == before_restart["pending"]
                assert restored["completed"] == before_restart["completed"]
                claim(batch)
                print("Restart preserved batch", 1 + start // SLOTS, flush=True)
            for site in reversed(batch):
                answer(site.name)
                done.add(site.key)
                if len(done) < len(members):
                    window()
                if args.scenario == "withdraw":
                    claim(members[2:3], exclude=questions[members[0].name].accepted["requestId"])
                    return stop(host, ledger, filing, admission, reference, questions, results, restart, verify)
        if members:
            [review] = sites.claim(host, admission, owners, pins, identity["subject"], 1, "relief")
            display = dict(registrationNumber=NUMBER, currentExpiry=register.CURRENT, newExpiry=PROPOSED)
            sites.check_review(review, filing, display, pins)
            sites.observed(host, admission, accepted=1, confirmed=3 + len(members))
            questions["decision"] = review
            results["decision"] = review.settle(dict(type="approve", outcome="renew"))
            assert results["decision"]["status"] == "approved"
        final = host.completed(admission, "done" if members else "incomplete", reference)
        assert host.output(final) == {}
        assert final["occurrences"]["byDisposition"] == {"committed": 2 + len(results) + int(bool(members))}
        [survey] = [c["output"] for c in state_of(ledger, run)["completed"].values()
                    if c["occurrence"]["step"] == "survey"]
        assert survey == dict(count=len(members), results=[{"outcome": "clear"} for _ in members])
        verify()
        print("All", len(members), "sites accounted for in original order.", flush=True)
    return None


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    parser.add_argument("--scenario", choices=SIZE, required=True)
    parser.add_argument("--expected-digest")
    args = parser.parse_args()
    args.flow_bin_dir = args.bin_dir = args.bin_dir.resolve()
    exercise(args)
    print("Disposable hosts stopped.", flush=True)

# SPDX-License-Identifier: Apache-2.0
"""Exercise the three Casework public-reason rules on installed decision services.

From products/flow/integration with the hosted prerequisites, run
`python3 reason_runs.py --bin-dir DIR --postgres-bin-dir "$FLOW_PG_BIN"`.
Every policy gets fresh loopback services, databases and owner exports.
The only recipient is the explicitly authorized caller reading Flow's result.
"""

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path
from urllib.parse import urlsplit

import psycopg

import business_runs as business
import hosted
import human_runs as office
import issuance_runs as issuance
import licensing
import register_runs as register
import rich_reviews as reviews
from projects import PRODUCTS, read, response, write
from receiver import wait_for
from services import exchange, launch

# Each pair says whether to supply public text on an invalid attempt (None skips
# the invalid attempt) and whether to supply it on the settlement.
CASES = {"none": [(True, False)], "optional": [(None, True), (None, False)],
         "required": [(False, True)]}
OUTCOMES = {"approved": "renew", "rejected": "decline"}
TERMINALS = {"approved": "done", "rejected": "review_rejected"}
# The optional policy releases the text of a rejection and keeps that of an approval protected.
PUBLISHED = {"none": (), "optional": ("rejected",), "required": ("approved", "rejected")}
TOOLS = ("flow", "flow-host", "rstack", "breg", "bregctl", "casework", "caseworkctl")


def journeys(mode):
    return [(status, invalid, supply) for status in OUTCOMES for invalid, supply in CASES[mode]]


def excludes(value, *markers):
    """Never include a rejected value, credential or either reason in a test error."""
    data = value if isinstance(value, bytes) else json.dumps(value).encode()
    if any(marker.encode() in data for marker in markers):
        raise AssertionError("unexpected disclosure in a restricted response or journal")


def configure_rule(outcome, mode):
    if mode not in CASES:
        raise ValueError("unknown public-reason policy")
    outcome["publicReason"] = mode
    if mode == "none":
        outcome.pop("maximumPublicReasonLength", None)
    else:
        outcome["maximumPublicReasonLength"] = 128


def definitions(root, origin, bin_dir, mode):
    """Pin the updated Casework policy in the independent registry definition too."""
    target = root / "owners"
    target.mkdir(mode=0o700)
    licensing.project(target, "decision", origin, bin_dir)
    path = target / "casework/casework.yaml"
    model = read(path)
    rules = model["reviewPolicies"]["licence_renewal"]["outcomes"]
    assert rules["decline"]["reasonRequired"] is True and rules["renew"]["reasonRequired"] is False
    for outcome in OUTCOMES.values():
        configure_rule(rules[outcome], mode)
    write(path, model)
    policy = licensing.policies(target, bin_dir)["licence_renewal"]
    registry = target / "breg/registry.yaml"
    model = read(registry)
    model["actions"]["renew_licence"]["commitGuards"]["approval"]["policy"] = policy
    write(registry, model)
    return policy


def sources(root, mode):
    """Publish a reason only on the outcomes named for the policy. A missing one stays out."""
    author = root / "author"
    source = PRODUCTS / "flow/examples/decision"
    project = author / "examples/decision"
    shutil.copytree(source, project, ignore=shutil.ignore_patterns("providers"))
    mappings = author / "mappings/decision"
    shutil.copytree(PRODUCTS / "flow/mappings/decision", mappings)
    if mode != "none":
        path = mappings / "casework.json"
        mapping = read(path)
        [rule] = mapping["operations"]["review"]
        field = dict(type="string", basis="confirmed", maximumLength=128, maximumUtf8Bytes=512,
                     nonblankWithoutControls=True, on=list(OUTCOMES), publish=bool(PUBLISHED[mode]))
        if mode == "optional":
            field["optional"] = True
        rule["contract"]["outputs"]["publicReason"] = field
        write(path, mapping)
    publish(project, [TERMINALS[status] for status in PUBLISHED[mode]])
    if mode != "none":
        for name, status, visible in [("success", "approved", "The filing qualifies"),
                                      ("declined", "rejected", "The filing does not qualify")]:
            path = project / "examples" / (name + ".json")
            example = read(path)
            if mode == "optional":
                # This copy expects an empty result, also where the reason is published.
                assert example["expect"]["output"] == {}
                write(path.with_name(name + "-no-reason.json"), example)
            response(example, "review")["publicReason"] = visible
            if status in PUBLISHED[mode]:
                example["expect"]["output"] = dict(reason=visible)
            write(path, example)
    return project


def publish(project, targets):
    path = project / "processes/service.bpmn"
    graph = path.read_text()
    for target in targets:
        end = f'<endEvent id="{target}"/>'
        assert graph.count(end) == 1
        graph = graph.replace(end, f'<endEvent id="{target}"><extensionElements>'
                              '<flow:output name="reason" from="review.publicReason"/>'
                              '</extensionElements></endEvent>')
    path.write_text(graph)


def check_refusal(mode, problem, headers, *markers):
    excludes([problem, list(headers.items())], *markers)
    assert problem["code"] == "request.invalid"
    assert headers.get("registry-casework-validation-path") == "$.publicReason"
    expected = {"required": "public-reason-required", "none": "public-reason-not-declared"}
    assert headers.get("registry-casework-validation-reason") == expected[mode]


def check_producer(result, headers, private, public):
    """A plain decision has no form, comment, or copy of public text in metadata."""
    metadata = {key: value for key, value in result.items() if key != "publicReason"}
    excludes(result, private)
    excludes([metadata, list(headers.items())], private, public)
    assert set(metadata) == {"resultId", "requestId", "subject", "policy", "submissionDigest",
                             "status", "outcome", "completedAt", "availableUntil"}


def check_recipient(status, view, headers, private, public):
    """Only the output may differ from the operator's complete terminal view."""
    excludes(view, private)
    excludes([status, list(headers.items())], private, public)
    assert "output" not in status and "output" in view
    assert view == dict(status, output=view["output"])
    return view["output"]


def check_release(result, output, visible, private, *, publish=True, status="rejected"):
    excludes([result, output], private)
    assert result["status"] == status and result["outcome"] == OUTCOMES[status]
    assert "reason" not in result
    if visible is None:
        assert "publicReason" not in result and output == {}
    else:
        assert result.get("publicReason") == visible
        assert output == ({"reason": visible} if publish else {})


def check_audit(entries, expected):
    decisions = [entry["record"] for entry in entries
                 if entry["record"].get("event") == "casework.review-decided"
                 and "accountabilityEventId" in entry["record"]]
    for key in ("accountabilityEventId", "reviewRequestPseudonym"):
        assert len({record[key] for record in decisions}) == len(expected)
    for record in decisions:
        assert not {"reason", "publicReason", "result", "reviewRequestId", "reviewTaskId"} & record.keys()
    flags = [record["publicReasonGiven"] for record in decisions]
    assert all(type(flag) is bool for flag in flags)
    assert flags == expected


def check_projection(result, projection, private):
    excludes(projection, private)
    keys = {"status", "outcome", "completedAt"}
    if "publicReason" in result:
        keys.add("publicReason")
    expected = {key: result[key] for key in keys}
    if result["status"] == "approved":
        expected["receipt"] = result["resultId"]
    assert projection == expected


def protected_projection(root, host, run, result, private):
    """Inspect only the reviewed step in this exercise's disposable Flow database."""
    url = host.env["DATABASE"]
    assert urlsplit(url).hostname == "127.0.0.1"
    with psycopg.connect(url, sslmode="verify-full", sslrootcert=root / "ca.pem",
                         options="-c default_transaction_read_only=on") as db:
        assert db.pgconn.ssl_in_use
        [(output, evidence)] = db.execute(
            "SELECT output, evidence->'result' FROM registry_flow.flow_effects "
            "WHERE run_id=%s AND request #>> '{call,step}'='review' AND phase='confirmed'", (run,)).fetchall()
        excludes(evidence, private)
        assert evidence == result
        check_projection(result, output, private)


def refuse_unsafe_output(root, project, flow):
    """Without the publication grant no outcome can release the reason."""
    bad = root / "unsafe"
    shutil.copytree(project, bad)
    mapping = read(root / "author/mappings/decision/casework.json")
    [review] = mapping["operations"]["review"]
    review["contract"]["outputs"]["publicReason"]["publish"] = False
    path = root / "unsafe.json"
    write(path, mapping)
    provider = bad / "contracts/providers/casework.licensing.json"
    provider.unlink()
    licensing.report(flow, "export", path, "--owner-report", root / "casework-report.json",
                     "--output", provider)
    for target in TERMINALS.values():
        graph = "processes/service.bpmn"
        shutil.copyfile(PRODUCTS / "flow/examples/decision" / graph, bad / graph)
        publish(bad, [target])
        result = subprocess.run([flow, "check", bad, "--format", "json"], capture_output=True,
                                timeout=60, check=False)
        assert result.returncode != 0
        diagnostics = json.loads(result.stdout)["diagnostics"]
        assert any(d["code"] == "flow.mapping.invalid" and d["field"] == target + ".reason"
                   for d in diagnostics)
        print("Refused terminal mapping of unpublished text", target, flush=True)


def rejected_attempt(task, subject, private, public, mode):
    before = task.call("")
    assert before["heldByCaller"]
    _, problem, headers = task.owners.request(
        "casework", task.task + "/decisions", task.person, method="POST",
        revision=before["revision"], key="bad-" + before["taskId"],
        body=dict(decision=subject), expected=(400,))
    check_refusal(mode, problem, headers, private, public)
    after = task.call("")
    excludes([before, after], private, public)
    assert after["heldByCaller"] and after["revision"] == before["revision"]
    pending = task.producer("/result", expected=(202,))
    excludes(pending, private, public)


def drive(root, owners, host, policy, mode, private, public):
    office.staff_office(owners)
    seen = set()
    for index, (settled, invalid, supply) in enumerate(journeys(mode)):
        _, category, expiry = register.CASES[index % len(register.CASES)]
        number = f"L-{101 + index}"
        name = "Workshop " + number
        company = business.company(owners, number, name)
        record = register.file_renewal(owners, number, category, expiry, business=company)
        _, reference, revision = hosted.committed_record(owners, host.hook["eventType"], index)
        assert revision == 2
        admission = host.admitted(reference)
        task = reviews.claim(owners, host, admission, policy, "staff", seen)
        assert task.subject["id"] == record and task.subject["version"] == "2"
        assert task.snapshot == dict(registrationNumber=number, businessName=name,
                                     currentExpiry=register.CURRENT, newExpiry=expiry)
        excludes([task.context, task.accepted], private, public)
        decision = (dict(type="approve", outcome="renew") if settled == "approved" else
                    dict(type="reject", outcome="decline", reason=private))
        # A previous filing's public reason must never satisfy this one.
        text = f"{public}-{index}"
        if invalid is not None:
            attempt = dict(decision, publicReason=text) if invalid else decision
            rejected_attempt(task, attempt, private, public, mode)
        if supply:
            decision["publicReason"] = text
        result = task.settle(decision)
        _, replayed, headers = owners.request("casework", task.request + "/result", office.WORKER)
        check_producer(replayed, headers, private, public)
        assert replayed == result
        # Human staff credentials must not double as a producer grant.
        _, denied, headers = owners.request("casework", task.request + "/result", "staff",
                                           expected=(403, 404))
        excludes([denied, list(headers.items())], private, public)
        final = host.completed(admission, TERMINALS[settled], reference)
        reader = {"Authorization": "Bearer " + host.env["RESULT_READER"]}
        _, view, headers = exchange(host.origin, final["statusLink"], reader)
        output = check_recipient(final, view, headers, private, public)
        check_release(result, output, text if supply else None, private,
                      publish=settled in PUBLISHED[mode], status=settled)
        protected_projection(root, host, final["run"], result, private)
        row = register.inspect_licence(owners, record)
        assert row["domainData"]["status"] == "filed" and int(row["revisionId"]) == 2
        assert not reviews.pending(owners, "staff")
        status = host.cli("call", "--token-ref", "secret:env/OPERATOR", "status", final["run"])
        assert "output" not in status
        excludes([status, admission, final, host.lookup(reference), row], private, public)
        print("Public reason", mode, settled, "supplied", supply, "invalid attempt refused", invalid is not None,
              "result released", bool(output), "writes", 0, flush=True)
    assert len(seen) == len(journeys(mode))


@contextmanager
def observed_host(host, log):
    """Capture both server streams locally to check the diagnostics after shutdown."""
    with log.open("xb") as target:
        worker = subprocess.Popen(host.command + ["serve"], env=host.env,
                                  stdout=target, stderr=subprocess.STDOUT)
        try:
            def ready():
                if worker.poll() is not None:
                    raise RuntimeError("worker exited before serving")
                try:
                    exchange(host.origin, "/v1/capabilities", expected=(401,))
                except OSError:
                    return False
                return True
            wait_for(ready, 60)
            yield
        finally:
            if worker.poll() is None:
                worker.terminate()
                try:
                    worker.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    worker.kill()
                    worker.wait()


def check_journals(root, owners, mode, private, public):
    state = Path(owners.env["RSTACK_DEV_STATE_DIR"]) / owners.run
    activity = state / "casework-audit/audit.jsonl"
    host_audit = root / "audit.jsonl"
    assert activity.stat().st_size and host_audit.stat().st_size
    check_audit([json.loads(line) for line in activity.read_text().splitlines()],
                [supply for _, _, supply in journeys(mode)])
    logs = list((state / "logs").glob("*.log"))
    assert any(log.name.startswith("casework-") for log in logs)
    for path in [*logs, *state.glob("*-audit/audit.jsonl"), host_audit, root / "flow.log"]:
        excludes(path.read_bytes(), private, public)
    print("Checked owner and Flow journals, logs and presence flags", flush=True)


def exercise(args, mode):
    with tempfile.TemporaryDirectory(prefix="reasons-") as scratch, ExitStack() as stack:
        root = Path(scratch)
        address, origin, env = issuance.host_environment(args, root, stack)
        pin = definitions(root, origin, args.bin_dir, mode)
        owners = stack.enter_context(launch("decision", args.bin_dir, args.postgres_bin_dir,
                                            hook_origin=origin, candidate=root))
        flow = args.bin_dir / "flow"
        project = licensing.authored(root, sources(root, mode), owners, flow)
        if mode == "optional":
            refuse_unsafe_output(root, project, flow)
        test = licensing.report(flow, "test", project)
        package = root / "package"
        build = licensing.report(flow, "build", project, "--output", package)
        assert build["digest"] == test["digest"]
        verify = licensing.report(flow, "verify", package, "--digest", test["digest"])
        assert verify["digest"] == test["digest"]
        print("Verified", mode, build["digest"], "policy", pin["digest"], flush=True)

        config, roles, hook = hosted.installation("decision", owners, project, env)
        assert set(config["providers"]["register"]["operations"]) == {"read"}
        [selection] = config["providers"]["offices"]["operations"]["review"]["variants"]
        assert selection["human"]["policy"] == pin
        if mode != "none":
            selection["human"]["publicReason"] = "publicReason"
        write(root / "installation.yaml", config)
        host = issuance.create_host(args, root, env, address, origin, hook, roles, build["digest"])
        host.cli("capabilities")
        host.cli("migrate")
        plan = host.cli("plan")
        host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
        private = "confidential-" + secrets.token_hex(16)
        public = "public-" + secrets.token_hex(16)
        with observed_host(host, root / "flow.log"):
            drive(root, owners, host, pin, mode, private, public)
            excludes([owners.dev("status", owners.run), host.cli("capabilities"), host.cli("plan")],
                     private, public)
        check_journals(root, owners, mode, private, public)


def digests(directory):
    result = {}
    for tool in TOOLS:
        with (directory / tool).open("rb") as file:
            result[tool] = hashlib.file_digest(file, "sha256").hexdigest()
    return result


def main():
    if not __debug__:
        raise RuntimeError("enable test assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    parser.add_argument("--policy", choices=CASES)
    args = parser.parse_args()
    args.bin_dir = args.bin_dir.resolve(strict=True)
    args.flow_bin_dir = args.bin_dir
    initial = digests(args.bin_dir)
    for mode in ([args.policy] if args.policy else CASES):
        exercise(args, mode)
        assert digests(args.bin_dir) == initial
    print(json.dumps(dict(publicReasons="passed", policies=[args.policy] if args.policy else list(CASES),
                          sha256=initial), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()

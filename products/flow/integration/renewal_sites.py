# SPDX-License-Identifier: Apache-2.0
"""Drive the checked two-site renewal on disposable Flow, Casework and BReg hosts."""

import argparse
import os
import tempfile
from contextlib import ExitStack
from pathlib import Path

import group_register
import group_runs
import hosted
import human_runs as office
import issuance_runs
import licensing
import register_runs as register
import rich_reviews as reviews
import signed_runs
from delivery import reject_leaks
from projects import PRODUCTS, read, write
from receiver import wait_for
from services import launch

SOURCE = PRODUCTS / "flow/examples/renewal-sites"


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
    assert plan["packageDigest"] == tested["digest"] and plan["interpreterVersion"] == "2.0.0"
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


def install(args, root, stack):
    address, origin, env = issuance_runs.host_environment(args, root, stack)
    owners = stack.enter_context(launch("grouped", args.bin_dir, args.postgres_bin_dir, hook_origin=origin))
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
    write(root / "installation.yaml", config)
    host = issuance_runs.create_host(args, root, env, address, origin, hook, roles, digest)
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


def claim(host, admission, owners, pins, subject, count, person):
    def ready():
        status = host.status(admission)
        assert status["state"] not in ("failed", "blocked", "completed", "cancelled"), status["reason"]
        tasks = reviews.pending(owners, person)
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


def exercise(args):
    with tempfile.TemporaryDirectory(prefix="flow-sites-") as private, ExitStack() as stack:
        host, owners, pins = install(args, Path(private), stack)
        with hosted.serving(host.command, host.env, host.origin):
            number, category, proposed = register.CASES[0]
            filing = group_register.file_renewal(owners, number, category, proposed)
            _, reference, revision = hosted.committed_record(owners, host.hook["eventType"], 0)
            assert revision == 2
            admission = host.admitted(reference)
            identity = group_runs.filing_identity(owners, filing)
            held = claim(host, admission, owners, pins, identity["subject"], 3, "staff")
            opening(held, number, pins)
            wait_for(lambda: host.status(admission)["occurrences"]["byState"] ==
                     {"accepted": 3, "confirmed": 2}, 60)
            print("Two confirmed reads, file and both site checks accepted together", flush=True)
            hosted.check_delivery(owners)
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
    parser.add_argument("--scenario", choices=("initial",), required=True)
    args = parser.parse_args()
    args.flow_bin_dir = args.flow_bin_dir or args.bin_dir
    exercise(args)

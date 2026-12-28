# SPDX-License-Identifier: Apache-2.0
"""Run the inspection service with disposable BReg, Casework and Documents owners.

Use the hosted integration prerequisites, Pillow for synthetic JPEGs, and the
Casework report-file journey's loopback object store. From this directory run
`python3 rich_runs.py` for the finding alone and `python3 rich_runs.py --show-report`
for the version that displays the required PDF. Each invocation checks fresh
owner exports, executes the examples, builds and activates a separate package.
Supply --expected-digest to require a specific previously reviewed build.
"""
import argparse
import os
import subprocess
import tempfile
from contextlib import ExitStack
from copy import deepcopy
from pathlib import Path

import delivery_runs as delivery
import hosted
import human_runs as office
import issuance_runs as issuance
import licensing
import register_runs as register
import rich_projects as project
import rich_reviews as reviews
import signed_runs
from delivery import reject_leaks
from projects import write


def configuration(service, authored, env, shown, pins):
    """Reuse the licensing grants and issuer, then bind the selected inspection policy."""
    config, roles, hook = hosted.installation("renewal-files", service, authored, env, None)
    config["hooks"] = {"inspection": hook}
    providers = config["providers"]
    actions = providers["register"]["operations"]["action"]
    action = actions["variants"][0]["register"]["action"]
    guard = action["approval"]
    del guard["resultFields"], guard["resultFiles"]
    project.bind_action(action, shown)
    operations = providers["offices"]["operations"]
    question, decision = project.human_bindings(pins, shown)
    operations["review"]["variants"] = [decision]
    operations["ask"] = dict(operations["review"], variants=[question])
    return config, roles, hook


def negative_installations(root, host, config, shown):
    """Each bad installation must fail its own plan before the good plan is applied."""
    def refuse(label, change):
        bad = deepcopy(config)
        operations = bad["providers"]["offices"]["operations"]
        decision = operations["review"]["variants"][0]["human"]
        action = bad["providers"]["register"]["operations"]["action"]["variants"][0]["register"]["action"]
        change(action, decision)
        path = root / "invalid.yaml"
        write(path, bad)
        result = subprocess.run(host.command[:-1] + [path, "plan"], capture_output=True,
                                timeout=60, env=host.env, check=False)
        assert result.returncode == 1, label
        print("Refused before activation", label, flush=True)

    refuse("decision missing answer", lambda _a, h: h.pop("answers"))
    refuse("ordinary action", lambda a, _h: a.pop("approval"))
    refuse("wrong answer role", lambda a, _h: a["approval"].update(answers={"wrong": "inspect"}))
    if shown:
        refuse("scalar-only guard", lambda a, _h: a["approval"].pop("contextFiles"))
        refuse("photo substituted for report",
               lambda _a, h: h["shownFiles"]["report"].update(source=dict(field="photos", index=0)))


def activate(root, host, config, digest, shown):
    write(root / "installation.yaml", config)
    host.cli("capabilities")
    host.cli("migrate")
    plan = host.cli("plan")
    negative_installations(root, host, config, shown)
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    print("Activated inspection", 2 if shown else 1, digest, plan["planDigest"], flush=True)


def check_approval(data, receipt):
    for name, field in (("requestId", "approvalRequestId"), ("resultId", "approvalResultId")):
        if receipt is None:
            assert data.get(field) is None
        else:
            assert receipt[name] and data[field] == receipt[name]


def drive(owners, host, pins, shown):
    office.staff_office(owners)
    seen = set()
    for index, count in enumerate([0, 2, 10, None]):
        number = "L-" + str(740 + index)
        expiry = "2028-01-31"
        record = register.file_renewal(owners, number, "retail", expiry)
        _, reference, revision = hosted.committed_record(owners, host.hook["eventType"], index)
        assert revision == 2
        admission = host.admitted(reference)
        task = reviews.claim(owners, host, admission, pins["site_visit"], "staff", seen)
        subject = task.subject
        assert subject["id"] == record and subject["version"] == "2"
        assert task.snapshot == dict(registrationNumber=number)
        answer, content = reviews.inspect(task, count, shown)
        approved = count in (0, 10)
        if count is None:
            assert answer["outcome"] == "no-visit" and "result" not in answer
            expected = "inspect_unable"
        else:
            assert answer["outcome"] == "inspected"
            task = reviews.claim(owners, host, admission, pins["licence_renewal"], "relief", seen)
            assert task.subject == subject
            display = dict(registrationNumber=number, currentExpiry=register.CURRENT, newExpiry=expiry,
                           finding=answer["result"]["finding"])
            approval = reviews.decide(task, display, answer, content, shown, approved)
            expected = "done" if approved else "review_rejected"
        terminal = host.completed(admission, expected, reference)
        row = register.inspect_licence(owners, record)
        data = row["domainData"]
        assert row["recordId"] == record and int(row["revisionId"]) == (3 if approved else 2)
        assert data["registrationNumber"] == number and data["status"] == ("renewed" if approved else "filed")
        assert data["currentExpiry"] == (expiry if approved else register.CURRENT)
        check_approval(data, approval if approved else None)
        assert not reviews.pending(owners, "staff")
        reviews.verify_retained(owners, answer, content)
        output = host.output(terminal)
        assert output == {}
        reject_leaks([admission, terminal, output, data], *reviews.confidential(answer))
        print("Owner proof", answer["outcome"], "photos", count, "outcome", expected,
              "revision", row["revisionId"], "writes", int(approved), flush=True)
    assert len(seen) == 7


def exercise(args):
    if not __debug__:
        raise RuntimeError("run without Python optimization to keep assertions enabled")
    shown = args.show_report
    with tempfile.TemporaryDirectory(prefix="inspection-") as private, ExitStack() as stack:
        root = Path(private)
        address, origin, env = issuance.host_environment(args, root, stack)

        definitions = project.owners(root, args.bin_dir, origin, shown)
        custody = signed_runs.launch(root, definitions, args.bin_dir, args.postgres_bin_dir,
                                     prepare_custody=project.custody)
        endpoint, credentials = stack.enter_context(custody)
        owners = stack.enter_context(delivery.owners(args.bin_dir, args.postgres_bin_dir,
                                                     prepare=lambda *_: definitions))
        owners.origins["casework"] = endpoint
        owners.roles.update(credentials)
        pins = licensing.policies(owners.source, owners.bin_dir)
        flow = args.flow_bin_dir / "flow"
        source = project.with_report(root) if shown else project.PROJECT
        authored = licensing.authored(root, source, owners, flow)
        checked = licensing.report(flow, "test", authored)
        build = licensing.report(flow, "build", authored, "--output", root / "package")
        assert checked["digest"] == build["digest"]
        if args.expected_digest and args.expected_digest != build["digest"]:
            raise ValueError("the reviewed inspection package digest did not match")
        config, roles, hook = configuration(owners, authored, env, shown, pins)
        host = issuance.create_host(args, root, env, address, origin, hook, roles, build["digest"])
        activate(root, host, config, build["digest"], shown)
        stack.enter_context(hosted.serving(host.command, host.env, host.origin))
        drive(owners, host, pins, shown)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=hosted.STACK / "target/debug")
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    parser.add_argument("--show-report", action="store_true", help="use version 2 with the signed report")
    parser.add_argument("--expected-digest", help="abort if the package digest changed")
    args = parser.parse_args()
    args.bin_dir = args.bin_dir.resolve()
    args.flow_bin_dir = (args.flow_bin_dir or args.bin_dir).resolve()
    args.postgres_bin_dir = args.postgres_bin_dir.resolve()
    exercise(args)


if __name__ == "__main__":
    main()

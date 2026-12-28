# SPDX-License-Identifier: Apache-2.0
"""Keep an open question on its exact package while activating the next service version."""
import shutil

from admission import check_admission, check_single_run
import human_runs as office
import licensing
from projects import read, write
from receiver import wait_for
import register_runs as register
from services import exchange


def exercise(root, project, binaries, host, service, workers, serving, run):
    office.staff_office(service)
    policy = licensing.policies(service.source, service.bin_dir)["premises_inspection"]
    number, category, initial = register.CASES[0]
    record = register.file_renewal(service, number, category, initial)
    wait_for(lambda: service.events, 90)
    first = check_admission(service, host.origin, host.headers, "licence")

    def queue():
        return service.request("casework", "/v1/review-tasks?queue=licensing", "staff")[1]["items"]

    [original] = wait_for(queue, 90)
    assert original["subject"]["id"] == record and first["version"] == "1"
    workers.close()
    prior = root / "runtime.yaml"
    next_project = root / "replacement"
    shutil.copytree(project, next_project)
    path = next_project / "flow.yaml"
    manifest = read(path)
    manifest["project"]["version"] = "2"
    write(path, manifest)
    package = root / "package2"
    report = run([binaries / "flow", "build", next_project, "--output", package, "--format", "json"], host.env)
    assert report["ok"]
    settings = read(prior)
    assert report["digest"] != settings["package"]["expectedDigest"]
    settings["package"] = dict(root=str(package), expectedDigest=report["digest"])
    print("Package", report["digest"], flush=True)
    path = root / "runtime2.yaml"
    write(path, settings)
    host.command[host.command.index(prior)] = path
    omitted = host.cli("plan")
    assert omitted.get("openRunConflict") == "prior-installation-mismatch"
    host.cli("apply", "--operator", "supervisor", "--approved-plan", omitted["planDigest"], denied=True)
    plan = host.cli("plan", "--prior", prior)
    assert len(plan["priorBindingRevisions"]) == 1 and not plan.get("openRunConflict")
    print("Plan", plan["planDigest"], flush=True)
    host.cli("apply", "--operator", "supervisor", "--approved-plan", plan["planDigest"], "--prior", prior)
    workers.enter_context(serving(host.command, host.env, host.origin, prior=prior))

    def replay():
        for route, raw, signed in service.events:
            headers = {k: signed[k] for k in ("Content-Type", "webhook-id", "webhook-timestamp", "webhook-signature")}
            result = exchange(host.origin, route, headers, method="POST", body=raw, expected=(202,))[1]
            assert result == first

    replay()
    assert queue() == [original]
    result = office.decide(service, policy, dict(registrationNumber=number),
                           dict(type="answer", outcome="inspected",
                                result=dict(inspectedOn="2027-01-10", finding="clear")))
    assert result["requestId"] == original["requestId"]
    done = host.completed(first, "done", None)
    replay()
    assert done["version"] == "1" and not queue()
    from json import loads
    reference = loads(service.events[0][1])["subject"]["recordReference"]
    check_single_run(first, done, host.lookup(reference))
    assert int(register.inspect_licence(service, record)["revisionId"]) == 2
    print("Replay across activation retained one original run and one task. No register mutation.")

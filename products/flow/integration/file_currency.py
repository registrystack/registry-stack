# SPDX-License-Identifier: Apache-2.0
"""Exercise a signed file display and a versioned BReg filing with installed owners.

Run with the prerequisites of rich_runs.py. A later inspection report is distinct
from the immutable version approved in the original decision. The clerk can
amend the actual filing between the final owner read and the BReg action.
"""
import argparse
import json
import os
import tempfile
from contextlib import ExitStack
from copy import deepcopy
from pathlib import Path
from threading import Event

import currency_runs as currency
import delivery_loss
import delivery_runs
import filing_order
import hosted
import human_runs as office
import issuance_runs
import licensing
import register_runs as register
import rich_projects
import rich_reviews as reviews
import rich_runs
import signed_runs
from delivery import reject_leaks
from issuance_archive import report
from projects import PRODUCTS, read, response, write
from receiver import wait_for


def owners(root, binaries, origin):
    source = rich_projects.owners(root, binaries, origin, True)
    filing_order.amendable(source)
    path = source / "breg/registry.yaml"
    model = read(path)
    # Corrections preserve filed status and must not start another process.
    hook, = model["recordTypes"]["licence"]["hooks"]
    hook["when"]["changed"] = ["status"]
    write(path, model)
    return source


def package(root, service, flow):
    """Ask the same office for an independent report after the signature."""
    source = rich_projects.with_report(root)
    path = source / "processes/service.bpmn"
    process = path.read_text()
    task = process[process.index('    <userTask id="inspect">'):process.index('    <userTask id="decide">')]
    ends = process[process.index('    <endEvent id="inspect_unable"'):process.index('    <endEvent id="review_rejected"')]
    routes = process[process.index('    <sequenceFlow id="path3"'):process.index('    <sequenceFlow id="path8"')]
    followup = (task + ends + routes).replace("inspect", "followup")
    followup = followup.replace('id="path', 'id="later').replace('targetRef="decide"', 'targetRef="renew"')
    original = 'sourceRef="review_route" targetRef="renew"'
    assert process.count(original) == 1
    process = process.replace(original, 'sourceRef="review_route" targetRef="followup"')
    path.write_text(process.replace("  </process>", followup + "  </process>"))
    example = source / "examples/success.json"
    scenario = read(example)
    later = dict(response(scenario, "inspect"), reportVersion="fixture:later-report", finding="blocked")
    scenario["events"].insert(-1, dict(step="followup", response=later))
    calls = scenario["expect"]["calls"]
    calls.insert(-1, dict(calls[1], step="followup"))
    write(example, scenario)
    authored = licensing.authored(root, source, service, flow)
    checked = licensing.report(flow, "test", authored)
    built = licensing.report(flow, "build", authored, "--output", root / "package")
    assert checked["digest"] == built["digest"]
    licensing.report(flow, "verify", root / "package", "--digest", checked["digest"])
    return authored, checked


def check_evidence(command, display, answer, decision):
    """Match both the protected approval and the actual BReg file input."""
    rich_runs.check_approval(command, decision)
    work = json.loads(command["approvalSubmission"])
    assert set(work) == {"workId", "request"} and work["workId"]
    submitted = work["request"]
    assert submitted["subject"] == answer["subject"] == decision["subject"]
    assert submitted["subject"]["id"] == command["licenceId"]
    assert submitted["subject"]["version"] == "2"
    evidence = {k: answer[k] for k in ("requestId", "resultId", "submissionDigest")}
    snapshot = dict(display=display, answers=dict(inspection=evidence))
    assert submitted["context"] == dict(mode="submitted", snapshot=snapshot)
    assert json.loads(command["report"]) == display["report"] == answer["result"]["report"]


class Witness(delivery_loss.Evidence):
    """Observe genuine owner replies. The final revision read can be delayed unchanged."""
    def __init__(self):
        super().__init__()
        self.checked = Event()
        self.release = Event()
        self.observed = []

    def drop_reply(self, tag, status, path, request, reply):
        if tag == "conditions":
            self.observed.append((tag, status))
        if tag == "licence" and self.observed[-1:] == [("conditions", 200)]:
            row = json.loads(reply)["data"]
            self.observed.append((tag, row["recordId"], row["revisionId"], row["domainData"]))
            self.checked.set()
            assert self.release.wait(20)
        if tag == "renew":
            outcome = json.loads(reply)
            self.observed.append((tag, status, json.loads(request)["input"],
                                  outcome.get("code"), outcome.get("results")))
        return False


def amend(service, record):
    path = "/v1/actions/amend_renewal"
    target = dict(licenceId=record)
    terms = service.request("breg", path + "/target-conditions", "clerk", method="POST",
                            body=dict(input=target))[1]
    command = dict(input=dict(**target, proposedExpiry="2030-07-29"), preconditions=terms["preconditions"])
    receipt = service.request("breg", path, "clerk", method="POST", key="amend", body=command)[1]
    assert receipt["results"]["licence"]["revision"] == 3
    row = register.inspect_licence(service, record)
    assert row["domainData"]["proposedExpiry"] == "2030-07-29"
    assert row["domainData"]["status"] == "filed"
    rich_runs.check_approval(row["domainData"], None)
    return row


def inspect(task, number, finding):
    content = report(number)
    file = task.attach("report", 0, "application/pdf", content)
    result = dict(report=file, finding=finding, inspectedOn=reviews.VISIT, capacity=36, photos=[])
    answer = task.settle(dict(type="answer", outcome="inspected", result=result))
    return answer, [content]


def exercise_case(service, host, pins, witness, seen, index, changed):
    number = "L-" + str(870 + index)
    expiry = "2028-01-31"
    witness.observed.clear()
    witness.checked.clear()
    witness.release.clear()
    record = register.file_renewal(service, number, "retail", expiry)
    _, reference, revision = hosted.committed_record(service, host.hook["eventType"], index)
    assert revision == 2
    admission = host.admitted(reference)
    filed = register.inspect_licence(service, record)
    assert filed["revisionId"] == "2" and filed["domainData"]["status"] == "filed"
    terms = {name: filed["domainData"][name] for name in register.FILED}
    raw = json.dumps(dict(recordId=record, revision=2, **terms), sort_keys=True, separators=(",", ":"))
    subject = dict(source="licensing", type="licence", id=record, version="2", digest=reviews.digest(raw.encode()))

    def claim(policy, person):
        task = reviews.claim(service, host, admission, pins[policy], person, seen)
        assert task.subject == subject
        if policy == "site_visit":
            assert task.snapshot == dict(registrationNumber=number)
        return task

    answer, contents = inspect(claim("site_visit", "staff"), 500 + 2 * index, "clear")
    display = dict(registrationNumber=number, currentExpiry=register.CURRENT, newExpiry=expiry,
                   finding=answer["result"]["finding"])
    signature = claim("licence_renewal", "relief")
    approval = reviews.decide(signature, display, answer, contents, True, True)
    assert approval["status"] == "approved"
    # The next report concerns the same protected filing. It is separate work,
    # neither an amendment to the first result nor a new authority for renewal.
    try:
        later, other = inspect(claim("site_visit", "staff"), 501 + 2 * index, "blocked")
        assert all(answer[key] != later[key] for key in ("requestId", "resultId", "submissionDigest"))
        assert all(answer["result"]["report"][key] != later["result"]["report"][key]
                   for key in ("documentId", "versionId", "digest"))
        assert witness.checked.wait(75)
        assert witness.observed == [("conditions", 200), ("licence", record, "2", dict(currentExpiry=register.CURRENT))]
        assert register.inspect_licence(service, record) == filed
        if changed:
            corrected = amend(service, record)
    finally:
        witness.release.set()
    if changed:
        def finished():
            state = host.status(admission)
            return state if state["state"] in ("blocked", "failed", "completed") else None

        terminal = wait_for(finished, 90)
        assert terminal["state"] == "blocked", terminal["state"]
        assert terminal["reason"] == "condition-refused", terminal["reason"]
        assert not terminal.get("receipt") and not terminal.get("outcome")
    else:
        terminal = host.completed(admission, "done", reference)
        assert host.output(terminal) == {}
    _, _, action = witness.observed
    tag, status, command, code, effects = action
    assert tag == "renew" and command["finding"] == "clear" and command["newExpiry"] == expiry
    check_evidence(command, display, answer, approval)
    row = register.inspect_licence(service, record)
    if changed:
        assert (status, code, effects) == (412, "precondition.failed", None)
        assert row == corrected and row["domainData"]["currentExpiry"] == register.CURRENT
    else:
        assert status == 200 and not code and set(effects) == {"licence"}
        assert effects["licence"]["recordId"] == record and effects["licence"]["revision"] == 3
        assert row["domainData"]["status"] == "renewed" and row["domainData"]["currentExpiry"] == expiry
        rich_runs.check_approval(row["domainData"], approval)
    assert row["revisionId"] == "3" and not reviews.pending(service, "staff")
    assert signature.producer("/result") == approval
    for result, content in ((answer, contents), (later, other)):
        reviews.verify_retained(service, result, content)
        reject_leaks([admission, terminal, row["domainData"]], *reviews.confidential(result))
    print("Approved version matched", "filing amended" if changed else "filing unchanged",
          "later report distinct", "HTTP", status, code or "committed",
          "renewal effects", len(effects or {}), "revision", row["revisionId"], flush=True)


def exercise(args):
    with tempfile.TemporaryDirectory(prefix="file-currency-") as directory, ExitStack() as stack:
        root = Path(directory)
        address, origin, env = issuance_runs.host_environment(args, root, stack)
        definitions = owners(root, args.bin_dir, origin)
        custody = signed_runs.launch(root, definitions, args.bin_dir, args.postgres_bin_dir,
                                     prepare_custody=rich_projects.custody)
        endpoint, credentials = stack.enter_context(custody)
        service = stack.enter_context(delivery_runs.owners(args.bin_dir, args.postgres_bin_dir,
                                                           prepare=lambda *_: definitions))
        service.origins["casework"] = endpoint
        service.roles.update(credentials)
        pins = licensing.policies(service.source, service.bin_dir)
        authored, checked = package(root, service, args.bin_dir / "flow")
        config, roles, hook = rich_runs.configuration(service, authored, env, True, pins)
        witness = Witness()
        routes = {route: tag for route, tag in currency.ROUTES.items() if tag != "business"}
        relay = delivery_loss.transport(service.origins["breg"], routes, witness)
        provider = config["providers"]["register"]
        provider["endpoint"] = stack.enter_context(relay)
        provider["operations"]["action"]["attemptTimeoutMilliseconds"] = 30000
        host = issuance_runs.create_host(args, root, env, address, origin, hook, roles, checked["digest"])
        write(root / "installation.yaml", config)
        host.cli("capabilities")
        host.cli("migrate")
        plan = host.cli("plan")
        bad = deepcopy(config)
        removed = currency.action_binding(bad)["approval"].pop("contextFiles")
        assert removed == ["report"]
        currency.require_refusal(host, root, bad, "scalar-only-file-guard", "plan")
        host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
        print("Activated file currency", checked["digest"], plan["planDigest"], flush=True)
        stack.enter_context(hosted.serving(host.command, host.env, host.origin))
        office.staff_office(service)
        seen = set()
        for index, changed in enumerate((False, True)):
            exercise_case(service, host, pins, witness, seen, index, changed)
        assert len(seen) == 6


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without Python optimization to keep assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=os.environ.get("FLOW_BIN_DIR", PRODUCTS.parent / "target/debug"))
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    args = parser.parse_args()
    args.bin_dir = args.flow_bin_dir = args.bin_dir.resolve()
    args.postgres_bin_dir = args.postgres_bin_dir.resolve()
    exercise(args)
    print("Flow, BReg, Casework and Documents teardown passed")

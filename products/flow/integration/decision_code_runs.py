# SPDX-License-Identifier: Apache-2.0
"""Rename a v2 decision's approved route while keeping the native receipt binding."""

import json
import shutil
import subprocess
from copy import deepcopy

import business_runs as business
import hosted
import human_runs as office
import licensing
import question_runs as checks
import register_runs as register
import rich_reviews as reviews
from projects import PRODUCTS, read, response, write


def sources(root, origin, bins):
    owners = root / "owners"
    owners.mkdir(mode=0o700)
    licensing.project(owners, "decision", origin, bins)
    project = root / "author/examples/decision"
    shutil.copytree(PRODUCTS / "flow/examples/decision", project, ignore=shutil.ignore_patterns("providers"))
    mappings = root / "author/mappings/decision"
    shutil.copytree(PRODUCTS / "flow/mappings/decision", mappings)
    path = mappings / "casework.json"
    mapping = read(path)
    [review] = mapping["operations"]["review"]
    outputs = review["contract"]["outputs"]
    for field in outputs.values():
        for key in ("codes", "on"):
            if "approved" in field.get(key, []):
                field[key][field[key].index("approved")] = "endorsed"
    assert outputs["receipt"]["on"] == ["endorsed"]
    write(path, mapping)
    path = project / "processes/service.bpmn"
    path.write_text(path.read_text().replace('review.status = "approved"', 'review.status = "endorsed"'))
    path = project / "examples/success.json"
    example = read(path)
    response(example, "review")["status"] = "endorsed"
    write(path, example)
    # Show the exact authoring boundary before launching the disposable owners.
    report = root / "decision-report.json"
    write(report, licensing.report(bins / "caseworkctl", "explain", owners / "casework"))
    exported = subprocess.run([bins / "flow", "export", mappings / "casework.json",
                               "--owner-report", report, "--output", root / "decision-provider.json",
                               "--format", "json"], capture_output=True, timeout=60, check=False)
    result = json.loads(exported.stdout)
    if exported.returncode:
        for problem in result["diagnostics"]:
            print("Decision export", problem["code"], problem["field"], flush=True)
        raise AssertionError("Native decision export refused the renamed approval code")
    assert result["ok"]
    return project


def configure(config):
    [variant] = config["providers"]["offices"]["operations"]["review"]["variants"]
    human = variant["human"]
    assert human["receipt"] == "receipt" and human["outcomes"]["renew"]["settlement"] == "approved"
    human["outcomes"]["renew"]["code"] = "endorsed"
    bad = deepcopy(config)
    [variant] = bad["providers"]["offices"]["operations"]["review"]["variants"]
    outcomes = variant["human"]["outcomes"]
    outcomes["renew"]["code"], outcomes["decline"]["code"] = "rejected", "endorsed"
    return human["policy"], bad


def drive(root, owners, host, policy, stamp):
    office.staff_office(owners)
    requests, results, terminals = set(), set(), set()
    for index, (number, category, expiry) in enumerate(register.CASES):
        name = "Workshop " + number
        company = business.company(owners, number, name)
        record = register.file_renewal(owners, number, category, expiry, business=company)
        _, reference, revision = hosted.committed_record(owners, host.hook["eventType"], index)
        assert revision == 2
        admission = host.admitted(reference)
        task = reviews.claim(owners, host, admission, policy, "staff", requests)
        assert task.subject["id"] == record and task.subject["version"] == "2"
        assert task.snapshot == dict(registrationNumber=number, businessName=name,
                                     currentExpiry=register.CURRENT, newExpiry=expiry)
        receipt = task.producer("/acceptance")
        decision = (dict(type="approve", outcome="renew") if index == 0 else
                    dict(type="reject", outcome="decline", reason="Staff note stays private",
                         publicReason="Eligibility declined"))
        result = task.settle(decision)
        assert result["status"] == ("approved" if index == 0 else "rejected")
        assert task.producer("/acceptance") == dict(receipt, availableUntil=result["availableUntil"])
        final = host.completed(admission, "done" if index == 0 else "review_rejected", reference)
        assert host.output(final) == {} and not reviews.pending(owners, "staff")
        output = checks.projection(root, host, final["run"], "review", receipt, result)
        expected = dict(status="endorsed" if index == 0 else "rejected", outcome=decision["outcome"],
                        completedAt=result["completedAt"])
        if index == 0:
            expected["receipt"] = result["resultId"]
        assert output == expected
        row = register.inspect_licence(owners, record)
        assert int(row["revisionId"]) == 2 and row["domainData"]["status"] == "filed"
        results.add(result["resultId"])
        terminals.add(final["receipt"])
        print("Casework", result["status"], result["requestId"], result["resultId"],
              "projected", output["status"], "receipt", "receipt" in output, flush=True)
        print("Owner proof renamed decision requests=1 signatures=1 writes=0", flush=True)
    assert len(requests) == len(results) == len(terminals) == 2


if __name__ == "__main__":
    checks.main(variant="decision", source=sources, configure_install=configure, verify=drive)

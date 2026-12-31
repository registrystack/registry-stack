# SPDX-License-Identifier: Apache-2.0
"""Install one read-only directory check against two independent native BReg instances."""

import argparse
import json
import os
import secrets
import subprocess
import tempfile
from contextlib import ExitStack
from copy import deepcopy
from itertools import product
from pathlib import Path

import hosted
from projects import read, write
from services import PLATFORM, database, exchange

DIRECTORIES = (("branches", "district"), ("counters", "servingArea"))


def refused(host, config, code, label):
    path = host.command[-1].with_name("rejected.yaml")
    write(path, config)
    if code == "flow.access.denied":
        # The local role permits this profile. The live owner must withhold the field.
        hosted.run(host.command[:-1] + [path, "capabilities"], host.env)
    result = subprocess.run(host.command[:-1] + [path, "plan"], capture_output=True,
                            timeout=60, env=host.env, check=False)
    reason = json.loads(result.stderr).get("code") if result.returncode else "accepted"
    assert result.returncode == 1, (label, reason)
    hosted.check_refusal(result.stderr, code)
    print("Refused before activation", label, code)


def unreachable_status(host, config, root, project, binaries):
    """The author can model changed. This installed current-only reader cannot emit it."""
    from hashlib import sha256
    import shutil
    from dual_directory import report

    altered = shutil.copytree(project, root / "extra-status")
    path = altered / "contracts/providers/breg.branches.json"
    provider = read(path)
    outputs = provider["operations"]["read"][0]["outputs"]
    outputs["status"]["codes"].append("changed")
    outputs["zone"]["on"] = ["current"]
    write(path, provider)
    bpmn = altered / "processes/compare.bpmn"
    extra = """<exclusiveGateway id="read_route" gatewayDirection="Diverging"/>
    <endEvent id="changed"/>
    <sequenceFlow id="s1" sourceRef="branch" targetRef="read_route"/>
    <sequenceFlow id="current_row" sourceRef="read_route" targetRef="counter">
      <conditionExpression xsi:type="bpmn:tFormalExpression">branch.status = "current"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="changed_row" sourceRef="read_route" targetRef="changed">
      <conditionExpression xsi:type="bpmn:tFormalExpression">branch.status = "changed"</conditionExpression>
    </sequenceFlow>"""
    bpmn.write_text(bpmn.read_text().replace(
        "<definitions ", '<definitions xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
                         'xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" '
                         'expressionLanguage="urn:registry:flow:condition:1" ').replace(
        '<sequenceFlow id="s1" sourceRef="branch" targetRef="counter"/>', extra))
    case = read(altered / "examples/north-north.json")
    case["events"] = [dict(step="branch", response=dict(status="changed"))]
    case["expect"] = dict(rule={}, values={}, calls=case["expect"]["calls"][:1], end="changed", output={})
    write(altered / "examples/changed.json", case)
    package = root / "changed-package"
    report(binaries / "flow", "test", altered)
    digest = report(binaries / "flow", "build", altered, "--output", package)["digest"]
    runtime = read(root / "runtime.yaml")
    runtime["package"] = dict(root=str(package), expectedDigest=digest)
    write(root / "changed-runtime.yaml", runtime)
    command = list(host.command)
    command[command.index("--runtime") + 1] = root / "changed-runtime.yaml"
    changed = deepcopy(config)
    changed["providers"]["branches"]["expectedDigest"] = "sha256:" + sha256(path.read_bytes()).hexdigest()
    candidate = hosted.Host(host.origin, command, dict(host.env, BRANCHES_EXPORT=path.read_text()), None)
    # The altered project passes its source checks. The shared installation
    # check must identify the unsupported reader before opening an owner.
    site = root / "changed-installation.yaml"
    snapshot = root / "unreachable-target.json"
    write(site, changed)
    result = subprocess.run(
        [binaries / "flow-host", "--posture", "development", "--installation", site,
         "catalogue", "--service", root / "service.yaml", "--for-check", snapshot],
        env={key: value for key, value in candidate.env.items() if key.endswith("_EXPORT")},
        capture_output=True, timeout=60, check=False)
    assert result.returncode == 1 and not snapshot.exists()
    problem = json.loads(result.stderr)
    assert problem["code"] == "flow.target.unsupported", problem["code"]
    assert problem["path"] == "/providers/branches/operations/read/variants", problem["path"]
    print("Target refused the unsupported branch reader", problem["path"])
    refused(candidate, changed, "flow.deployment.incompatible", "unreachable read outcome")


def check_installation(host, config, owners, root, project, binaries):
    host.cli("capabilities")
    host.cli("migrate")
    unreachable_status(host, config, root, project, binaries)
    altered = deepcopy(config)
    bindings = altered["providers"]
    branch = bindings["branches"]["operations"]["read"]["variants"][0]["register"]
    counter = bindings["counters"]["operations"]["read"]["variants"][0]["register"]
    assert branch["registryRevision"] != counter["registryRevision"]
    counter["registryRevision"] = branch["registryRevision"]
    refused(host, altered, "flow.deployment.incompatible", "different owner's revision")
    unpinned = deepcopy(config)
    unpinned["providers"]["branches"]["expectedDigest"] = bindings["counters"]["expectedDigest"]
    refused(host, unpinned, "flow.deployment.incompatible", "different provider digest")
    limited = deepcopy(config)
    grant = limited["providers"]["counters"]["operations"]["read"]
    grant.update(profile="read-jurisdiction", tokenRef="secret:env/LIMITED")
    token = owners["counters"].token("limited")["Authorization"].split(" ", 1)[1]
    restricted = hosted.Host(host.origin, host.command, dict(host.env, LIMITED=token), None)
    refused(restricted, limited, "flow.access.denied", "owner withheld selected field")
    for route, owner in owners.items():
        assert not owner.request("breg", "/v1/records/" + route, "editor")[1]["items"]
    service = host.command[-1].with_name("service.yaml")
    roles = read(service)
    roles["roles"]["directory-worker"]["accessProfiles"]["counters"] = ["read-counters"]
    write(service, roles)
    plan = host.cli("plan")
    assert plan["operations"] == ["branches.read", "counters.read"]
    print("Operations", json.dumps(plan["operations"]), "plan", plan["planDigest"])
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")


def check_records(host, owners):
    rows = {}
    zones = ("north", "south")
    for route, field in DIRECTORIES:
        owner = owners[route]
        path = "/v1/records/" + route
        for zone in zones:
            data = {field: zone, "jurisdiction": "town"}
            record = owner.request("breg", path, "editor", method="POST", key="seed-" + zone,
                                   body={"data": data}, expected=(201,))[1]["data"]
            assert record["revisionId"] == "1" and record["domainData"] == data
            identifier = record["recordId"]
            rows[route, zone] = identifier
            selected = owner.request("breg", path + "/" + identifier + "?accessProfile=read-" + route,
                                     "reader")[1]["data"]
            assert selected["domainData"] == {field: zone}
            if route == "counters":
                restricted = owner.request("breg", path + "/" + identifier +
                                           "?accessProfile=read-jurisdiction", "limited")[1]["data"]
                assert restricted["domainData"] == {"jurisdiction": "town"}

    receipts = set()
    for branch, counter in product(zones, repeat=2):
        headers = {"Authorization": "Bearer " + host.env["INTAKE"],
                   "Idempotency-Key": "check-" + branch + "-" + counter}
        body = dict(branchId=rows["branches", branch], counterId=rows["counters", counter])

        def start():
            return exchange(host.origin, "/v1/flows/compare/runs", headers,
                            method="POST", body=body, expected=(202,))[1]

        admitted = start()
        result = host.completed(admitted, "checked", None)
        expected = "match" if branch == counter else "to-" + branch
        assert host.output(result) == {"routing": expected}
        assert start() == admitted
        receipts.add(result["receipt"])
        print("Directory check", branch, counter, expected)

    assert len(receipts) == 4
    for route, field in DIRECTORIES:
        items = owners[route].request("breg", "/v1/records/" + route, "editor")[1]["items"]
        assert len(items) == 2
        for zone in zones:
            row = owners[route].request("breg", "/v1/records/" + route + "/" + rows[route, zone],
                                        "editor")[1]["data"]
            assert row["revisionId"] == "1"
            assert row["domainData"] == {field: zone, "jurisdiction": "town"}
    print("Both independent owners confirmed the original four rows and revisions")


def exercise(binaries, postgres, expected):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    from dual_directory import author, installation, launch_owner

    with tempfile.TemporaryDirectory(prefix="directory-check-") as work, ExitStack() as stack:
        root = Path(work)
        project, digest = author(root, binaries, expected)
        owners = {name: stack.enter_context(launch_owner(root / name, name, binaries, postgres))
                  for name in ("branches", "counters")}
        assert len({owner.origins["breg"] for owner in owners.values()}) == 2
        print("Two independent BReg instances ready")
        db = stack.enter_context(database(root, postgres))
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR") if k in os.environ}
        env.update(hosted.operator(documents=True), DATABASE=db["RSTACK_DEV_DATABASE_URL"],
                   CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
        config, roles = installation(project, owners, env)
        assert env["BRANCHES_TOKEN"] != env["COUNTERS_TOKEN"]
        assert len({config["providers"][name]["audience"] for name in owners}) == 2
        address = "127.0.0.1:" + str(PLATFORM["port"]())
        runtime = hosted.runtime(root, digest, address)
        runtime["clients"]["counter-intake"] = dict(
            role="counter-intake", scopes={"flow:start": "start", "flow:own": "read-own",
                                           "flow:result": "read-result"})
        write(root / "runtime.yaml", runtime)
        write(root / "installation.yaml", config)
        write(root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                          kind="RStackService", roles=roles))
        command = [binaries / "flow-host", "--posture", "development", "--runtime", root / "runtime.yaml",
                   "--installation", root / "installation.yaml"]
        host = hosted.Host("http://" + address, command, env, None)
        check_installation(host, config, owners, root, project, binaries)
        with hosted.serving(command, env, host.origin):
            check_records(host, owners)
    print("Flow, two registers and databases stopped")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    parser.add_argument("--expected-digest", help="Require a separately reviewed package digest")
    args = parser.parse_args()
    exercise(args.bin_dir.resolve(), args.postgres_bin_dir.resolve(), args.expected_digest)

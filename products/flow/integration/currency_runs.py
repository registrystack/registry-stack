# SPDX-License-Identifier: Apache-2.0
"""Check an owner-defined name reservation at the instant of renewal.

Run python3 currency_runs.py --bin-dir DIR with FLOW_PG_BIN set. BReg requires
an available name at renewal. It checks for an existing reservation by name.
It enforces that predicate with a unique key and two effects in one Action.
The name itself is the reviewed snapshot. A later name change does not
rewrite it. The unique key protects only this equality predicate.
"""
import argparse
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
from copy import deepcopy
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from urllib.parse import urlencode

import delivery_loss
import delivery_runs
import hosted
import human_runs as office
import issuance_runs
import licensing
import projects
import register_runs as register
from projects import PRODUCTS, read, write
from receiver import wait_for

PROJECT = "renewal-business"
STATES = ["pending", "reserved"]


def owners(root, binaries, origin):
    source = projects.project(root, PROJECT, origin, binaries)
    path = source / "casework/casework.yaml"
    model = read(path)
    display = model["reviewPolicies"]["licence_renewal"]["displaySchema"]
    display["required"].append("standing")
    display["properties"]["standing"] = dict(type="string", enum=STATES)
    write(path, model)
    policy = licensing.policies(source, binaries)["licence_renewal"]

    path = source / "breg/registry.yaml"
    model = read(path)
    model["vocabularies"]["standing"] = dict(values=STATES)
    standing = register._field("standing", "vocabulary-code", vocabulary="standing")
    record = model["recordTypes"]["business"]
    record["fields"].append(standing)
    record["constraints"] = [dict(id="one-per-standing", type="unique", fields=["business-name", "standing"])]
    actions = model["actions"]
    start = actions["register_business"]
    start["plan"]["effects"][0]["set"]["standing"] = dict(value="pending")
    name, = start["inputs"]
    reference = actions["rename_business"]["inputs"][0]
    target = dict(fromInput="business")
    pending = dict(input="business", when=dict(field="standing", equals="pending"))
    actions["rename_business"]["commitGuards"] = dict(targets=[pending])
    actions["reserve_existing"] = register._immediate([reference], [
        register._effect("business", target, "patch", standing=dict(value="reserved"))], targets=[pending])
    reservation = register._effect("reservation", dict(recordType="business"), "create",
                                   **{"business-name": "business-name", "standing": dict(value="reserved")})
    actions["reserve_name"] = register._immediate([name], [dict(reservation, id="business")])
    renew = actions["renew_licence"]
    renew["plan"]["effects"].append(reservation)
    renew["inputs"].append(standing)
    guard = renew["commitGuards"]["approval"]
    guard["policy"]["digest"] = policy["digest"]
    guard["contextInputs"].append("standing")

    profiles = model["accessProfiles"]
    clerk = profiles["licensing_clerk"]["permissions"]["actions"]
    clerk.extend(register._grant(action, "business") for action in ("reserve_existing", "reserve_name"))
    grant, = profiles["licensing_write"]["permissions"]["actions"]
    grant["targets"].append(dict(recordType="business", rowBoundaries="unrestricted"))
    grant["results"].append("reservation")
    for profile in ("licensing_read", "licensing_inspector"):
        records = profiles[profile]["permissions"]["records"]
        business, = [r for r in records if r["recordType"] == "business"]
        business["readableFields"].append("standing")
        if profile == "licensing_inspector":
            business["operations"].append("list")
            business["filterableFields"] = ["business-name", "standing"]
    write(path, model)
    return source


def package(root, service, flow):
    """Add the displayed standing to both native mappings and the exact review proof."""
    source = root / "examples" / PROJECT
    mappings = root / "mappings" / PROJECT
    shutil.copytree(PRODUCTS / "flow/examples" / PROJECT, source, ignore=shutil.ignore_patterns("providers"))
    shutil.copytree(PRODUCTS / "flow/mappings" / PROJECT, mappings)
    registry = read(mappings / "breg.json")
    office_map = read(mappings / "casework.json")
    company, = [v for v in registry["operations"]["read"] if v["recordType"] == "business"]
    company["outputs"]["standing"] = "standing"
    action, = registry["operations"]["action"]
    action["effects"].append("reservation")
    review, = office_map["operations"]["review"]
    for selection in (review, action):
        selection["inputs"]["standing"] = "standing"
        origins = selection["contract"]["origins"]
        origins["standing"] = dict(origins["businessName"], field="standing")
    action["contract"]["origins"]["approval"]["inputs"]["standing"] = review["contract"]["origins"]["standing"]
    write(mappings / "breg.json", registry)
    write(mappings / "casework.json", office_map)
    process = source / "processes/service.bpmn"
    name = '<flow:input name="businessName" from="company.businessName"/>'
    assert process.read_text().count(name) == 2
    process.write_text(process.read_text().replace(name, name + '\n          ' +
                       '<flow:input name="standing" from="company.standing"/>'))
    for path in (source / "examples").glob("*.json"):
        scenario = read(path)
        responses = {event["step"]: event["response"] for event in scenario["events"]}
        responses["company"]["standing"] = "pending"
        if "later" in responses:
            responses["later"].update(standing="pending", businessName="Changed after approval")
        for call in scenario["expect"]["calls"]:
            if call["step"] in ("review", "renew"):
                call["values"]["standing"] = "pending"
        write(path, scenario)
    authored = licensing.authored(root, source, service, flow)
    checked = licensing.report(flow, "test", authored)
    destination = root / "package"
    build = licensing.report(flow, "build", authored, "--output", destination)
    assert build["digest"] == checked["digest"]
    licensing.report(flow, "verify", destination, "--digest", checked["digest"])
    return authored, checked


def environment():
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR") if k in os.environ}
    return dict(env, **hosted.operator(), AUDIT_KEY=secrets.token_hex(32))


def action_binding(config):
    action, = config["providers"]["register"]["operations"]["action"]["variants"]
    return action["register"]["action"]


def require_refusal(host, root, bad, label, command, *, step=None, binding_path=None):
    path = root / "invalid.yaml"
    write(path, bad)
    result = subprocess.run(host.command[:-1] + [path, command], capture_output=True, timeout=60,
                            env=host.env, check=False)
    assert result.returncode == 1 and not result.stdout, label
    code = hosted.check_refusal(result.stderr, "flow.deployment.incompatible")
    if step is not None:
        diagnostic = json.loads(result.stderr)["diagnostic"]
        assert diagnostic == {
            "artifact": "FlowInstallation", "code": code, "severity": "error",
            "message": f'The installation does not fit the step "{step}".',
            "path": binding_path,
            "suggestedAction": ("Compare its variant with the step: settings, mapped fields, "
                                "roles and approved package."),
        }, diagnostic
    print("Rejected", label, code, flush=True)


def check_file_installation(root, binaries):
    """Offline capabilities only. No Document Store or file contents are simulated."""
    import rich_projects
    import rich_runs

    origin = "http://127.0.0.1:49162"
    source = rich_projects.owners(root, binaries, origin, True)
    service = SimpleNamespace(source=source, bin_dir=binaries, run="currency",
                              origins=dict(breg="http://127.0.0.1:49163", casework="http://127.0.0.1:49164"),
                              token=lambda _: {"Authorization": "Bearer " + secrets.token_hex(32)})
    flow = binaries / "flow"
    authored = licensing.authored(root, rich_projects.with_report(root), service, flow)
    digest = licensing.report(flow, "build", authored, "--output", root / "package")["digest"]
    env = environment()
    pins = licensing.policies(source, binaries)
    config, roles, hook = rich_runs.configuration(service, authored, env, True, pins)
    host = issuance_runs.create_host(SimpleNamespace(flow_bin_dir=binaries), root, env,
                                     "127.0.0.1:49162", origin, hook, roles, digest)
    write(root / "installation.yaml", config)
    steps = host.cli("capabilities")["processes"]["inspection"]["steps"]
    assert steps["decide"]["inputBindings"]["report"]["from"] == "inspect.reportVersion"
    bad = deepcopy(config)
    removed = action_binding(bad)["approval"].pop("contextFiles")
    assert removed == ["report"]
    require_refusal(host, root, bad, "scalar-only-file-guard", "capabilities",
                    step="renew", binding_path="/providers/register/operations/action")
    bad = deepcopy(config)
    ask, = bad["providers"]["offices"]["operations"]["ask"]["variants"]
    ask["human"]["fileVersions"]["reportVersion"] = dict(field="photos", index=0)
    require_refusal(host, root, bad, "changed-file-selection", "capabilities",
                    step="decide", binding_path="/providers/offices/operations/review")


ROUTES = {
    ("GET", "/v1/registry"): "metadata",
    ("GET", "/v1/records/licences/[0-9a-f-]+"): "licence",
    ("GET", "/v1/records/businesses/[0-9a-f-]+"): "business",
    ("POST", "/v1/actions/renew_licence/target-conditions"): "conditions",
    ("POST", "/v1/actions/renew_licence"): "renew",
}


class Witness(delivery_loss.Evidence):
    """Observe the two actual supporting reads and the owner response without dropping replies."""
    def __init__(self):
        super().__init__()
        self.observed = []
        self.checked = Event()
        self.release = Event()
        self.release.set()

    def drop_reply(self, tag, status, path, request, reply):
        if tag == "business":
            row = json.loads(reply)["data"]
            self.observed.append((tag, row["recordId"], int(row["revisionId"]), row["domainData"]))
        if tag == "conditions":
            self.observed.append((tag, status))
        if tag == "licence" and self.observed[-1:] == [("conditions", 200)]:
            # The last pre-dispatch read has returned from BReg. Withhold
            # this unchanged reply until the competing insertion commits.
            row = json.loads(reply)["data"]
            self.observed.append((tag, row["recordId"], int(row["revisionId"]), row["domainData"]))
            self.checked.set()
            assert self.release.wait(20)
        if tag == "renew":
            command = json.loads(request)["input"]
            offered = {k: command[k] for k in ("businessName", "standing", "approvalRequestId", "approvalResultId")}
            result = json.loads(reply)
            self.observed.append((tag, status, offered, result.get("code"), result.get("results")))
        return False


def clerk(service, action, number, *, name=None, record=None):
    path = "/v1/actions/" + action
    command = dict(input={})
    if record:
        command["input"]["businessId"] = record
        terms = service.request("breg", path + "/target-conditions", "clerk", method="POST", body=command)[1]
        command["preconditions"] = terms["preconditions"]
    if name:
        command["input"]["businessName"] = name
    result = service.request("breg", path, "clerk", method="POST", body=command, key=action+"-"+number)[1]
    row = result["results"]["business"]
    assert row["revision"] == (2 if record else 1)
    assert not record or record == row["recordId"]
    return row["recordId"]


def reservations(service, name):
    """A read-only inspector verifies the exact predicate independently of the Action."""
    query = urlencode({"accessProfile": "licensing_inspector",
                       "$filter": f"businessName eq '{name}' and standing eq 'reserved'"})
    result = service.request("breg", "/v1/records/businesses?" + query, "inspector")[1]
    assert not result["pageInfo"].get("nextCursor")
    for row in result["items"]:
        assert row["domainData"] == dict(businessName=name, standing="reserved")
    return [(row["recordId"], int(row["revisionId"])) for row in result["items"]]


def exercise_case(host, service, witness, policy, index, mode):
    number = "R-" + str(500 + index)
    name = "Workshop " + number
    expiry = "2028-01-31"
    initial = dict(businessName=name, standing="pending")
    later = initial.copy()
    witness.observed.clear()
    witness.checked.clear()
    company = clerk(service, "register_business", number, name=name)
    assert reservations(service, name) == []

    def pending():
        return service.request("casework", "/v1/review-tasks?queue=licensing", "staff")[1]["items"]

    with hosted.serving(host.command, host.env, host.origin):
        licence = register.file_renewal(service, number, "retail", expiry, business=company)
        _, reference, revision = hosted.committed_record(service, host.hook["eventType"], index)
        assert revision == 2
        admission = host.admitted(reference)
        task, = wait_for(pending, 75)
        assert task["subject"]["id"] == licence and task["subject"]["version"] == "2"
        assert witness.observed == [("business", company, 1, initial)]

    # No worker can race the interval between settlement and the competing change.
    display = dict(initial, registrationNumber=number, currentExpiry=register.CURRENT, newExpiry=expiry)
    result = office.decide(service, policy, display, dict(type="approve", outcome="renew"))
    assert task["requestId"] == result["requestId"] and not pending()
    filed = register.inspect_licence(service, licence)
    assert int(filed["revisionId"]) == 2 and filed["domainData"]["status"] == "filed"
    assert reservations(service, name) == []
    conflicts = []
    if mode == "changed":
        clerk(service, "reserve_existing", number, record=company)
        later["standing"] = "reserved"
        conflicts = [(company, 2)]
    elif mode == "inserted":
        witness.release.clear()
    elif mode == "frozen":
        later["businessName"] = "Renamed " + number
        clerk(service, "rename_business", number, name=later["businessName"], record=company)
    else:
        assert mode == "control"
    assert reservations(service, name) == conflicts
    assert register.inspect_licence(service, licence) == filed

    with hosted.serving(host.command, host.env, host.origin):
        if mode == "inserted":
            try:
                assert witness.checked.wait(75)
                assert reservations(service, name) == []
                other = clerk(service, "reserve_name", number, name=name)
                assert other != company
                conflicts = [(other, 1)]
                assert reservations(service, name) == conflicts
                assert register.inspect_licence(service, licence) == filed
            finally:
                witness.release.set()
        if conflicts:
            def settled():
                status = host.status(admission)
                return status if status["state"] in ("blocked", "completed", "failed") else None

            blocked = wait_for(settled, 90)
            # The register names its own reason, and the run waits for the operator without another send.
            found = blocked["state"], blocked["reason"]
            assert found == ("blocked", "owner-refused:mutation.conflict"), (mode, *found)
            assert not blocked.get("receipt") and not blocked.get("outcome")
        else:
            assert host.output(host.completed(admission, "done", reference)) == {}
    first, second, conditions, checked, action = witness.observed
    assert conditions == ("conditions", 200)
    assert checked == ("licence", licence, 2, {"currentExpiry": register.CURRENT})
    assert first == ("business", company, 1, initial)
    assert second == ("business", company, 1 + int(initial != later), later)
    tag, status, offered, code, effects = action
    assert tag == "renew"
    assert offered == dict(initial, approvalRequestId=result["requestId"], approvalResultId=result["resultId"])
    row = register.inspect_licence(service, licence)
    if conflicts:
        assert (status, code, effects) == (409, "mutation.conflict", None)
        assert row == filed and reservations(service, name) == conflicts
    else:
        assert status == 200 and not code and set(effects) == {"licence", "reservation"}
        assert effects["licence"]["recordId"] == licence and effects["licence"]["revision"] == 3
        held = effects["reservation"]
        assert held["recordId"] != company and held["revision"] == 1
        assert reservations(service, name) == [(held["recordId"], 1)]
        if mode == "frozen":
            assert reservations(service, later["businessName"]) == []
        assert int(row["revisionId"]) == 3
        data = row["domainData"]
        assert data["currentExpiry"] == expiry and data["status"] == "renewed"
        assert data["approvalRequestId"] == result["requestId"] and data["approvalResultId"] == result["resultId"]
    assert not pending()
    print("Owner proof currency", mode, "requests=1 signatures=1", "writes=" + str(len(effects or {})))
    print("One renewal attempt", mode, "two supporting reads", "name changed",
          initial["businessName"] != later["businessName"],
          "qualifying rows before commit", len(conflicts), "HTTP", status, code or "committed",
          "licence revision", row["revisionId"], flush=True)


def exercise(root, binaries, postgres):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = "127.0.0.1:" + str(sock.getsockname()[1])
    origin = "http://" + address
    with delivery_runs.owners(binaries, postgres, origin, prepare=owners) as service:
        # The owners use their own rstack databases. Flow migrates the fresh
        # default database in this invocation's single disposable TLS cluster.
        env = environment()
        env.update(DATABASE=service.env["RSTACK_DEV_DATABASE_URL"],
                   CA=Path(service.env["RSTACK_DEV_DATABASE_CA"]).read_text())
        authored, checked = package(root, service, binaries / "flow")
        digest = checked["digest"]
        config, roles, hook = hosted.installation(PROJECT, service, authored, env)
        providers = config["providers"]
        register_ops = providers["register"]["operations"]
        company, = [v for v in register_ops["read"]["variants"] if v["settings"]["projection"] == "company"]
        company["register"]["read"]["fields"]["standing"] = "standing"
        # Allow the inspector and the clerk time to finish within the held read.
        register_ops["action"]["attemptTimeoutMilliseconds"] = 30000
        review, = providers["offices"]["operations"]["review"]["variants"]
        review["human"]["display"]["standing"] = "standing"
        action = action_binding(config)
        action["approval"]["contextInputs"].append("standing")
        action["inputs"]["standing"] = "standing"
        action["effects"]["reservation"] = dict(recordType="business")
        witness = Witness()
        with delivery_loss.transport(service.origins["breg"], ROUTES, witness) as endpoint:
            providers["register"]["endpoint"] = endpoint
            host = issuance_runs.create_host(SimpleNamespace(flow_bin_dir=binaries), root, env,
                                             address, origin, hook, roles, digest)
            # The worker deliberately stops while the officer decides and
            # the clerk acts. Allow that planned gap on slow test machines.
            runtime = read(root / "runtime.yaml")
            runtime["maximumDelaySeconds"] = 120
            write(root / "runtime.yaml", runtime)
            write(root / "installation.yaml", config)
            host.cli("capabilities")
            host.cli("migrate")
            plan = host.cli("plan")
            bad = deepcopy(config)
            del action_binding(bad)["effects"]["reservation"]
            require_refusal(host, root, bad, "omitted-reservation", "plan")
            host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
            print("Operations", json.dumps(plan["operations"]), flush=True)
            print("Activated currency", digest, plan["planDigest"], flush=True)
            office.staff_office(service)
            policy = licensing.policies(service.source, binaries)["licence_renewal"]
            for index, mode in enumerate(("control", "changed", "inserted", "frozen")):
                exercise_case(host, service, witness, policy, index, mode)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=os.environ.get("FLOW_BIN_DIR", PRODUCTS.parent / "target/debug"))
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="currency-") as work:
        exercise(Path(work), args.bin_dir.resolve(), args.postgres_bin_dir.resolve())
    print("Flow, BReg, Casework and TLS database teardown passed")

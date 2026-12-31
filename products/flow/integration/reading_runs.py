# SPDX-License-Identifier: Apache-2.0
"""Use stocktaking's read grants for current and retained Proposals and typed lists."""

import argparse
from contextlib import ExitStack
from copy import deepcopy
import json
from pathlib import Path
import tempfile

import psycopg

import collection_runs as stock
import delivery_runs
import hosted
import issuance_runs
import projects
import register_runs as register
import upgrade
from projects import read, write

GRADE = ["standard", "reserve"]
FILTERS = dict(slotId="first", units="units", checked="checked", day="day", grade="grade")
VALUES = dict(units=3, checked=True, day="2028-02-29", grade=GRADE[0])


def owner_project(root, binaries, _scenario):
    source = projects.project(root, "stocktaking", bin_dir=binaries)
    model = read(source / "breg/registry.yaml")
    model.setdefault("vocabularies", {})["grades"] = dict(values=GRADE)
    fields = [register._field("slot", "reference", api="slotId", target="slot"),
              register._field("units", "int64"), register._field("checked", "boolean"),
              register._field("day", "date"), register._field("grade", "vocabulary-code", vocabulary="grades")]
    model["recordTypes"]["check"] = dict(route="checks", primaryDataset="warehouse",
                                         mutationMode="create-only", classification="restricted", fields=fields)
    names = [field["id"] for field in fields]
    profiles = model["accessProfiles"]
    profiles["inventory_read"]["permissions"]["records"].append(
        dict(register._read("check", ["list"], names), filterableFields=names))
    profiles["inventory_clerk"]["permissions"]["records"].append(
        dict(register._read("check", ["create", "get"], names), writableFields=names))
    write(source / "breg/registry.yaml", model)
    return source


def details(provider):
    current, retained = provider["operations"]["detail"]
    for fields in (current["inputs"], current["origins"]):
        del fields["observed"]
    current["outputs"]["state"]["codes"] = ["submitted", "applied", "rejected"]
    for name, codes in (("review", ["pending", "approved", "rejected"]),
                        ("application", ["awaiting-review", "pending", "blocked", "applied", "rejected"])):
        retained["outputs"][name] = dict(type="code", codes=codes, optional=True, basis="confirmed")
    return current, retained


def project(root):
    source = root / "stocktaking"
    write(source / "flow.yaml", read(stock.STOCK / "flow.yaml"))
    providers = stock.STOCK / "contracts/providers"
    contracts = source / "contracts/providers"
    intake = read(providers / "service.stocktaking.json")
    fields = intake["requests"]["count"]["fields"]
    for unused in ("observed", "other", "aisle", "historic"):
        del fields[unused]
    fields.update(units=dict(type="integer", minimum=0, maximum=100, basis="confirmed"),
                  checked=dict(type="boolean", basis="confirmed"), day=dict(type="date", basis="confirmed"),
                  grade=dict(type="code", codes=GRADE, basis="confirmed"))
    write(contracts / "service.stocktaking.json", intake)
    provider = read(providers / "breg.inventory.json")
    current, retained = details(provider)
    variants = {entry["settings"]["projection"]: entry for entry in provider["operations"]["read"]}
    plain, snapshot = variants["snapshot"], variants["search"]
    plain["settings"]["projection"] = "plain"
    snapshot["settings"]["projection"] = "selected"
    typed = deepcopy(plain)
    typed["settings"]["projection"] = "typed"
    typed["inputs"] = {name: fields[source] for name, source in FILTERS.items()}
    typed["origins"] = {name: dict(snapshot["origins"]["label"], field=key)
                        for name, key in FILTERS.items()}
    collection = typed["outputs"].pop("slots")
    version = collection["items"]["version"]
    identity = dict(type="reference", basis="confirmed",
                    resource=dict(source="breg.inventory", kind="record", name="check"))
    collection.update(identity="check", items=dict(typed["inputs"], check=identity, version=version))
    typed["outputs"]["checks"] = collection
    journey = delivery_runs.Journey("count")
    journey.nodes[0] = journey.nodes[0].replace("intake.request", "intake.count")
    journey.call("plain", "register", "read", plain)
    journey.call("selected", "register", "read", snapshot)
    journey.call("typed", "register", "read", typed, {name: "start." + key for name, key in FILTERS.items()})
    journey.call("request", "register", "detail", current, dict(proposalId="start.proposal"))
    journey.call("retained", "register", "detail", retained,
                 dict(proposalId="start.proposal", version="start.submission"))
    journey.end("counted", latest="retained.latest")
    provider["operations"] = journey.providers["register"]
    write(contracts / "breg.inventory.json", provider)
    diagram = source / "processes/count.bpmn"
    diagram.parent.mkdir()
    diagram.write_text('<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" '
                       'xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:stocktaking">'
                       '<process id="count" isExecutable="true">\n' +
                       "\n".join(journey.nodes + journey.edges) + "\n</process></definitions>\n")
    return source


def selections(meta):
    variants = register.stocktaking_variants(meta)
    plain, selected = variants["snapshot"], variants["search"]
    plain["settings"]["projection"] = "plain"
    plain["register"]["collection"]["request"]["snapshot"] = False
    selected["settings"]["projection"] = "selected"
    selected["register"]["collection"]["request"]["snapshot"] = True
    typed = deepcopy(plain)
    typed["settings"]["projection"] = "typed"
    typed["register"]["collection"].update(
        recordType="check", route="checks", identity="check", output="checks",
        fields={name: name for name in FILTERS},
        request=dict(type="query", snapshot=False, equals={name: name for name in FILTERS}))
    current, retained = variants["proposal"], variants["retained"]
    del current["register"]["proposal"]["request"]["revision"]
    retained["register"]["proposal"]["request"].update(review="review", application="application")
    return dict(read=[plain, selected, typed], detail=[current, retained])


def configure(source, service, env):
    config, roles = register._inventory_installation(source, service, env, hosted)
    grants = config["providers"]["register"]["operations"]
    del grants["related"]
    del env["RELATED_TOKEN"]
    roles["inventory-worker"]["accessProfiles"]["breg"].remove("inventory_search")
    meta = service.request("breg", "/v1/registry?accessProfile=inventory_case", "case-worker")[1]
    for name, choices in selections(meta).items():
        grants[name]["variants"] = choices
    return config, roles


def retained_output(item):
    output = dict(status="loaded", proposal=item["id"], submission=item["submissionVersion"],
                  frozen=item["effectDigest"], latest=item["current"])
    for name in ("review", "application"):
        if item.get(name) is not None:
            output[name] = item[name]["state"]
    if output.get("review") == "rejected":
        assert output.get("application") in (None, "rejected")
        assert not (item.get("application") or {}).get("applicationId")
    return output


def check_details(effects, current, item, *, fields, source, action):
    assert current["id"] == item["id"] and current["actionId"] == item["actionId"] == action
    expected = dict(status="loaded", proposal=current["id"], version=current["revision"],
                    submission=current["submissionVersion"], state=current["state"], **fields)
    retained = retained_output(item)
    for step, output, proof in (
            ("request", expected, dict(revision=current["revision"], submissionVersion=current["submissionVersion"],
                                       effectDigest=current["effectDigest"])),
            ("retained", retained, dict(current=item["current"], submissionVersion=item["submissionVersion"],
                                        effectDigest=item["effectDigest"]))):
        observed, evidence = effects[step]
        stock.check_output(observed, output)
        digest = evidence["projectionDigest"]
        assert digest.startswith("sha256:")
        stock.check_output(evidence, dict(proof, source=source, action=action, proposalId=current["id"],
                                          actionRevision=current["actionRevision"], projectionDigest=digest))
    print("Owner verified", current["id"], "revision", current["revision"], "state", current["state"],
          "latest submission", current["submissionVersion"], "read submission", item["submissionVersion"],
          "current", item["current"], "review", retained.get("review"), "application", retained.get("application"),
          flush=True)


def observed(host, root, key, body, latest):
    runs = stock.Runs(host, None, None, None)
    admission = runs.admit(key, body)
    final = runs.terminal(admission)
    assert runs.admit(key, body) == admission
    assert runs.terminal(admission)["receipt"] == final["receipt"]
    stock.check_output(host.output(final), dict(latest=latest))
    with psycopg.connect(host.env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
                         options="-c default_transaction_read_only=on") as db:
        assert db.pgconn.ssl_in_use
        rows = db.execute("SELECT request #>> '{call,step}', phase, output, evidence FROM registry_flow.flow_effects WHERE run_id=%s",
                          (admission["run"],)).fetchall()
    assert rows and all(phase == "confirmed" for _, phase, _, _ in rows)
    print("Terminal receipt", final["receipt"], flush=True)
    return {step: (output, proof) for step, _, output, proof in rows}


def samples(store):
    rows = []
    match = dict(VALUES, slotId=store.first)
    for index, change in enumerate(({}, {}, dict(slotId=store.other), dict(checked=False),
                                    dict(units=2), dict(day="2028-02-28"), dict(grade=GRADE[1]))):
        data = dict(match, **change)
        identifier = store.add("checks", "check-" + str(index), **data)
        item = store.clerk("records/checks/" + identifier)[1]["data"]
        stock.check_output(item["domainData"], data)
        rows.append(dict(data, check=identifier, version=int(item["revisionId"])))
    assert len({item["check"] for item in rows}) == 7
    return stock.ordered(rows, "check")


def checks(effects, rows, facts, body):
    assert set(effects) == {"plain", "selected", "typed", "request", "retained"}
    for step in ("plain", "selected"):
        output, evidence = effects[step]
        assert evidence["recordType"] == "slot" and evidence["source"] == "inventory"
        selected = step == "selected"
        expected = [item for item in rows if not selected or item["label"] == body["label"]]
        pin = evidence["snapshot"] if selected else None
        stock.check_binding("snapshot" if selected else "search", output, evidence, expected, pin)
    output, evidence = effects["typed"]
    expected = [item for item in facts if all(item[name] == body[key] for name, key in FILTERS.items())]
    stock.check_output(output, dict(status="loaded", checks=expected))
    assert evidence["source"] == "inventory" and evidence["recordType"] == "check"
    assert evidence["pages"] == max(1, len(expected)) and "snapshot" not in evidence
    stock.check_output(evidence["members"],
                       [dict(recordId=item["check"], revision=item["version"]) for item in expected])
    print("Verified exact members and revisions. Plain, filtered snapshot, typed pages",
          *(effects[step][1]["pages"] for step in ("plain", "selected", "typed")),
          "typed rows", len(expected), flush=True)


def exercise(host, root, service):
    store = stock.Inventory(service)
    store.add("slots", "third", serial="Z-17", label="West", quantity=1)
    facts = samples(store)
    proposal = store.body["proposal"]
    base = "/v1/proposals/" + proposal

    def detail(suffix=""):
        return service.request("breg", base + suffix + "?accessProfile=inventory_case", "case-worker")[1]

    def run(name, submission, label, state, application, **change):
        rows = stock.ordered(list(store.rows().values()), "slot")
        current = detail()
        item = detail("/submissions/" + str(submission))
        assert current["state"] == state and current["submissionVersion"] == 2
        assert current["input"] == dict(slotId=store.first, label="Upper")
        assert item["submissionVersion"] == submission and item["current"] == (submission == 2)
        assert item["review"] is None and (item["application"] or {}).get("state") == application
        body = dict(dict(VALUES, first=store.first, label=label, proposal=proposal, submission=submission), **change)
        effects = observed(host, root, name, body, item["current"])
        checks(effects, rows, facts, body)
        check_details(effects, current, item, source="inventory", action="suggest",
                      fields=dict(suggested="Upper", requestedSlot=store.first))
        assert current == detail() and item == detail("/submissions/" + str(submission))
        stock.check_output(stock.ordered(list(store.rows().values()), "slot"), rows)
        return current

    run("past", 1, "West", "submitted", None)
    before = run("pending", 2, "Absent", "submitted", "pending", units=7)
    path = "proposals/" + proposal
    version = store.clerk(path)[1]["links"]["apply"]["ifMatch"]
    applied = store.clerk(path + "/apply", method="POST", key="apply-second", headers={"If-Match": version},
                          body=dict(submissionVersion=2, effectDigest=before["effectDigest"]))[1]
    assert applied["application"]["applicationId"]
    assert store.rows()[store.first]["label"] == "Upper"
    after = run("applied", 2, "Upper", "applied", "applied", checked=False)
    assert after["revision"] > before["revision"]
    assert detail("/submissions/2")["application"]["applicationId"] == applied["application"]["applicationId"]


def run(args, *, prepare=owner_project, authored=project, configure=configure, exercise=exercise):
    with tempfile.TemporaryDirectory(prefix="reading-") as work, ExitStack() as stack:
        root = Path(work)
        address, origin, env = issuance_runs.host_environment(args, root, stack)
        source = authored(root)
        package = upgrade.build(args.bin_dir / "flow", source, root / "package", env)
        if args.expected_digest:
            assert args.expected_digest == package
        print("Verified package", package, flush=True)
        service = stack.enter_context(delivery_runs.owners(args.bin_dir, args.postgres_bin_dir, prepare=prepare))
        env.update(hosted.operator(documents=True))
        config, roles = configure(source, service, env)
        host = issuance_runs.create_host(args, root, env, address, origin, None, roles, package)
        settings = read(root / "runtime.yaml")
        settings["clients"]["counter-intake"] = dict(
            role="counter-intake", scopes={"flow:start": "start", "flow:own": "read-own", "flow:result": "read-result"})
        write(root / "runtime.yaml", settings)
        write(root / "installation.yaml", config)
        host.cli("capabilities")
        host.cli("migrate")
        plan = host.cli("plan")
        assert plan["packageDigest"] == package
        assert plan["operations"] == sorted("register." + name for name in config["providers"]["register"]["operations"])
        host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
        print("Plan", plan["planDigest"], flush=True)
        print("Operations", json.dumps(plan["operations"]), flush=True)
        stack.enter_context(hosted.serving(host.command, env, origin))
        exercise(host, root, service)


def arguments():
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--postgres-bin-dir", required=True, type=Path)
    parser.add_argument("--expected-digest")
    args = parser.parse_args()
    args.bin_dir = args.flow_bin_dir = args.bin_dir.resolve()
    args.postgres_bin_dir = args.postgres_bin_dir.resolve()
    return args


if __name__ == "__main__":
    run(arguments())

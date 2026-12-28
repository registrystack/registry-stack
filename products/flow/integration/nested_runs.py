# SPDX-License-Identifier: Apache-2.0
"""One Casework review of an approved, complete BReg building snapshot."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
from uuid import UUID

import psycopg

from group_runs import digest_of
import hosted
import human_runs as office
import issuance_runs
import licensing
import occurrences
import register_runs as register
from renewal_sites import check_step
from projects import closed, read, write
from receiver import wait_for
from services import launch


def rows():
    """Local exit numbers repeat across different buildings."""
    return [dict(building=str(UUID(int=i)), version=1, name=name,
                 exits=[dict(exit=str(n), label=label) for n, label in enumerate(labels, 1)])
            for i, (name, labels) in enumerate([("A", ["North", "South"]), ("B", ["East"]), ("C", [])], 1)]


def display(items):
    return [dict(name=b["name"], exits=[dict(label=e["label"]) for e in b["exits"]]) for b in items]


def assert_frozen(expected, actual):
    """Every leaf must match its original parent and key, in owner order."""
    assert len({b["building"] for b in actual}) == len(actual)
    for building in actual:
        assert len({e["exit"] for e in building["exits"]}) == len(building["exits"])
    assert actual == expected


def check_snapshot(expected, output, evidence):
    assert output.keys() == {"status", "buildings"} and output["status"] == "current"
    assert_frozen(expected, output["buildings"])
    assert (evidence["source"], evidence["recordType"]) == ("licensing", "building")
    assert evidence["snapshot"] and evidence["pages"] == 3 and 0 < evidence["bytes"] <= collection()["maximumBytes"]
    assert evidence["projectionDigest"] == digest_of(expected)
    assert evidence["members"] == [dict(recordId=b["building"], revision=b["version"]) for b in expected]


def collection():
    return dict(recordType="building", route="buildings", dataset="licensing", output="buildings",
                status="current", identity="building", version="version", fields=dict(name="name", exits="exits"),
                request=dict(kind="query", snapshot=True, equals=dict(licenceId="licence")),
                maximumItems=3, maximumPages=3, pageSize=1, maximumBytes=32768)


def array(count, size, **members):
    return dict(type="array", maxItems=count, items=closed(**members), **{"x-registry-maxBytes": size})


def definitions(root, bin_dir, origin):
    """Approve a new restricted, filtered snapshot. No existing deployment is edited."""
    owners = root / "owners"
    service, dev, _ = office.licensing_office(owners)
    path = owners / "casework/casework.yaml"
    model = read(path)
    fields = model["reviewPolicies"]["licence_renewal"]["displaySchema"]
    text = dict(type="string", minLength=1, maxLength=24)
    fields["required"].append("buildings")
    fields["properties"]["buildings"] = array(3, 4096, name=text, exits=array(2, 256, label=text))
    write(path, model)
    pin = licensing.policies(owners, bin_dir)["licence_renewal"]
    register.licensing(owners, origin, service, dev, pin["digest"])
    path = owners / "breg/registry.yaml"
    model = read(path)
    fields = [register._field("licence", "reference", api="licenceId", target="licence"),
              register._field("name", "string", minimumLength=1, maximumLength=24),
              register._field("exits", "structured", maximumBytes=256, schema=dict(
                  type="array", maxItems=2, items=closed(exit=dict(type="string", minLength=1, maxLength=8),
                                                         label=text)))]
    model["recordTypes"]["building"] = dict(route="buildings", primaryDataset="licensing",
        mutationMode="mutable", classification="restricted", fields=fields,
        indexes=[dict(id="by-licence", fields=["licence"])])
    profiles = model["accessProfiles"]
    columns = ["licence", "name", "exits"]
    profiles["licensing_clerk"]["permissions"]["records"] = [
        dict(recordType="licence", operations=["reference"], rowBoundaries="unrestricted"),
        dict(register._read("building", ["create", "get", "patch"], columns), writableFields=columns)]
    profiles["licensing_read"]["permissions"]["records"].append(dict(
        register._read("building", ["list", "snapshot"], columns), filterableFields=["licence"],
        requiredFilters=[dict(fields=["licence"])]))
    write(path, model)
    return owners


def sources(root):
    """Derive both native mappings and a one-review diagram before exporting any operation."""
    project = occurrences.sources(root)
    mappings = root / "mappings/renewal"
    breg = read(mappings / "breg.json")
    selection = read(occurrences.FLOW / "mappings/renewal-sites/breg.json")["operations"]["read"][1]
    selection["recordType"] = "building"
    contract = selection["contract"]
    contract["settings"]["projection"] = "buildings"
    reference = dict(type="reference", basis="confirmed")
    text = dict(type="string", maximumLength=24, basis="confirmed")
    child = dict(type="collection", identity="exit", maximumItems=2, maximumBytes=256, basis="confirmed",
                 items=dict(exit=reference, label=text))
    batch = contract["outputs"].pop("sites")
    batch.update(identity="building", maximumItems=3, maximumBytes=4096,
                 items=dict(building=reference, version=batch["items"]["version"], name=text, exits=child))
    contract["outputs"]["buildings"] = batch
    breg["operations"]["read"].append(selection)
    write(mappings / "breg.json", breg)
    casework = read(mappings / "casework.json")
    [review] = casework["operations"]["review"]
    review["inputs"]["buildings"] = "buildings"
    review["contract"]["origins"]["buildings"] = dict(group="premises", field="buildings",
        provider="breg.licensing", operation="read", settings=dict(projection="buildings"))
    write(mappings / "casework.json", casework)
    diagram = project / "processes/service.bpmn"
    source = diagram.read_text()
    diagram.write_text(source.replace('<userTask id="review">', '''<serviceTask id="premises">
      <extensionElements><flow:call ref="register.read" projection="buildings">
        <flow:input name="licence" from="read.licence"/>
      </flow:call></extensionElements>
    </serviceTask>
    <userTask id="review">''').replace('<flow:input name="subject"',
        '<flow:input name="buildings" from="premises.buildings"/>\n          <flow:input name="subject"')
        .replace('sourceRef="read" targetRef="review"', 'sourceRef="read" targetRef="premises"/>\n'
                 '    <sequenceFlow id="display" sourceRef="premises" targetRef="review"'))
    for path in (project / "examples").glob("*.json"):
        example = read(path)
        example["events"].insert(1, dict(step="premises", response=dict(status="current", buildings=rows())))
        calls = example["expect"]["calls"]
        calls.insert(1, dict(step="premises", operation="register.read",
                             values=dict(licence=example["input"]["recordId"])))
        calls[-1]["values"]["buildings"] = display(rows())
        write(path, example)
    return project


def build(args, root, owners):
    flow = args.flow_bin_dir / "flow"
    project = licensing.authored(root, sources(root), owners, flow)
    tested = licensing.report(flow, "test", project)
    simulation = tested["simulation"]
    assert simulation["discovered"] == simulation["passed"] == simulation["run"] == 2
    assert not (simulation["failed"] or simulation["skipped"] or simulation["liveCalls"])
    digest = tested["digest"]
    if args.expected_digest and digest != args.expected_digest:
        raise ValueError("unexpected nested review package")
    package = root / "package"
    built = licensing.report(flow, "build", project, "--output", package)
    assert built["digest"] == licensing.report(flow, "verify", package, "--digest", digest)["digest"] == digest
    print("Verified package", digest, "offline examples", simulation["passed"], flush=True)
    return project, tested


def install(args, root, stack):
    address, origin, env = issuance_runs.host_environment(args, root, stack)
    definitions(root, args.bin_dir, origin)
    owners = stack.enter_context(launch("renewal", args.bin_dir, args.postgres_bin_dir,
                                        hook_origin=origin, candidate=root))
    project, tested = build(args, root, owners)
    pins = licensing.policies(owners.source, owners.bin_dir)
    config, roles, hook = hosted.installation("renewal", owners, project, env, None)
    operations = config["providers"]["register"]["operations"]
    del operations["action"], env["WRITE_TOKEN"]
    roles[office.WORKER]["accessProfiles"]["breg"].remove("licensing_write")
    [lookup] = operations["read"]["variants"]
    query = collection()
    operations["read"]["variants"].append(dict(settings=dict(projection="buildings"),
        register=dict(source="licensing", registryRevision=lookup["register"]["registryRevision"],
                      collection=query)))
    [review] = config["providers"]["offices"]["operations"]["review"]["variants"]
    review["human"]["display"]["buildings"] = "buildings"
    assert review["human"]["policy"] == pins["licence_renewal"]
    path = root / "installation.yaml"
    write(path, config)
    host = issuance_runs.create_host(args, root, env, address, origin, hook, roles, tested["digest"])
    host.cli("migrate")
    plan = host.cli("plan")
    assert plan["packageDigest"] == tested["digest"] and plan["interpreterVersion"] == "2.0.0"
    assert set(plan["operations"]) == {"register.read", "offices.review"}
    checked = tested["plan"]
    steps = plan["processes"]["renewal"]["steps"]
    assert set(steps) == {"read", "premises", "review"}
    for step, actual in steps.items():
        expected = checked["processes"]["renewal"]["steps"][step]
        alias = expected["reference"].split(".")[0]
        digest = checked["providerDigests"][alias]
        assert config["providers"][alias]["expectedDigest"] == digest
        check_step(actual, expected, checked["contracts"][alias], digest, pins)
    original = query.copy()
    for change in (dict(fields=dict(name="name", exits="licenceId")),
                   dict(request=dict(query["request"], snapshot=False)),
                   dict(request=dict(kind="relationship", sourceRecordType="licence", sourceRoute="licences",
                                     path="buildings", route="buildings", **{"from": "licence"}))):
        query.update(change)
        write(path, config)
        host.cli("plan", denied=True)
        query.update(original)
    write(path, config)
    assert host.cli("plan")["planDigest"] == plan["planDigest"]
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    print("Activated one checked review after three denied selections", plan["planDigest"], flush=True)
    return host, owners, pins["licence_renewal"]


def building(owners, suffix="", **options):
    return owners.request("breg", "/v1/records/buildings" + suffix + "?accessProfile=licensing_clerk",
                          "clerk", **options)


def file(owners):
    """Create the three real parent records before BReg emits the signed filing."""
    number, category, proposed = register.CASES[0]

    def post(action, body, key=None):
        return owners.request("breg", "/v1/actions/" + action, "clerk", method="POST", body=body, key=key)[1]

    def invoke(action, command):
        key = action + "-" + number
        receipt = post(action, command, key)
        assert receipt == post(action, dict(lookupReceipt=command), key)
        return receipt["results"]["licence"]

    initial = dict(registrationNumber=number, category=category, currentExpiry=register.CURRENT)
    created = invoke("create_licence", dict(input=initial))
    record = created["recordId"]
    expected = rows()
    for row in expected:
        data = dict(licenceId=record, name=row["name"], exits=row["exits"])
        stored = building(owners, method="POST", body=dict(data=data), expected=(201,),
                          key="create-building-" + row["name"])[1]["data"]
        assert stored["domainData"] == data and stored["revisionId"] == "1"
        row["building"] = stored["recordId"]
    target = dict(licenceId=record)
    conditions = post("file_renewal/target-conditions", dict(input=target))
    command = dict(input=dict(target, proposedExpiry=proposed), preconditions=conditions["preconditions"])
    filed = invoke("file_renewal", command)
    assert (filed["recordId"], filed["revision"]) == (record, 2)
    return record, sorted(expected, key=lambda row: row["building"])


def reorder(owners, expected):
    [a] = [row for row in expected if row["name"] == "A"]
    path = "/" + a["building"]
    _, original, headers = building(owners, path)
    assert original["data"]["domainData"]["exits"] == a["exits"]
    changed = list(reversed(a["exits"]))
    body = json.dumps([dict(op="replace", path="/data/exits", value=changed)]).encode()
    building(owners, path, method="PATCH", key="reorder-A", body=body,
             headers={"If-Match": headers["ETag"], "Content-Type": "application/json-patch+json"})
    after = building(owners, path)[1]["data"]
    assert after["revisionId"] == "2" and after["domainData"] == dict(original["data"]["domainData"], exits=changed)


def frozen(ledger, admission, record, expected):
    [(attempts, values, output, evidence)] = ledger.execute(
        "SELECT attempts, request #> '{call,values}', output, evidence FROM registry_flow.flow_effects "
        "WHERE run_id=%s AND kind='read' AND disposition='committed' AND request #>> '{call,step}'='premises'",
        (admission["run"],)).fetchall()
    assert attempts == 1 and values == dict(licence=record)
    check_snapshot(expected, output, evidence)
    return output, evidence


def exercise(args):
    if not __debug__:
        raise RuntimeError("tests require assertions")
    with tempfile.TemporaryDirectory(prefix="flow-nested-") as private, ExitStack() as stack:
        root = Path(private)
        if args.offline:
            source = definitions(root, args.bin_dir, "http://127.0.0.1:8080")
            build(args, root, SimpleNamespace(source=source, bin_dir=args.bin_dir))
            return
        host, owners, policy = install(args, root, stack)
        office.staff_office(owners)
        db = stack.enter_context(occurrences.owner_database(owners))
        ledger = stack.enter_context(psycopg.connect(
            host.env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
            autocommit=True, options="-c default_transaction_read_only=on"))
        for conn in (db, ledger):
            assert conn.pgconn.ssl_in_use and conn.execute("SHOW transaction_read_only").fetchone() == ("on",)
        with hosted.serving(host.command, host.env, host.origin):
            record, expected = file(owners)
            _, reference, revision = hosted.committed_record(owners, host.hook["eventType"], 0)
            assert revision == 2
            admission = host.admitted(reference)
            accepted = occurrences.pending(owners, record, policy, db)
            wait_for(lambda: host.status(admission)["occurrences"]["byState"] ==
                     {"accepted": 1, "confirmed": 2}, 60)
            snapshot = frozen(ledger, admission, record, expected)
            before = register.inspect_licence(owners, record)
            hosted.check_delivery(owners)
            reorder(owners, expected)
            print("Three complete pinned pages, one pending review, A reordered at BReg", flush=True)
        with hosted.serving(host.command, host.env, host.origin):
            assert host.admitted(reference)["run"] == admission["run"]
            assert occurrences.pending(owners, record, policy, db) == accepted
            number, _, proposed = register.CASES[0]
            shown = dict(registrationNumber=number, currentExpiry=register.CURRENT, newExpiry=proposed,
                         buildings=display(expected))
            decision = office.decide(owners, policy, shown, dict(type="approve", outcome="renew"))
            assert decision["requestId"] == accepted["requestId"]
            final = host.completed(admission, "done", reference)
            assert final["occurrences"]["byDisposition"] == {"committed": 3}
            assert host.output(final) == {} and not occurrences.tasks(owners)
            assert frozen(ledger, admission, record, expected) == snapshot
            assert register.inspect_licence(owners, record) == before
            assert db.execute("SELECT (SELECT count(*) FROM casework_review_requests), "
                              "(SELECT count(*) FROM casework_review_tasks), "
                              "(SELECT count(*) FROM casework_review_work_keys)").fetchone() == (1, 1, 1)
    print("Original display after restart, one settled review, no licence write. Teardown passed.")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"))
    parser.add_argument("--expected-digest")
    parser.add_argument("--offline", action="store_true", help="Only check the native exports and package")
    args = parser.parse_args()
    if not args.offline and not args.postgres_bin_dir:
        parser.error("set --postgres-bin-dir or FLOW_PG_BIN")
    args.flow_bin_dir = args.flow_bin_dir or args.bin_dir
    exercise(args)

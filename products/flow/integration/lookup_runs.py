# SPDX-License-Identifier: Apache-2.0
"""Find one invented well by its number in a real BReg, then change the well that was found."""

import argparse
from contextlib import contextmanager, ExitStack
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, quote, urlsplit

import psycopg

from creation_runs import environment, explain, launch
import hosted
from licensing import report
from projects import project, read, write
from register_runs import _effect, _field, _grant, _immediate, _read
from receiver import wait_for
from services import database, exchange, loopback, PLATFORM

FORMAT = "id.registrystack.org/formats/flow"
INTAKE, OWNER, WORKER = "service.wells", "breg.inventory", "inventory-worker"
RECORDS, ACTION = "/v1/records/wells", "/v1/actions/correct_village"
VISIBLE = ["number", "village"]
WELLS = (("W-0104", "Lakeside"), ("W-0200", "Hillfoot"), ("W-0200", "Northgate"))
# None of these is the number of a record. The register would refuse to look
# for the last three, because its own field could not hold them.
ABSENT = ("W-9999", "w-0104", "W-0104 ", "W' or number ne '", "", "W-1", "W-01\t04")


def owner_project(root):
    """One record type and one action. The search and the change have separate grants."""
    source = project(root, "inventory")
    model, service, dev = (read(source / name) for name in ("breg/registry.yaml", "service.yaml", "dev.yaml"))
    fields = [_field("number", "string", minimumLength=4, maximumLength=20),
              _field("village", "string", minimumLength=1, maximumLength=64),
              _field("change", "string", minimumLength=1, maximumLength=64, required=False)]
    every = [field["id"] for field in fields]
    model["recordTypes"] = dict(well=dict(route="wells", primaryDataset="warehouse", mutationMode="mutable",
                                          classification="restricted", fields=fields))
    target = _field("well", "reference", api="wellId", target="well")
    village, change = (dict(field, required=True) for field in fields[1:])
    model["actions"] = dict(correct_village=_immediate(
        [target, village, change],
        [_effect("well", dict(fromInput="well"), "patch", village="village", change="change")]))
    found = _read("well", ["list", "get"], VISIBLE)
    grants = dict(
        inspect=("inspector", "human", dict(records=[_read("well", ["get", "list"], every)])),
        clerk=("clerk", "human", dict(records=[dict(_read("well", ["create", "get", "patch"], every),
                                                   writableFields=every)])),
        find=("find-worker", "service", dict(records=[dict(found, filterableFields=["number"])])),
        blind=("blind-worker", "service", dict(records=[found])),
        change=("change-worker", "service", dict(actions=[_grant("correct_village", "well")])))
    model["accessProfiles"], service["roles"], dev["people"] = {}, {}, {}
    for name, (person, actor, permissions) in grants.items():
        profile = "wells_" + name
        identity = WORKER if actor == "service" else "wells-" + name
        entry = dict(actorKind=actor, principalClaim="sub", requiredScopes=["registry:wells:" + name],
                     permissions=permissions)
        if actor == "service":
            entry["requesterClients"] = [identity]
        if name == "inspect":
            entry["default"] = True
        model["accessProfiles"][profile] = entry
        service["roles"][profile] = dict(actorKind=actor, accessProfiles={"breg": [profile]})
        dev["people"][person] = dict(subject=identity, client=identity, roles=[profile])
    for name, value in (("breg/registry.yaml", model), ("service.yaml", service), ("dev.yaml", dev)):
        write(source / name, value)
    tests = read(source / "breg/tests/journeys.yaml")
    journey, = tests["journeys"]
    step, = journey["steps"]
    step.update(recordType="well", accessProfile="wells_inspect",
                claims=dict(principal="wells-inspect", actorKind="human", scopes=["registry:wells:inspect"]))
    write(source / "breg/tests/journeys.yaml", tests)
    probe = (source / "dev-journeys.yaml").read_text()
    assert "/v1/records/slots" in probe
    (source / "dev-journeys.yaml").write_text(probe.replace("/v1/records/slots", RECORDS))
    return source


def mapping():
    trigger = dict(provider=INTAKE, request="correction", version="1")
    origins = {name: dict(group="correction", field=name, start=True, trigger=trigger)
               for name in ("village", "change")}
    origins["well"] = dict(group="found", provider=OWNER, operation="find", field="recordId",
                           settings=dict(projection="by-number"))
    recovery = dict(maximumAttempts=3, retryDelaySeconds=1, windowSeconds=600, evidenceSeconds=86400)
    find = dict(contract=dict(activity="read-record", recipient="inventory", purpose="correction",
                              settings=dict(projection="by-number"), inputs={}, outputs={}, origins={},
                              recovery=dict(recovery, method="read", protection="none")),
                recordType="well", inputs=dict(number="number"), outputs=dict(village="village"))
    change = dict(contract=dict(
        activity="run-registry-action", recipient="inventory", purpose="correction",
        settings=dict(action="correct_village"), inputs={}, origins=origins, exclusiveKey="change",
        outputs=dict(status=dict(type="code", codes=["committed", "conflict"], basis="confirmed"),
                     changed=dict(type="reference", basis="confirmed", publish=True, on=["committed"]),
                     version=dict(type="integer", minimum=1, maximum=9007199254740991,
                                  basis="confirmed", publish=True, on=["committed"])),
        recovery=dict(recovery, method="lookup", protection="business-key", settlement="by-key")),
        inputs=dict(well="wellId", village="village", change="change"), outputs={}, effects=["well"])
    return dict(apiVersion=f"{FORMAT}/mapping/v1alpha2", kind="FlowMapping", provider=OWNER, version="1",
                owner=dict(product="breg", project="inventory"), operations=dict(find=[find], change=[change]))


PROCESS = """<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:wells"
    expressionLanguage="urn:registry:flow:condition:1">
  <process id="correction" isExecutable="true">
    <startEvent id="start"><extensionElements><flow:request ref="intake.correction"/></extensionElements></startEvent>
    <serviceTask id="find"><extensionElements><flow:call ref="register.find" projection="by-number">
      <flow:input name="number" from="start.number"/>
    </flow:call></extensionElements></serviceTask>
    <exclusiveGateway id="result" gatewayDirection="Diverging"/>
    <serviceTask id="correct"><extensionElements><flow:call ref="register.change" action="correct_village">
      <flow:input name="well" from="find.recordId"/>
      <flow:input name="village" from="start.village"/>
      <flow:input name="change" from="start.change"/>
    </flow:call></extensionElements></serviceTask>
    <endEvent id="corrected"><extensionElements>
      <flow:output name="well" from="correct.changed"/>
      <flow:output name="version" from="correct.version"/>
    </extensionElements></endEvent>
    <exclusiveGateway id="saved" gatewayDirection="Diverging"/>
    <endEvent id="overtaken"/>
    <endEvent id="unknown"/>
    <endEvent id="unclear"/>
    <sequenceFlow id="a" sourceRef="start" targetRef="find"/>
    <sequenceFlow id="b" sourceRef="find" targetRef="result"/>
    <sequenceFlow id="c" sourceRef="result" targetRef="correct">
      <conditionExpression xsi:type="bpmn:tFormalExpression">find.status = "one"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="d" sourceRef="result" targetRef="unknown">
      <conditionExpression xsi:type="bpmn:tFormalExpression">find.status = "none"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="e" sourceRef="result" targetRef="unclear">
      <conditionExpression xsi:type="bpmn:tFormalExpression">find.status = "several"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="f" sourceRef="correct" targetRef="saved"/>
    <sequenceFlow id="g" sourceRef="saved" targetRef="corrected">
      <conditionExpression xsi:type="bpmn:tFormalExpression">correct.status = "committed"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="h" sourceRef="saved" targetRef="overtaken">
      <conditionExpression xsi:type="bpmn:tFormalExpression">correct.status = "conflict"</conditionExpression>
    </sequenceFlow>
  </process>
</definitions>
"""


def author(root, native, binaries):
    flow, draft = binaries / "flow", root / "draft"
    providers = draft / "contracts/providers"
    providers.mkdir(parents=True)
    spec = root / "mapping.json"
    write(spec, mapping())
    export = report(flow, "export", spec, "--owner-report", native, "--output", providers / (OWNER + ".json"))
    assert any("needs get as well as list" in note for note in export["export"]["notes"])
    text = dict(type="string", basis="confirmed", maximumLength=64)
    typed = dict(type="string", basis="proposed", maximumLength=20, allowEmpty=True)
    write(providers / (INTAKE + ".json"), dict(
        apiVersion=f"{FORMAT}/provider/v1alpha2", kind="FlowProvider", provider=INTAKE, version="1", operations={},
        requests=dict(correction=dict(version="1", fields=dict(number=typed, village=text, change=text)))))
    write(draft / "flow.yaml", dict(
        apiVersion=f"{FORMAT}/project/v1alpha2", kind="FlowProject", project=dict(id="wells", version="1"),
        connections=dict(register=OWNER, intake=INTAKE),
        processes=dict(correction=dict(file="processes/correction.bpmn",
                                       callers=dict(machine=dict(roles=["counter-intake"])),
                                       asService=dict(role=WORKER, products=["register"])))))
    (draft / "processes").mkdir()
    (draft / "processes/correction.bpmn").write_text(PROCESS)
    report(flow, "check", draft)
    digest = report(flow, "build", draft, "--output", root / "package")["digest"]
    print("Exported, checked and built", digest, flush=True)
    return draft, digest


class Wells:
    """The register as its clerk and its inspector see it."""
    def __init__(self, service):
        self.service = service

    def clerk(self, path, **options):
        return self.service.request("breg", path + "?accessProfile=wells_clerk", "clerk", **options)

    def add(self, key, number, village):
        row = self.clerk(RECORDS, method="POST", key=key, expected=(201,),
                         body=dict(data=dict(number=number, village=village)))[1]["data"]
        return row["recordId"]

    def row(self, identifier):
        path = RECORDS + "/" + identifier + "?accessProfile=wells_inspect"
        row = self.service.request("breg", path, "inspector")[1]["data"]
        return int(row["revisionId"]), row["domainData"]

    def move(self, identifier, village):
        path = RECORDS + "/" + identifier
        guard = self.clerk(path)[2]["ETag"]
        patch = json.dumps([dict(op="replace", path="/data/village", value=village)]).encode()
        self.clerk(path, method="PATCH", key="clerk-" + secrets.token_hex(4), body=patch,
                   headers={"If-Match": guard, "Content-Type": "application/json-patch+json"})


def check_owner(wells, found):
    """The answers of the register that the search rests on."""
    def look(profile, person, text, expected=200):
        literal = "'" + text.replace("'", "''") + "'"
        path = (RECORDS + "?accessProfile=" + profile + "&$select=village&limit=2&$filter="
                + quote("number eq " + literal))
        return wells.service.request("breg", path, person, expected=(expected,))[1]

    def seek(text, expected=200):
        return look("wells_find", "find-worker", text, expected)

    one, = seek("W-0104")["items"]
    assert one["recordId"] == found and one["domainData"] == dict(village="Lakeside")
    assert len(seek("W-0200")["items"]) == 2
    for text in ABSENT[:4]:
        page = seek(text)
        assert page["items"] == [] and page["pageInfo"]["nextCursor"] is None
    for text in (*ABSENT[4:], "W" * 21):
        problem = seek(text, 400)
        print("Register refuses", json.dumps(text), problem["code"], flush=True)
        assert problem["code"] == "query.invalid"
    print("Register without the filter right", look("wells_blind", "blind-worker", "W-0104", 400)["code"], flush=True)


@contextmanager
def relay(service):
    """Stand before the register. It can be away, and it can act between two calls."""
    owner = loopback(service.origins["breg"])

    class State:
        away = threading.Event()
        lists, refused, found = [], [], None

    class Relay(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if State.away.is_set():
                State.refused.append(urlsplit(self.path).path)
                self.close_connection = True
                return
            ignore = {"host", "connection", "content-length", "transfer-encoding"}
            peer = HTTPConnection(owner.hostname, owner.port, timeout=30)
            try:
                peer.request(self.command, self.path, raw or None,
                             {k: v for k, v in self.headers.items() if k.lower() not in ignore})
                reply = peer.getresponse()
                data = reply.read(4 * 1024 * 1024)
            finally:
                peer.close()
            address = urlsplit(self.path)
            if address.path == RECORDS:
                State.lists.append(parse_qs(address.query))
                if State.found:
                    act, State.found = State.found, None
                    act()
            self.send_response(reply.status)
            for name, value in reply.getheaders():
                if name.lower() not in ignore:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = forward

    with ThreadingHTTPServer(("127.0.0.1", 0), Relay) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", State
        finally:
            server.shutdown()
            worker.join(timeout=5)


def install(root, binaries, db, service, draft, digest, endpoint):
    """Install the approved contract twice. One profile may not filter by the number."""
    metadata = service.request("breg", "/v1/registry?accessProfile=wells_change", "change-worker")[1]
    action, = metadata["actions"]
    env = dict(environment(), DATABASE=db["RSTACK_DEV_DATABASE_URL"], AUDIT_KEY=secrets.token_hex(32),
               CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), **hosted.operator(documents=True))
    providers = {}
    for alias, identity in (("register", OWNER), ("intake", INTAKE)):
        raw = (draft / "contracts/providers" / (identity + ".json")).read_bytes()
        ref = alias.upper() + "_EXPORT"
        env[ref] = raw.decode()
        providers[alias] = dict(provider=identity, contractRef="secret:env/" + ref,
                                expectedDigest="sha256:" + sha256(raw).hexdigest())
    for person in ("find", "blind", "change"):
        env[person.upper() + "_TOKEN"] = service.token(person + "-worker")["Authorization"].split(" ", 1)[1]
    common = dict(source=metadata["id"], registryRevision=metadata["revision"])
    record = dict(recordType="well", route="wells", dataset="warehouse")
    lookup = dict(record, equals=dict(number="number"), identity="recordId", version="revision",
                  fields=dict(village="village"))
    change = dict(name=action["id"], definitionRevision=action["revision"],
                  inputs=dict(wellId="well", village="village", change="change"),
                  targets=dict(wellId=dict(record, field="village")),
                  effects=dict(well=dict(recordType="well", target="wellId", recordId="changed", revision="version")))

    def operations(reader):
        return dict(
            find=dict(hosted.grant("wells_" + reader, WORKER, reader.upper() + "_TOKEN"),
                      variants=[dict(settings=dict(projection="by-number"), register=dict(common, lookup=lookup))]),
            change=dict(hosted.grant("wells_change", WORKER, "CHANGE_TOKEN"),
                        variants=[dict(settings=dict(action=action["id"]), register=dict(common, action=change))]))

    roles = {"counter-intake": hosted.role(flow=["intake"]), "flow-operator": hosted.role(flow=["inspect"]),
             WORKER: hosted.role(breg=["wells_find", "wells_blind", "wells_change"])}
    write(root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                      kind="RStackService", roles=roles))
    address = "127.0.0.1:" + str(PLATFORM["port"]())
    runtime = hosted.runtime(root, digest, address)
    runtime["clients"]["counter-intake"] = dict(
        role="counter-intake", scopes={"flow:start": "start", "flow:own": "read-own", "flow:result": "read-result"})
    write(root / "runtime.yaml", runtime)
    commands = {}
    for reader in ("find", "blind"):
        register = dict(providers["register"], endpoint=endpoint, audience="urn:example:inventory",
                        operations=operations(reader))
        path = root / (reader + ".yaml")
        write(path, dict(apiVersion=f"{FORMAT}/installation/v1alpha2", kind="FlowInstallation", capabilityVersion=2,
                         secretProviders=dict(environment={}), providers=dict(providers, register=register), hooks={}))
        commands[reader] = [binaries / "flow-host", "--posture", "development", "--runtime", root / "runtime.yaml",
                            "--installation", path]
    host = hosted.Host("http://" + address, commands["find"], env, None)
    host.cli("migrate")
    refused = subprocess.run(commands["blind"] + ["plan"], env=env, capture_output=True, timeout=90, check=False)
    told = (refused.stdout + refused.stderr).decode()
    assert refused.returncode and "flow.register.access-refused" in told and "filterableFields" in told
    assert not any(env[name] in told for name in ("FIND_TOKEN", "BLIND_TOKEN", "CHANGE_TOKEN"))
    print("A profile without the filter right is refused at plan, and the grants are named", flush=True)
    plan = host.cli("plan")
    assert plan["packageDigest"] == digest
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    return host


def submit(host, number, village="Riverbend"):
    change = "change-" + secrets.token_hex(6)
    headers = {"Authorization": "Bearer " + host.env["INTAKE"], "Idempotency-Key": change}
    body = dict(number=number, village=village, change=change)

    def post():
        return exchange(host.origin, "/v1/flows/correction/runs", headers, method="POST", body=body,
                        expected=(202,))[1]

    first = post()
    assert post() == first
    return first


def effects(host, ca, admission):
    with psycopg.connect(host.env["DATABASE"], sslmode="verify-full", sslrootcert=ca,
                         options="-c default_transaction_read_only=on") as db:
        rows = db.execute("SELECT step, phase, output, evidence FROM registry_flow.flow_effects WHERE run_id=%s",
                          (admission["run"],)).fetchall()
    return {step: (phase, output, evidence) for step, phase, output, evidence in rows}


def exercise(host, ca, wells, ids, state):
    found = ids[0]
    # One: the action changes the found record at the revision that the search saw.
    for before, village in ((1, "Riverbend"), (2, "Oldmill")):
        assert wells.row(found)[0] == before
        admission = submit(host, "W-0104", village)
        result = host.completed(admission, "corrected", None)
        assert host.output(result) == dict(well=found, version=before + 1)
        revision, data = wells.row(found)
        assert revision == before + 1 and data["village"] == village
        phase, output, _ = effects(host, ca, admission)["find"]
        assert phase == "confirmed" and output["status"] == "one"
        assert output["recordId"] == found and output["revision"] == before
    assert state.lists[-1]["limit"] == ["2"] and state.lists[-1]["$filter"] == ["number eq 'W-0104'"]
    print("One: found by its number and changed twice, each time at the revision that was found", flush=True)

    # None and several: the run keeps nothing of a record.
    for number, status, end in [(text, "none", "unknown") for text in ABSENT] + [("W-0200", "several", "unclear")]:
        admission = submit(host, number)
        host.completed(admission, end, None)
        rows = effects(host, ca, admission)
        assert set(rows) == {"find"}
        _, output, evidence = rows["find"]
        assert output == dict(status=status)
        kept = json.dumps(evidence)
        assert not any(private in kept for private in (*ids, "Hillfoot", "Northgate"))
    assert [wells.row(identifier)[0] for identifier in ids] == [3, 1, 1]
    print("None and several: seven values found nothing, a shared number gave several", flush=True)

    # Away: the step waits and goes on by itself.
    state.away.set()
    admission = submit(host, "W-0104", "Eastbank")
    wait_for(lambda: len(state.refused) >= 2, 60)
    time.sleep(5)
    status = host.status(admission)
    assert status["state"] not in ("completed", "blocked", "failed"), (status["state"], status["reason"])
    state.away.clear()
    host.completed(admission, "corrected", None)
    assert wells.row(found)[0] == 4
    print("Away: the search asked again and the run went on without a person", flush=True)

    # The record changes after the search. The action must not overwrite it.
    state.found = lambda: wells.move(found, "Southfield")
    admission = submit(host, "W-0104", "Lakeside")
    host.completed(admission, "overtaken", None)
    assert effects(host, ca, admission)["correct"] == (
        "confirmed", dict(status="conflict"), dict(recordChanged=True))
    revision, data = wells.row(found)
    assert (revision, data["village"]) == (5, "Southfield")
    print("Changed since the search: the drawn path was taken and nothing was sent", flush=True)


def run(binaries, postgres, *, owner_only=False):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    with tempfile.TemporaryDirectory(prefix="wells-") as directory, ExitStack() as stack:
        root = Path(directory)
        source = owner_project(root)
        native = explain(root, source, binaries)
        draft = digest = None
        if not owner_only:
            draft, digest = author(root, native, binaries)
        service = stack.enter_context(launch(root, source, binaries, postgres))
        wells = Wells(service)
        ids = [wells.add("well-" + str(i), *well) for i, well in enumerate(WELLS)]
        check_owner(wells, ids[0])
        if owner_only:
            return
        place = root / "flow-db"
        place.mkdir(mode=0o700)
        db = stack.enter_context(database(place, postgres))
        endpoint, state = stack.enter_context(relay(service))
        host = install(root, binaries, db, service, draft, digest, endpoint)
        with hosted.serving(host.command, host.env, host.origin):
            exercise(host, db["RSTACK_DEV_DATABASE_CA"], wells, ids, state)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=os.environ.get("FLOW_BIN_DIR"),
                        required="FLOW_BIN_DIR" not in os.environ)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    parser.add_argument("--owner-only", action="store_true",
                        help="Check only the answers of the register, without a Flow program")
    args = parser.parse_args()
    run(args.bin_dir.resolve(), args.postgres_bin_dir.resolve(), owner_only=args.owner_only)

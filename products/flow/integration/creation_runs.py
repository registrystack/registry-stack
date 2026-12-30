# SPDX-License-Identifier: Apache-2.0
"""Create empty slots from two machine filings using only one native BReg action."""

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

import hosted
from licensing import report
from projects import project, read, write
from receiver import wait_for
from services import database, exchange, loopback, Owners, PLATFORM

FORMAT = "id.registrystack.org/formats/flow"
INTAKE = "service.storage"
OWNER = "breg.inventory"
WORKER = "inventory-worker"
PROFILE = "inventory_write"
ACTION = "create_slot"
FILINGS = (dict(serial="A-104", label="West"), dict(serial="B-305", label="East"))


def owner_project(root):
    """Narrow a new disposable source tree before checking or running the register."""
    source = project(root, "inventory")
    model = read(source / "breg/registry.yaml")
    action = model["actions"][ACTION]
    model["actions"] = {ACTION: action}
    # This operation always opens an empty slot. The register owns the zero
    # quantity, so the filing never supplies a balance or an existing record.
    action["inputs"] = [field for field in action["inputs"] if field["id"] != "quantity"]
    effect, = action["plan"]["effects"]
    effect["set"]["quantity"] = dict(value=0)
    profiles = model["accessProfiles"]
    del profiles["inventory_read"]
    # Neither a movement field nor revision history belongs to this project.
    slot = model["recordTypes"]["slot"]
    slot["fields"] = [field for field in slot["fields"] if field["id"] != "movement"]
    inspector, = profiles["inventory_inspect"]["permissions"]["records"]
    inspector.update(operations=["get", "list"], readableFields=["serial", "label", "quantity"])
    del inspector["revisionAccess"]
    grants = profiles[PROFILE]["permissions"]["actions"]
    grants[:] = [grant for grant in grants if grant["action"] == ACTION]
    write(source / "breg/registry.yaml", model)
    service, dev = read(source / "service.yaml"), read(source / "dev.yaml")
    del service["roles"]["inventory_read"]
    del dev["people"]["read-worker"]
    write(source / "service.yaml", service)
    write(source / "dev.yaml", dev)
    return source


def explain(root, source, binaries):
    register = source / "breg"
    checked = report(binaries / "bregctl", "check", register)
    revision = checked["registryRevision"]
    print("BReg check", [d["code"] for d in checked["diagnostics"]], flush=True)
    native = root / "inventory.json"
    with native.open("xb") as output:
        subprocess.run([binaries / "bregctl", "explain", "model", register, "--format", "json"],
                       stdout=output, stderr=subprocess.PIPE, timeout=60, check=True)
    assert json.loads(native.read_bytes())["explanation"]["revision"] == revision
    return native


def document(kind, name, current, **body):
    """The same document in the format of today or in the earlier one."""
    if not current:
        body["capabilityVersion"] = 2
    return dict(apiVersion=f"{FORMAT}/{name}/v1alpha{2 if current else 1}", kind=kind, **body)


def mapping(*, current=False):
    inputs = dict(businessId="serial", label="label")
    trigger = dict(provider=INTAKE, request="filing", version="1")
    origins = {name: dict(group="filing", field=field, start=True, trigger=trigger)
               for name, field in inputs.items()}
    contract = dict(activity="run-registry-action", recipient="inventory", purpose="open-storage",
                    settings=dict(action=ACTION), inputs={}, origins=origins, exclusiveKey="businessId",
                    outputs=dict(status=dict(type="code", codes=["committed"], basis="confirmed"),
                                 slot=dict(type="reference", basis="confirmed", publish=True),
                                 version=dict(type="integer", minimum=1, maximum=9007199254740991,
                                              basis="confirmed", publish=True)),
                    recovery=dict(method="lookup", protection="business-key", maximumAttempts=3,
                                  retryDelaySeconds=1, windowSeconds=600, evidenceSeconds=86400))
    if current:
        contract["recovery"]["settlement"] = "by-key"
    selection = dict(contract=contract, inputs=inputs, outputs={}, effects=["slot"])
    return document("FlowMapping", "mapping", current, provider=OWNER, version="1",
                    owner=dict(product="breg", project="inventory"), operations=dict(open=[selection]))


def author(root, source, binaries, expected=None, *, current=False):
    """Export the checked native report without copying an existing provider document."""
    flow, draft = binaries / "flow", root / "draft"
    native = explain(root, source, binaries)
    spec = root / "mapping.json"
    write(spec, mapping(current=current))
    providers = draft / "contracts/providers"
    providers.mkdir(parents=True)
    path = providers / (OWNER + ".json")
    export = report(flow, "export", spec, "--owner-report", native, "--output", path)
    repeat = root / "approved.json"
    report(flow, "export", spec, "--owner-report", native, "--output", repeat)
    assert repeat.read_bytes() == path.read_bytes()
    op, = read(path)["operations"]["open"]
    pin = op["native"]
    owner = read(native)["explanation"]
    action, = owner["actions"]
    assert pin["revision"] == owner["revision"] and pin["actionRevision"] == action["revision"]
    assert pin["effects"] == ["slot"] and pin["inputs"] == dict(businessId="serial", label="label")
    print("BReg registry", pin["revision"], "create action", pin["actionRevision"], flush=True)
    print("Verified native export", export["digest"], flush=True)
    text = dict(type="string", basis="confirmed", maximumLength=64)
    request = dict(version="1", fields=dict(serial=text, label=text))
    write(providers / (INTAKE + ".json"), document("FlowProvider", "provider", current, provider=INTAKE, version="1",
                                                   requests=dict(filing=request)))
    filing = dict(file="processes/open.bpmn", callers=dict(machine=dict(roles=["counter-intake"])),
                  asService=dict(role=WORKER, products=["register"]))
    write(draft / "flow.yaml", document("FlowProject", "project", current, project=dict(id="storage", version="1"),
                                        processes=dict(filing=filing), connections=dict(register=OWNER, intake=INTAKE)))
    (draft / "processes").mkdir()
    (draft / filing["file"]).write_text("""<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:storage">
  <process id="filing" isExecutable="true">
    <startEvent id="start"><extensionElements><flow:request ref="intake.filing"/></extensionElements></startEvent>
    <serviceTask id="create"><extensionElements>
      <flow:call ref="register.open" action="create_slot">
        <flow:input name="businessId" from="start.serial"/>
        <flow:input name="label" from="start.label"/>
      </flow:call>
    </extensionElements></serviceTask>
    <endEvent id="opened"><extensionElements>
      <flow:output name="slot" from="create.slot"/>
      <flow:output name="version" from="create.version"/>
    </extensionElements></endEvent>
    <sequenceFlow id="file" sourceRef="start" targetRef="create"/>
    <sequenceFlow id="finish" sourceRef="create" targetRef="opened"/>
  </process>
</definitions>
""")
    order = FILINGS[0]
    created = dict(slot="00000000-0000-4000-8000-000000000001", version=1)
    call = dict(step="create", operation="register.open",
                values=dict(businessId=order["serial"], label=order["label"]))
    reply = dict(created, status="committed")
    answers = (dict(events=[dict(step="create", response=reply)]) if current
               else dict(responses=dict(create=reply)))
    write(draft / "examples/open.json", dict(
        apiVersion=f"{FORMAT}/example/v1alpha{2 if current else 1}", kind="FlowExample", process="filing", input=order,
        **answers,
        expect=dict(end="opened", calls=[call], output=created, route=["start", "create", "opened"])))
    report(flow, "check", draft, "--deny-warnings")
    report(flow, "test", draft, "--deny-warnings")
    digest = report(flow, "build", draft, "--output", root / "package", "--deny-warnings")["digest"]
    report(flow, "verify", root / "package", "--digest", expected or digest, "--deny-warnings")
    print("Verified creation package", digest, flush=True)
    return draft, digest


def environment():
    return {k: os.environ[k] for k in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR") if k in os.environ}


@contextmanager
def launch(root, source, binaries, postgres):
    state = root / "runs"
    env = dict(environment(), RSTACK_DEV_STATE_DIR=str(state), RSTACK_BREG_BIN=str(binaries / "breg"),
               RSTACK_BREGCTL_BIN=str(binaries / "bregctl"))
    with database(root, postgres) as db:
        env.update(db)
        try:
            yield Owners(source, binaries, env)
        finally:
            for run in PLATFORM["live_runs"](state):
                PLATFORM["dev"](binaries, env, source, "stop", run.name)
            PLATFORM["nothing_left_behind"](state)


def install(root, binaries, db, service, draft, digest, endpoint, *, vault=None, client=None, commands=()):
    """Activate the package. With a vault the owner's credential lies in a file that can be replaced.

    With a client as well, the host fetches its own tokens and the vault holds the key.
    """
    metadata = service.request("breg", "/v1/registry?accessProfile=" + PROFILE, "write-worker")[1]
    action, = metadata["actions"]
    assert metadata["id"] == "inventory" and action["id"] == ACTION
    assert action["immediateBinding"] == dict(version=1, receiptLookup=True, targets={}, approvalDigest=None)
    assert not metadata["operations"]
    env = dict(environment(), DATABASE=db["RSTACK_DEV_DATABASE_URL"], AUDIT_KEY=secrets.token_hex(32),
               CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(),
               **hosted.operator(documents=True, **{command: True for command in commands}))
    providers = {}
    for alias, identity in (("register", OWNER), ("intake", INTAKE)):
        raw = (draft / "contracts/providers" / (identity + ".json")).read_bytes()
        ref = alias.upper() + "_EXPORT"
        env[ref] = raw.decode()
        providers[alias] = dict(provider=identity, contractRef="secret:env/" + ref,
                                expectedDigest="sha256:" + sha256(raw).hexdigest())
    op, = json.loads(env["REGISTER_EXPORT"])["operations"]["open"]
    pin = op["native"]
    assert pin["revision"] == metadata["revision"] and pin["actionRevision"] == action["revision"]
    config = dict(name=ACTION, definitionRevision=action["revision"], targets={},
                  inputs={api: name for name, api in pin["inputs"].items()},
                  effects=dict(slot=dict(recordType="slot", recordId="slot", revision="version")))
    binding = dict(source=metadata["id"], registryRevision=metadata["revision"], action=config)
    grant = dict(hosted.grant(PROFILE, WORKER, "CREATE_TOKEN"),
                 variants=[dict(settings=op["settings"], register=binding)])
    secret_providers = dict(environment={})
    if vault:
        grant["tokenRef"] = "secret:file/create-token"
        secret_providers["file"] = dict(root=str(vault))
        if client:
            del grant["tokenRef"]
            grant["privateKeyJwt"] = client
    else:
        env["CREATE_TOKEN"] = service.token("write-worker")["Authorization"].split(" ", 1)[1]
    providers["register"].update(endpoint=endpoint, audience="urn:example:inventory", operations=dict(open=grant))
    roles = {"counter-intake": hosted.role(flow=["intake"]), "flow-operator": hosted.role(flow=["inspect"]),
             WORKER: hosted.role(breg=[PROFILE])}
    write(root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                      kind="RStackService", roles=roles))
    write(root / "installation.yaml", dict(apiVersion=f"{FORMAT}/installation/v1alpha1", kind="FlowInstallation",
                                           capabilityVersion=2, secretProviders=secret_providers,
                                           providers=providers, hooks={}))
    address = "127.0.0.1:" + str(PLATFORM["port"]())
    runtime = hosted.runtime(root, digest, address)
    runtime["clients"]["counter-intake"] = dict(
        role="counter-intake", scopes={"flow:start": "start", "flow:own": "read-own", "flow:result": "read-result"})
    runtime["clients"]["supervisor"]["scopes"].update({"flow:" + command: command for command in commands})
    write(root / "runtime.yaml", runtime)
    command = [binaries / "flow-host", "--posture", "development", "--runtime", root / "runtime.yaml",
               "--installation", root / "installation.yaml"]
    host = hosted.Host("http://" + address, command, env, None)
    host.cli("migrate")
    plan = host.cli("plan")
    assert plan["operations"] == ["register.open"] and plan["packageDigest"] == digest
    steps = plan["processes"]["filing"]["steps"]
    assert set(steps) == {"create"}
    step = steps["create"]
    assert step["native"] == pin and step["profile"] == PROFILE and step["exclusiveKey"] == "businessId"
    assert not step["requires"] and not step["evidenceSources"]
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    print("Activated one create action with no reader or approval", plan["planDigest"], flush=True)
    return host


@contextmanager
def channel(service):
    """Delay a real first dispatch until its retry arrives. Lose the second filing's reply."""
    owner = loopback(service.origins["breg"])
    calls = {filing["serial"]: [] for filing in FILINGS}
    pair = threading.Barrier(2, timeout=60)
    failures = []

    class Channel(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def handle_request(self):
            try:
                self.forward()
            except Exception as error:
                failures.append(type(error).__name__)
                self.close_connection = True

        do_GET = handle_request
        do_POST = handle_request

        def forward(self):
            operation = "/v1/registry" if self.command == "GET" else "/v1/actions/" + ACTION
            target = operation + "?accessProfile=" + PROFILE
            if self.path != target:
                failures.append("unexpected register target")
                self.send_error(403)
                return
            assert not self.headers.get("Transfer-Encoding")
            length = int(self.headers.get("Content-Length", "0"))
            assert 0 <= length <= 1024 * 1024
            raw = self.rfile.read(length)
            if self.command == "GET":
                assert not raw
            else:
                key = self.headers.get("Idempotency-Key")
                assert key
                payload = json.loads(raw)
                lookup = "observeReceipt" in payload
                prefix = b'{"observeReceipt":'
                if lookup:
                    assert raw.startswith(prefix) and raw.endswith(b"}")
                original = raw[len(prefix):-1] if lookup else raw
                filing = json.loads(original)["input"]
                assert filing in FILINGS and json.loads(original) == dict(input=filing)
                attempts = calls[filing["serial"]]
                if attempts:
                    assert key == attempts[0]["key"] and original == attempts[0]["command"]
                row = dict(key=key, command=original, lookup=lookup)
                attempts.append(row)
                if filing == FILINGS[0] and not lookup:
                    # The first client times out. Flow must obtain a real typed
                    # negative observation before repeating this exact command.
                    pair.wait()

            ignore = {"host", "connection", "content-length", "transfer-encoding"}
            headers = {k: v for k, v in self.headers.items() if k.lower() not in ignore}
            peer = HTTPConnection(owner.hostname, owner.port, timeout=30)
            try:
                peer.request(self.command, target, raw or None, headers)
                reply = peer.getresponse()
                data = reply.read(4 * 1024 * 1024 + 1)
                assert len(data) <= 4 * 1024 * 1024
            finally:
                peer.close()
            if self.command == "POST":
                if lookup and reply.status == 409:
                    assert json.loads(data)["code"] == "action.receipt-absent"
                    row["absent"] = True
                else:
                    assert reply.status == 200
                    row["receipt"] = json.loads(data)
                if row is attempts[0]:
                    self.close_connection = True
                    return
            self.send_response(reply.status)
            for name, value in reply.getheaders():
                if name.lower() not in ignore:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Channel) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", calls, failures
        finally:
            pair.abort()
            server.shutdown()
            worker.join(timeout=5)


def submit(host, filing, key, expected=202):
    headers = {"Authorization": "Bearer " + host.env["INTAKE"], "Idempotency-Key": key}
    return exchange(host.origin, "/v1/flows/filing/runs", headers, method="POST",
                    body=filing, expected=(expected,))[1]


def terminal(host, admission, failures):
    def poll():
        assert not failures, failures
        status = host.status(admission)
        assert status["state"] not in ("blocked", "cancelled"), status["reason"]
        return status if status["state"] == "completed" else None

    result = wait_for(poll, 90)
    assert result["receipt"] and result["receipt"] != admission["receipt"]
    assert result["outcome"] == "opened" and "output" not in result
    assert host.cli("call", "--token-ref", "secret:env/OPERATOR", "status", admission["run"]) == result
    return result


def inspect(service):
    path = "/v1/records/slots?accessProfile=inventory_inspect"
    return service.request("breg", path, "inspector")[1]["items"]


def check_creates(host, service, calls, failures):
    assert inspect(service) == []
    completed = []
    for i, filing in enumerate(FILINGS):
        key = f"open-{i}"
        admission = submit(host, filing, key)
        assert submit(host, filing, key) == admission
        result = terminal(host, admission, failures)
        expected = host.output(result)
        attempts = calls[filing["serial"]]
        wait_for(lambda: attempts and "receipt" in attempts[0], 30)
        assert [row["lookup"] for row in attempts] == ([False, True, False] if i == 0 else [False, True])
        if i == 0:
            assert attempts[1].get("absent") is True
        receipt = attempts[0]["receipt"]
        assert receipt == attempts[-1]["receipt"] and receipt["action"] == ACTION
        assert receipt["results"] == dict(slot=dict(recordType="slot", recordId=expected["slot"], revision=1))
        assert expected["version"] == 1
        completed.append((admission, result, receipt))
        assert len(inspect(service)) == i + 1
        print("Confirmed delayed original, absent observation and identical retry" if i == 0 else
              "Confirmed dropped commit reply and matching receipt-only observation", flush=True)

    assert not failures
    assert len({call[0]["key"] for call in calls.values()}) == 2
    assert len({row[2]["applicationId"] for row in completed}) == 2
    assert len({row[0]["run"] for row in completed}) == 2
    assert len({row[0]["receipt"] for row in completed}) == len({row[1]["receipt"] for row in completed}) == 2
    assert submit(host, FILINGS[1], "open-0", 409)["code"] == "flow.request.conflict"
    sizes = [len(trace) for trace in calls.values()]
    identifiers = set()
    for i, (admission, result, receipt) in enumerate(completed):
        filing = FILINGS[i]
        assert submit(host, filing, f"open-{i}") == admission
        assert host.status(admission) == result
        first = calls[filing["serial"]][0]
        recovered = service.request("breg", "/v1/actions/" + ACTION + "?accessProfile=" + PROFILE,
                                    "write-worker", key=first["key"], method="POST",
                                    body=dict(lookupReceipt=json.loads(first["command"])))[1]
        assert recovered == receipt
        identifier = receipt["results"]["slot"]["recordId"]
        identifiers.add(identifier)
        path = "/v1/records/slots/" + identifier + "?accessProfile=inventory_inspect"
        row = service.request("breg", path, "inspector")[1]["data"]
        assert row["recordId"] == identifier and row["revisionId"] == "1"
        assert row["domainData"] == dict(filing, quantity=0)
    assert len(identifiers) == 2 and identifiers == {row["recordId"] for row in inspect(service)}
    assert sizes == [len(trace) for trace in calls.values()] and not failures
    print("Two first-revision records, two original receipts, one delayed pair, one lost reply recovered")
    print("Receipt set sha256:" + sha256(json.dumps(completed, sort_keys=True).encode()).hexdigest(), flush=True)


def exercise(binaries, postgres, expected=None):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    with tempfile.TemporaryDirectory(prefix="creation-") as directory, ExitStack() as stack:
        root = Path(directory)
        source = owner_project(root)
        draft, digest = author(root, source, binaries, expected)
        service = stack.enter_context(launch(root, source, binaries, postgres))
        pg = root / "flow-db"
        pg.mkdir(mode=0o700)
        db = stack.enter_context(database(pg, postgres))
        endpoint, calls, failures = stack.enter_context(channel(service))
        host = install(root, binaries, db, service, draft, digest, endpoint)
        assert not any(calls.values()) and not failures
        with hosted.serving(host.command, host.env, host.origin):
            check_creates(host, service, calls, failures)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=os.environ.get("FLOW_BIN_DIR"),
                        required="FLOW_BIN_DIR" not in os.environ)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    parser.add_argument("--expected-digest", help="Require a separately reviewed package digest")
    args = parser.parse_args()
    exercise(args.bin_dir.resolve(), args.postgres_bin_dir.resolve(), args.expected_digest)

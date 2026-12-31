# SPDX-License-Identifier: Apache-2.0
"""Exercise a machine-started, entirely local process with installed Flow binaries.

Run with FLOW_BIN_DIR and FLOW_PG_BIN set. The only provider contract describes
machine input. No external operations, products, credentials or URLs are installed.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
from xml.sax.saxutils import escape

import psycopg

import hosted
from projects import write
from receiver import wait_for
from services import database, exchange, STACK

SOURCE = "service.screening"
CONTRACT = f"contracts/providers/{SOURCE}.json"
NOTE = "desk-only"
OTHER_NOTE = "field-only"
CLIENT = "counter-intake"
FORMAT = "id.registrystack.org/formats/flow"
MODEL = """<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:triage"
    expressionLanguage="urn:registry:flow:condition:1">
  <process id="triage" isExecutable="true">
    <startEvent id="start"><extensionElements><flow:request ref="intake.assess"/></extensionElements></startEvent>
    <task id="classes"><extensionElements>
      <flow:each items="start.entries" item="entry" output="items" maxItems="4" maxBytes="256">
        <flow:decision ref="classify">
          <flow:input name="state" from="entry.state"/>
          <flow:input name="flag" from="entry.flag"/>
        </flow:decision>
      </flow:each>
    </extensionElements></task>
    <task id="policy"><extensionElements>
      <flow:each items="classes.items" item="item" output="items" maxItems="4" maxBytes="256">
        <flow:input name="mode" from="start.profile"/>
        <flow:decision ref="apply_policy">
          <flow:input name="finding" from="item.finding"/>
          <flow:input name="profile" from="outer.mode"/>
        </flow:decision>
      </flow:each>
    </extensionElements></task>
    <task id="details"><extensionElements>
      <flow:each items="policy.items" item="row" output="rows" maxItems="4" maxBytes="373">
        <flow:input name="memo" from="start.note"/>
        <flow:prepare>
          <flow:input name="class" from="row.finding"/>
          <flow:input name="private" from="outer.memo"/>
          <flow:project name="finding" from="class"/>
          <flow:project name="note" from="private"/>
        </flow:prepare>
      </flow:each>
    </extensionElements></task>
    <task id="summary"><extensionElements><flow:prepare>
      <flow:input name="list" from="details.rows"/>
      <flow:input name="hold" from="start.hold"/>
      <flow:input name="signal" from="start.signal"/>
      <flow:count name="total" items="list"/>
      <flow:count name="held" items="list" field="finding" equalsInput="hold"/>
      <flow:count name="unavailable" items="list" field="finding" value="deferred"/>
      <flow:any name="flagged" items="list" field="finding" equalsInput="signal"/>
      <flow:filter name="alerts" items="list" field="finding" value="alert">
        <flow:keep name="finding"/>
      </flow:filter>
    </flow:prepare></extensionElements></task>
    <task id="selection"><extensionElements><flow:prepare>
      <flow:input name="list" from="start.entries"/>
      <flow:filter name="identities" items="list" field="state" value="observed">
        <flow:keep name="id"/>
      </flow:filter>
    </flow:prepare></extensionElements></task>
    <businessRuleTask id="result"><extensionElements><flow:decision ref="disposition">
      <flow:input name="total" from="summary.total"/>
      <flow:input name="held" from="summary.held"/>
      <flow:input name="unavailable" from="summary.unavailable"/>
      <flow:input name="flagged" from="summary.flagged"/>
    </flow:decision></extensionElements></businessRuleTask>
    <exclusiveGateway id="choose" gatewayDirection="Diverging" default="other"/>
    <task id="urgent"><extensionElements><flow:prepare>
      <flow:input name="code" from="result.verdict"/><flow:project name="label" from="code"/>
    </flow:prepare></extensionElements></task>
    <task id="regular"><extensionElements><flow:prepare>
      <flow:input name="code" from="result.verdict"/><flow:project name="label" from="code"/>
    </flow:prepare></extensionElements></task>
    <exclusiveGateway id="join" gatewayDirection="Converging"/>
    <endEvent id="empty"/>
    <endEvent id="done"><extensionElements>
      <flow:output name="verdict" from="result.verdict"/>
    </extensionElements></endEvent>
    <sequenceFlow id="begin" sourceRef="start" targetRef="classes"/>
    <sequenceFlow id="apply" sourceRef="classes" targetRef="policy"/>
    <sequenceFlow id="prepare" sourceRef="policy" targetRef="details"/>
    <sequenceFlow id="summarize" sourceRef="details" targetRef="summary"/>
    <sequenceFlow id="retain" sourceRef="summary" targetRef="selection"/>
    <sequenceFlow id="decide" sourceRef="selection" targetRef="result"/>
    <sequenceFlow id="pick" sourceRef="result" targetRef="choose"/>
    <sequenceFlow id="none" sourceRef="choose" targetRef="empty">
      <conditionExpression xsi:type="bpmn:tFormalExpression">result.verdict = "empty"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="priority" sourceRef="choose" targetRef="urgent">
      <conditionExpression xsi:type="bpmn:tFormalExpression">result.verdict = "flagged"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="other" sourceRef="choose" targetRef="regular"/>
    <sequenceFlow id="fast" sourceRef="urgent" targetRef="join"/>
    <sequenceFlow id="normal" sourceRef="regular" targetRef="join"/>
    <sequenceFlow id="finish" sourceRef="join" targetRef="done"/>
  </process>
</definitions>
"""


def table(identity, columns, output, cases, *, results=None):
    """Keep rule identity independent of the output when several rules agree."""
    if results is None:
        results = {key: key for key in cases}
    lines = ['<definitions xmlns="https://www.omg.org/spec/DMN/20191111/MODEL/" namespace="urn:example:triage">',
             f'<decision id="{identity}"><decisionTable id="{identity}_table" hitPolicy="UNIQUE">']
    for name, kind in columns.items():
        lines.append(f'<input id="in_{name}" label="{name}"><inputExpression typeRef="{kind}"><text>{name}</text></inputExpression></input>')
    values = ",".join(f'"{name}"' for name in dict.fromkeys(results.values()))
    lines.append(f'<output id="out_{output}" name="{output}" typeRef="string">'
                 f'<outputValues><text>{values}</text></outputValues></output>')
    for code, cells in cases.items():
        lines.append(f'<rule id="{code}">')
        lines.extend(f'<inputEntry><text>{escape(cell)}</text></inputEntry>' for cell in cells)
        lines.append(f'<outputEntry><text>"{results[code]}"</text></outputEntry></rule>')
    lines.append('</decisionTable></decision></definitions>')
    return "\n".join(lines) + "\n"


def observed(key, flag):
    return dict(id=key, state="observed", flag=flag)


def boundary():
    # Compute independently of the checker. A multibyte ID separates scalar
    # length from the canonical UTF-8 byte limit. One more ASCII byte is invalid.
    row = observed("é", False)
    size = len(json.dumps([row], ensure_ascii=False, separators=(",", ":")).encode())
    row["id"] += "x" * (256 - size)
    return row


def scenarios():
    # Expected item classifications are explicit, independent of the DMN tables.
    many = [observed("z", True), observed("a", False), observed("b", True), observed("d", False)]
    pair = [observed("q", False), observed("p", False)]
    return {
        "empty": ([], [], "empty"),
        "false": ([observed("a", False)], ["clear"], "clear"),
        "missing": ([dict(id="b", state="observed")], ["missing"], "incomplete"),
        "unavailable": ([dict(id="c", state="unavailable")], ["deferred"], "unavailable"),
        "many": (many, ["alert", "clear", "alert", "clear"], "flagged"),
        "reverse": (many, ["alert", "clear", "alert", "clear"], "flagged",
                    dict(profile="reverse", note=OTHER_NOTE)),
        "reverse-one": ([observed("a", False)], ["clear"], "flagged", dict(profile="reverse")),
        "hold-clear": (pair, ["clear", "clear"], "incomplete", dict(hold="clear")),
        "signal-clear": (pair, ["clear", "clear"], "flagged", dict(signal="clear")),
        "mixed": ([observed("x", True), dict(id="y", state="unavailable"), dict(id="z", state="observed")],
                  ["alert", "deferred", "missing"], "unavailable"),
        "bytes": ([boundary()], ["clear"], "clear"),
    }


def example(rows, findings, verdict, overrides=None):
    body = dict(entries=rows, note=NOTE, profile="normal", hold="missing", signal="alert")
    body.update(overrides or {})
    route = ["start", "classes", "policy", "details", "summary", "selection", "result", "choose"]
    output = {}
    if verdict == "empty":
        route.append("empty")
    else:
        route += ["urgent" if verdict == "flagged" else "regular", "join", "done"]
        output = dict(verdict=verdict)
    rules = {f"classes[{i}]": name for i, name in enumerate(findings)}
    adjusted = []
    for i, name in enumerate(findings):
        prefix = body["profile"] if name in ("alert", "clear") else "keep"
        rules[f"policy[{i}]"] = prefix + "_" + name
        if prefix == "reverse":
            name = {"alert": "clear", "clear": "alert"}[name]
        adjusted.append(name)
    rules["result"] = verdict
    values = {"classes.items": [dict(finding=name) for name in findings],
              "policy.items": [dict(finding=name) for name in adjusted],
              "details.rows": [dict(finding=name, note=body["note"]) for name in adjusted],
              "summary.total": len(rows), "summary.held": adjusted.count(body["hold"]),
              "summary.unavailable": adjusted.count("deferred"), "summary.flagged": body["signal"] in adjusted,
              "summary.alerts": [dict(finding="alert") for name in adjusted if name == "alert"],
              "selection.identities": [dict(id=row["id"]) for row in rows if row["state"] == "observed"],
              "result.verdict": verdict}
    if verdict != "empty":
        values[route[-3] + ".label"] = verdict
    return dict(apiVersion=f"{FORMAT}/example/v1alpha2", kind="FlowExample", process="triage",
                input=ordered_input(body), events=[],
                expect=dict(route=route, rule=rules, values=values, calls=[], disclosures={},
                            end=route[-1], output=output))


def ordered_input(body):
    # PostgreSQL jsonb may reorder object keys. Row order is significant.
    return json.loads(json.dumps(body, sort_keys=True))


def author(root):
    process = dict(file="processes/triage.bpmn", callers=dict(machine=dict(roles=[CLIENT])))
    write(root / "flow.yaml", dict(apiVersion=f"{FORMAT}/project/v1alpha2", kind="FlowProject",
                                   project=dict(id="triage", version="1"),
                                   processes=dict(triage=process), connections=dict(intake=SOURCE),
                                   decisions=["decisions/classify.dmn", "decisions/apply_policy.dmn",
                                              "decisions/disposition.dmn"]))
    item = dict(id=dict(type="reference", basis="confirmed"),
                flag=dict(type="boolean", optional=True, basis="confirmed"),
                state=dict(type="code", codes=["observed", "unavailable"], basis="confirmed"))
    fields = dict(entries=dict(type="collection", items=item, identity="id", maximumItems=4,
                               maximumBytes=256, basis="confirmed"),
                  note=dict(type="string", maximumLength=10, basis="confirmed"),
                  profile=dict(type="code", codes=["normal", "reverse"], basis="confirmed"),
                  hold=dict(type="code", codes=["missing", "clear"], basis="confirmed"),
                  signal=dict(type="code", codes=["alert", "clear"], basis="confirmed"))
    write(root / CONTRACT, dict(apiVersion=f"{FORMAT}/provider/v1alpha2", kind="FlowProvider",
                                provider=SOURCE, version="1",
                                requests=dict(assess=dict(version="1", fields=fields))))
    (root / "processes").mkdir()
    (root / process["file"]).write_text(MODEL)
    tables = root / "decisions"
    tables.mkdir()
    (tables / "classify.dmn").write_text(table(
        "classify", dict(state="string", flag="boolean"), "finding",
        dict(deferred=('"unavailable"', "-"), missing=('"observed"', "null"),
             clear=('"observed"', "false"), alert=('"observed"', "true"))))
    (tables / "apply_policy.dmn").write_text(table(
        "apply_policy", dict(finding="string", profile="string"), "finding",
        dict(normal_clear=('"clear"', '"normal"'), normal_alert=('"alert"', '"normal"'),
             reverse_clear=('"clear"', '"reverse"'), reverse_alert=('"alert"', '"reverse"'),
             keep_missing=('"missing"', "-"), keep_deferred=('"deferred"', "-")),
        results=dict(normal_clear="clear", normal_alert="alert", reverse_clear="alert",
                     reverse_alert="clear", keep_missing="missing", keep_deferred="deferred")))
    (tables / "disposition.dmn").write_text(table(
        "disposition", dict(total="integer", unavailable="integer", held="integer", flagged="boolean"),
        "verdict", dict(empty=("0", "-", "-", "-"), unavailable=("> 0", "> 0", "-", "-"),
                        incomplete=("> 0", "0", "> 0", "-"), flagged=("> 0", "0", "0", "true"),
                        clear=("> 0", "0", "0", "false"))))
    for name, case in scenarios().items():
        write(root / f"examples/{name}.json", example(*case))


def flow(binaries, *args, error=None):
    run = subprocess.run([binaries / "flow", "--format", "json", *args], timeout=30,
                         capture_output=True, check=False)
    report = json.loads(run.stdout)
    codes = [item["code"] for item in report["diagnostics"]]
    assert run.returncode == int(error is not None) and report["ok"] == (error is None), (args[0], codes)
    if error:
        assert error in codes, (error, codes)
    return report


def check_examples(project, report):
    # Flow compares the complete expect.values inside the simulator, then
    # redacts those private observations from the public report.
    cases = scenarios()
    examples, simulation = report["examples"], report["simulation"]
    assert set(examples) == {f"examples/{name}.json" for name in cases}
    assert simulation["discovered"] == simulation["run"] == simulation["passed"] == len(cases)
    assert simulation["skipped"] == simulation["failed"] == simulation["liveCalls"] == 0
    assert simulation["coverage"]["untested"] == []
    assert all(note not in json.dumps(report) for note in (NOTE, OTHER_NOTE))
    for name, case in cases.items():
        file = f"examples/{name}.json"
        expected = example(*case)["expect"]
        authored = json.loads((project / file).read_text())["expect"]
        assert json.dumps(authored, sort_keys=True) == json.dumps(expected, sort_keys=True), name
        actual = examples[file]
        assert actual["values"] == {} and "next" not in actual, name
        for field in ("route", "rule", "end", "output", "calls", "disclosures"):
            assert json.dumps(actual[field], sort_keys=True) == json.dumps(expected[field], sort_keys=True), (name, field)


def package(root, binaries):
    project, output = root / "source", root / "package"
    author(project)
    check = flow(binaries, "check", project, "--deny-warnings")
    inspection = flow(binaries, "inspect", project)
    objects = inspection["objects"]
    assert "decision/classify" in objects["triage.classes"]["dependencies"]
    assert objects["decision/classify"]["usedBy"] == ["triage.classes"]
    assert "decision/apply_policy" in objects["triage.policy"]["dependencies"]
    assert objects["decision/apply_policy"]["usedBy"] == ["triage.policy"]
    first = flow(binaries, "test", project)
    second = flow(binaries, "test", project)
    assert first["examples"] == second["examples"]
    check_examples(project, first)
    checked = flow(binaries, "build", project, "--output", output)
    verified = flow(binaries, "verify", output, "--digest", checked["digest"])
    assert len({r["digest"] for r in (check, inspection, first, second, checked, verified)}) == 1
    work = inspection["plan"]["processes"]["triage"]["work"]
    assert work == dict(rows=24, predicates=20, tables=9, bytes=3459)
    print("Verified package", checked["digest"], "maximum work", work, flush=True)
    return checked["digest"], work


def install(root, binaries, db, digest, work):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
    settings = hosted.runtime(root, digest, address)
    settings["clients"][CLIENT] = dict(role=CLIENT, scopes={"flow:start": "start",
                                                          "flow:own": "read-own", "flow:result": "read-result"})
    write(root / "runtime.yaml", settings)
    roles = {"flow-operator": hosted.role(flow=["inspect"]), CLIENT: hosted.role(flow=["intake"])}
    write(root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                      kind="RStackService", roles=roles))
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR") if k in os.environ}
    contract = (root / "source" / CONTRACT).read_bytes()
    env.update(hosted.operator(documents=True), DATABASE=db["RSTACK_DEV_DATABASE_URL"],
               CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32),
               INTAKE_EXPORT=contract.decode())
    intake = dict(provider=SOURCE, contractRef="secret:env/INTAKE_EXPORT",
                  expectedDigest="sha256:" + hashlib.sha256(contract).hexdigest())
    config = dict(apiVersion=f"{FORMAT}/installation/v1alpha2", kind="FlowInstallation",
                  capabilityVersion=2, secretProviders=dict(environment={}), providers=dict(intake=intake),
                  hooks={}, workLimits=work)
    write(root / "installation.yaml", config)
    command = [binaries / "flow-host", "--posture", "development", "--runtime", root / "runtime.yaml",
               "--installation", root / "installation.yaml"]
    host = hosted.Host("http://" + address, command, env, None)
    capabilities = host.cli("capabilities")
    assert capabilities["processes"]["triage"] == dict(steps={}, maximumWork=work)
    assert capabilities["operations"] == [] and capabilities["eventTriggers"] == []
    host.cli("migrate")
    # Use the same verified package at every limit. Changing one allowance by
    # one must block planning, including after both arms of the split rejoin.
    for field in work:
        other = root / "insufficient.yaml"
        write(other, dict(config, workLimits={**work, field: work[field] - 1}))
        failed = subprocess.run([*command[:-1], other, "plan"], env=env, capture_output=True,
                                timeout=30, check=False)
        assert failed.returncode == 1 and not failed.stdout
        assert json.loads(failed.stderr)["code"] == "flow.deployment.incompatible", field
    plan = host.cli("plan")
    assert plan["packageDigest"] == digest and plan["operations"] == []
    assert plan["processes"] == capabilities["processes"]
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    print("Activated plan", plan["planDigest"], "after four over-budget refusals", flush=True)
    return host


def exercise(binaries, postgres):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    with tempfile.TemporaryDirectory(prefix="flow-controls-") as directory:
        root = Path(directory)
        digest, work = package(root, binaries)
        with database(root, postgres) as db:
            host = install(root, binaries, db, digest, work)
            exercise_host(host, db, root, binaries, digest)
            audit = (root / "audit.jsonl").read_text()
            assert audit and all(value not in audit for value in (NOTE, OTHER_NOTE))


def submit(host, name, body, *, expected=202, token="INTAKE"):
    headers = {"Authorization": "Bearer " + host.env[token], "Idempotency-Key": f"triage-{name}"}
    response = exchange(host.origin, "/v1/flows/triage/runs", headers, method="POST",
                        body=body, expected=(expected,))[1]
    assert all(value not in json.dumps(response) for value in (NOTE, OTHER_NOTE))
    if expected != 202:
        assert response["code"] == {403: "flow.access.denied", 409: "flow.request.conflict",
                                    422: "flow.request.invalid"}[expected]
        assert "receipt" not in response
    return response


def invalid_requests(host):
    first = observed("a", False)
    exact = boundary()
    invalid = {
        "null-list": None,
        "false-list": False,
        "second-type": [first, observed("b", 0)],
        "second-null": [first, observed("b", None)],
        "second-id": [first, observed("a", True)],
        "second-state": [first, dict(id="b", state="other")],
        "above-items": [observed(str(i), False) for i in range(5)],
        "above-bytes": [dict(exact, id=exact["id"] + "x")],
    }
    # The fifth row violates only the count bound. The extra ASCII byte
    # violates only the input byte bound, irrespective of JSON whitespace.
    assert len(json.dumps(invalid["above-items"], separators=(",", ":")).encode()) <= 256
    assert len(json.dumps(invalid["above-bytes"], separators=(",", ":"), ensure_ascii=False).encode()) == 257
    valid = example(*scenarios()["empty"])["input"]
    for name, entries in invalid.items():
        submit(host, name, dict(valid, entries=entries), expected=422)
    submit(host, "no-list", {k: v for k, v in valid.items() if k != "entries"}, expected=422)
    submit(host, "no-start-grant", valid, expected=403, token="OPERATOR")
    print("Refused malformed requests", len(invalid) + 1, "and one status-only caller", flush=True)


def complete(host, admission, expected):
    def poll():
        status = host.status(admission)
        assert status["state"] in ("accepted", "running", "completed")
        assert "output" not in status and all(value not in json.dumps(status) for value in (NOTE, OTHER_NOTE))
        return status if status["state"] == "completed" else None

    status = wait_for(poll, 45)
    assert status["run"] == admission["run"] and status["version"] == admission["version"]
    assert status["receipt"] and status["receipt"] != admission["receipt"]
    assert status["outcome"] == expected["end"] and status["reason"] is None
    assert host.output(status) == expected["output"]
    cli = host.cli("call", "--token-ref", "secret:env/OPERATOR", "status", admission["run"])
    assert cli == status
    return status


def check_ledger(connection, completed, digest):
    # No owner operation keys or business reservations, including for bad item 2.
    assert connection.execute("""
        SELECT (SELECT count(*) FROM registry_flow.flow_effects),
               (SELECT count(*) FROM registry_flow.flow_business_identities)
    """).fetchone() == (0, 0)
    actual = connection.execute("""
        SELECT r.run_id::text, r.admission_receipt::text, r.terminal_receipt::text, r.outcome, r.output,
               r.input, active.package_digest,
               (SELECT jsonb_agg(a.receipt ORDER BY a.invocation)
                  FROM registry_flow.flow_activity_receipts a WHERE a.run_id=r.run_id),
               (SELECT array_agg(i.action ORDER BY i.action)
                  FROM registry_flow.flow_audit_intents i WHERE i.run_id=r.run_id)
        FROM registry_flow.flow_runs r JOIN registry_flow.flow_activations active USING (activation_id)
    """).fetchall()
    assert len(actual) == len(completed)
    inputs = {}
    for run, admission, receipt, outcome, output, body, installed, turns, actions in actual:
        assert installed == digest
        assert (admission, receipt, outcome, output) == completed[run]
        assert turns == ["Finalize", {"Done": receipt}]
        assert actions == ["admitted", "completed"]
        inputs[run] = body
    return inputs


def replay_inputs(root, binaries, digest, persisted, keys):
    """Recompute local values and rule names from the exact admitted rows.

    The host stores the input, activation and terminal result. It deliberately
    omits intermediate local fields from receipts, history and status.
    """
    assert set(keys) == set(scenarios()) and len(set(keys.values())) == len(keys)
    with tempfile.TemporaryDirectory(prefix="readback-", dir=root) as folder:
        replay = Path(folder) / "source"
        shutil.copytree(root / "source", replay)
        for name, run in keys.items():
            path = replay / f"examples/{name}.json"
            fixture = json.loads(path.read_text())
            body = ordered_input(persisted[run])
            assert json.dumps(body) == json.dumps(fixture["input"]), name
            write(path, dict(fixture, input=body))
        report = flow(binaries, "test", replay)
        assert report["digest"] == digest
        check_examples(replay, report)
        return "sha256:" + hashlib.sha256(json.dumps(report["examples"], sort_keys=True).encode()).hexdigest()


def exercise_host(host, db, root, binaries, digest):
    completed, retries = {}, {}
    with psycopg.connect(db["RSTACK_DEV_DATABASE_URL"], sslmode="verify-full",
                         sslrootcert=db["RSTACK_DEV_DATABASE_CA"], autocommit=True,
                         options="-c default_transaction_read_only=on") as connection:
        assert connection.pgconn.ssl_in_use
        with hosted.serving(host.command, host.env, host.origin):
            invalid_requests(host)
            check_ledger(connection, {}, digest)
            for name, case in scenarios().items():
                scenario = example(*case)
                body, expected = scenario["input"], scenario["expect"]
                command = host.command + ["call", "--token-ref", "secret:env/INTAKE",
                                          "start", "triage", "--key", f"triage-{name}"]
                raw = subprocess.check_output(command, input=json.dumps(body).encode(), env=host.env, timeout=30)
                admission = json.loads(raw)
                assert submit(host, name, body) == admission
                status = complete(host, admission, expected)
                completed[admission["run"]] = (admission["receipt"], status["receipt"],
                                               expected["end"], expected["output"])
                retries[name] = (body, admission, status, expected)
            submit(host, "empty", retries["many"][0], expected=409)
            assert len(completed) == len(scenarios())
            original = {name: admission["run"] for name, (_, admission, _, _) in retries.items()}
            before = check_ledger(connection, completed, digest)
            evidence = replay_inputs(root, binaries, digest, before, original)
        with hosted.serving(host.command, host.env, host.origin):
            for name, (body, admission, status, expected) in retries.items():
                assert submit(host, name, body) == admission
                assert complete(host, admission, expected) == status
            after = check_ledger(connection, completed, digest)
            assert after == before
            assert replay_inputs(root, binaries, digest, after, original) == evidence
            # Same-key replays above recover durable receipts. A fresh key
            # exercises a full independent evaluation on the restarted worker.
            independent = {}
            for name, (body, admission, status, expected) in retries.items():
                fresh = submit(host, "fresh-" + name, body)
                result = complete(host, fresh, expected)
                assert fresh["run"] not in completed and result["receipt"] != status["receipt"]
                completed[fresh["run"]] = (fresh["receipt"], result["receipt"],
                                           expected["end"], expected["output"])
                independent[name] = fresh["run"]
            assert len(completed) == 2 * len(retries)
            final = check_ledger(connection, completed, digest)
            assert replay_inputs(root, binaries, digest, final, independent) == evidence
        pin = hashlib.sha256(json.dumps(completed, sort_keys=True).encode()).hexdigest()
        print("Replayed", len(retries), "original runs after restart and evaluated", len(retries),
              "fresh runs with the same results. One admission and terminal receipt per run, no owner keys.")
        print("Verified ledger receipt digest", "sha256:" + pin, flush=True)
        print("Recomputed ordered rows, rule IDs and projections from persisted inputs", evidence, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--flow-bin-dir", type=Path, default=os.getenv("FLOW_BIN_DIR", STACK / "target/debug"))
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.getenv("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    args = parser.parse_args()
    exercise(args.flow_bin_dir, args.postgres_bin_dir)

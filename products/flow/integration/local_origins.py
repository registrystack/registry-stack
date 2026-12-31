# SPDX-License-Identifier: Apache-2.0
"""Replay a stocktaking decision after the underlying BReg rows change.

Run with FLOW_BIN_DIR and FLOW_PG_BIN set to the installed commands. The
recipient receives just the requested label when matching stock is available.
"""
import argparse
import json
import os
import shutil
import socket
import tempfile
from itertools import pairwise
from pathlib import Path
from urllib.parse import parse_qs

import currency_runs as currency
import delivery_loss
import hosted
import register_runs as register
from licensing import report
from projects import PRODUCTS, read, response, write

EXAMPLES = PRODUCTS / "flow/examples"
SELECT = """
    <task id="select"><extensionElements><flow:prepare>
      <flow:input name="rows" from="batch.slots"/>
      <flow:input name="choice" from="start.label"/>
      <flow:project name="label" from="choice"/>
      <flow:filter name="matching" items="rows" field="label" equalsInput="choice">
        <flow:keep name="slot"/><flow:keep name="quantity"/>
      </flow:filter>
    </flow:prepare></extensionElements></task>
    <task id="unrelated"><extensionElements><flow:prepare>
      <flow:input name="rows" from="changes.proposals"/>
      <flow:count name="amount" items="rows" field="submission" value="2"/>
    </flow:prepare></extensionElements></task>
"""
CLASSIFY = """
    <task id="classes"><extensionElements>
      <flow:each items="select.matching" item="row" output="items" maxItems="4" maxBytes="32768">
        <flow:decision ref="availability"><flow:input name="units" from="row.quantity"/></flow:decision>
      </flow:each>
    </extensionElements></task>
"""
DECIDE = """
    <task id="total"><extensionElements><flow:prepare>
      <flow:input name="rows" from="classes.items"/>
      <flow:count name="amount" items="rows" field="route" value="occupied"/>
    </flow:prepare></extensionElements></task>
    <businessRuleTask id="decide"><extensionElements>
      <flow:decision ref="availability"><flow:input name="units" from="total.amount"/></flow:decision>
    </extensionElements></businessRuleTask>
    <exclusiveGateway id="dispatch" gatewayDirection="Diverging"/>
    <endEvent id="empty"><extensionElements>
      <flow:output name="availability" from="decide.route"/>
    </extensionElements></endEvent>
    <sequenceFlow id="enough" sourceRef="dispatch" targetRef="search">
      <conditionExpression xsi:type="bpmn:tFormalExpression">decide.route = "occupied"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="short" sourceRef="dispatch" targetRef="empty">
      <conditionExpression xsi:type="bpmn:tFormalExpression">decide.route = "empty"</conditionExpression>
    </sequenceFlow>
"""


def project(root, *, each=True):
    """Reuse the owner reads and add two counts with unrelated evidence."""
    target = root / "stocktaking"
    shutil.copytree(EXAMPLES / "stocktaking", target)
    manifest = read(target / "flow.yaml")
    manifest["decisions"] = ["decisions/availability.dmn"]
    write(target / "flow.yaml", manifest)
    table = (EXAMPLES / "classify/decisions/inspection_class.dmn").read_text()
    table = table.replace("inspection_class", "availability").replace("finding", "units")
    table = table.replace('typeRef="string"><text>units', 'typeRef="integer"><text>units')
    table = table.replace('"clear"', "0").replace('"blocked"', "&gt; 0")
    table = table.replace("allow", "empty").replace("hold", "occupied")
    (target / "decisions").mkdir()
    (target / manifest["decisions"][0]).write_text(table)
    path = target / "processes/count.bpmn"
    process = path.read_text().replace("<definitions ", """<definitions
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    expressionLanguage="urn:registry:flow:condition:1" """)
    process = process.replace('from="start.label"', 'from="select.label"')
    process = process.replace('<flow:output name="current"', '''<flow:output name="availability" from="decide.route"/>
        <flow:output name="current"''')
    process = process[:process.index('    <sequenceFlow id="s5"')]
    process += SELECT + (CLASSIFY if each else "")
    if each:
        process += DECIDE
    else:
        process += DECIDE.replace("classes.items", "select.matching").replace(
            'field="route" value="occupied"', 'field="quantity" value="1"')
    sequence = ["checkpoint", "request", "retained", "changes", "select", "unrelated"]
    if each:
        sequence.append("classes")
    sequence += ["total", "decide", "dispatch"]
    for i, (start, end) in enumerate(pairwise(sequence), 5):
        process += f'    <sequenceFlow id="s{i}" sourceRef="{start}" targetRef="{end}"/>\n'
    path.write_text(process + """    <sequenceFlow id="finish" sourceRef="search" targetRef="counted"/>
  </process>
</definitions>
""")
    example = target / "examples/count.json"
    case = read(example)
    case["input"]["label"] = "East"
    rows = response(case, "batch")["slots"]
    for step in ("batch", "path", "checkpoint"):
        response(case, step)["slots"][1].update(label="East", version=2)
    response(case, "search")["slots"] = rows
    expect = case["expect"]
    case["events"].append(case["events"].pop(5))
    call = expect["calls"].pop(5)
    assert call["step"] == "search"
    call["values"]["label"] = "East"
    expect["calls"].append(call)
    expect["output"]["availability"] = "occupied"
    expect["values"] = {"select.label": "East", "total.amount": 1, "unrelated.amount": 1,
                        "select.matching": [{k: row[k] for k in ("slot", "quantity")} for row in rows],
                        "decide.route": "occupied"}
    expect["rule"] = {"decide": "rule_1"}
    if each:
        expect["values"]["classes.items"] = [dict(route="occupied"), dict(route="empty")]
        expect["rule"].update({"classes[0]": "rule_1", "classes[1]": "rule_0"})
    write(example, case)
    return target


def verify_selection(inspection, source, flow):
    objects = inspection["objects"]
    for step, port, origin in (
            ("select", "rows", "batch.slots"), ("select", "choice", "start.label"),
            ("classes", "$items", "select.matching"), ("total", "rows", "classes.items"),
            ("unrelated", "rows", "changes.proposals"), ("decide", "units", "total.amount"),
            ("search", "label", "select.label")):
        assert objects["count." + step]["inputs"][port] == {"from": origin}
    assert "decision/availability" in objects["count.classes"]["dependencies"]
    checked = report(flow, "test", source)
    assert checked["digest"] == inspection["digest"] and checked["examples"] == inspection["examples"]
    counts = checked["simulation"]
    assert [counts[k] for k in ("discovered", "run", "passed", "failed", "skipped", "liveCalls")] == [1, 1, 1, 0, 0, 0]
    file = "examples/count.json"
    example = inspection["examples"][file]
    assert example["disclosures"]["search"] == dict(operation="register.read", recipient="inventory",
                                                     purpose="stocktaking", fields=["label"],
                                                     settings=dict(projection="search"), verifiedInitiator=False)
    # The CLI checks the private values against the example before redacting its report.
    expect = read(source / file)["expect"]
    assert expect["values"]["total.amount"] == expect["values"]["unrelated.amount"] == 1
    assert expect["calls"][-1]["values"] == dict(label="East")
    return checked


ROUTES = {
    ("GET", "/v1/registry"): "metadata",
    ("GET", "/v1/records/slots/[0-9a-f-]+"): "now",
    ("GET", "/v1/records/slots/[0-9a-f-]+/revisions/1"): "prior",
    ("POST", "/v1/records/slots:get"): "batch",
    ("GET", "/v1/records/aisles/[0-9a-f-]+/members"): "path",
    ("GET", "/v1/records/slots:snapshot"): "checkpoint",
    ("GET", "/v1/proposals/[0-9a-f-]+"): "request",
    ("GET", "/v1/proposals/[0-9a-f-]+/submissions/1"): "retained",
    ("GET", "/v1/proposals"): "changes",
    ("GET", "/v1/records/slots"): "search",
}


class Witness(delivery_loss.Evidence):
    """Observe the original order and recipient with no dropped or altered replies."""
    def __init__(self):
        from threading import Event

        super().__init__()
        self.batches = []
        self.proposals = []
        self.queries = []
        self.observed = Event()
        self.release = Event()

    def drop_reply(self, tag, status, path, request, reply):
        if tag in ("batch", "search", "changes"):
            args = parse_qs(path.query)
            assert status == 200
            assert args["accessProfile"] == ["inventory_search" if tag == "changes" else "inventory_read"]
            items = json.loads(reply)["items"]
            if tag == "batch":
                ordered = []
                for item in items:
                    row = item["record"]["data"]
                    assert row["recordId"] == item["id"]
                    data = row["domainData"]
                    ordered.append((item["id"], row["revisionId"], data["label"], data["quantity"]))
                self.batches.append(ordered)
            elif tag == "changes":
                self.proposals.extend(row["submissionVersion"] for row in items)
                # The earlier batch has durable receipts now. The clerk updates
                # its first row before selection, while this page is in flight.
                if len(self.proposals) == 2:
                    self.observed.set()
                    assert self.release.wait(20)
            else:
                assert args["$filter"] == ["label eq 'East'"]
                self.queries.extend(row["recordId"] for row in items)
        return False

    def reads(self):
        return [name for name, *_ in self.events if name != "metadata"]


def relabel(service, record, version, label):
    path = "/v1/records/slots/" + record + "?accessProfile=inventory_clerk"
    _, row, headers = service.request("breg", path, "clerk")
    assert row["data"]["revisionId"] == str(version) and row["data"]["domainData"]["label"] != label
    patch = json.dumps([dict(op="replace", path="/data/label", value=label)]).encode()
    service.request("breg", path, "clerk", method="PATCH", key="label-" + label, body=patch,
                    headers={"If-Match": headers["ETag"], "Content-Type": "application/json-patch+json"})
    after = service.request("breg", path.replace("inventory_clerk", "inventory_inspect"), "inspector")[1]["data"]
    assert after["revisionId"] == str(version + 1) and after["domainData"]["label"] == label


def drive(host, service, witness, order):
    first, other = order["first"], order["other"]
    expected = dict(current="East", former="West", latest=False, availability="occupied")
    complete = ["now", "prior", "batch", "path", "path", "checkpoint", "checkpoint",
                "request", "retained", "changes", "changes"]
    with hosted.serving(host.command, host.env, host.origin):
        try:
            admission = register._inventory_order(hosted, host, order, process="count")
            assert witness.observed.wait(80)
            assert witness.batches == [[(first, "2", "East", 1), (other, "2", "East", 0)]]
            assert sorted(witness.proposals) == [1, 2]
            assert witness.reads() == complete
            relabel(service, first, 2, "West")
        finally:
            witness.release.set()
        terminal = host.completed(admission, "counted", None)
        assert host.output(terminal) == expected
        assert witness.reads() == complete + ["search"]
        assert witness.queries == [other]
        print("Original ordered pair [1,0], stock and proposal counts 1, revision 2 to 3",
              "one inventory search after the change, occupied", flush=True)

    with hosted.serving(host.command, host.env, host.origin):
        assert register._inventory_order(hosted, host, order, process="count") == admission
        restored = host.completed(admission, "counted", None)
        assert restored["receipt"] == terminal["receipt"] and host.output(restored) == expected
        assert witness.reads() == complete + ["search"]
        print("Restart replay preserved admission, receipt, output and one recipient call", flush=True)
        headers = {"Authorization": "Bearer " + host.env["INTAKE"], "Idempotency-Key": "recount-" + order["proposal"]}
        fresh = hosted.exchange(host.origin, "/v1/flows/count/runs", headers,
                                method="POST", body=order, expected=(202,))[1]
        assert fresh["run"] != admission["run"]
        changed = host.completed(fresh, "empty", None)
        assert host.output(changed) == dict(availability="empty")
        assert witness.batches[-1] == [(first, "3", "West", 1), (other, "2", "East", 0)]
        assert sorted(witness.proposals[2:]) == [1, 2]
        assert witness.reads() == complete + ["search"] + complete and witness.queries == [other]
        print("Fresh admission selected [0], stock 0 and proposal count 1, empty, no inventory search", flush=True)


def exercise(root, binaries, postgres):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = "127.0.0.1:" + str(sock.getsockname()[1])
    origin = "http://" + address
    source = project(root)
    flow = binaries / "flow"
    inspection = report(flow, "inspect", source)
    verify_selection(inspection, source, flow)
    build = report(flow, "build", source, "--output", root / "package")
    assert build["digest"] == inspection["digest"]
    report(flow, "verify", root / "package", "--digest", build["digest"])
    print("Approved package", build["digest"], flush=True)
    with hosted.launch("stocktaking", binaries, postgres, hook_origin=origin) as service:
        env = currency.environment()
        env.update(hosted.operator(documents=True), DATABASE=service.env["RSTACK_DEV_DATABASE_URL"],
                   CA=Path(service.env["RSTACK_DEV_DATABASE_CA"]).read_text())
        config, roles = register._inventory_installation(source, service, env, hosted)
        for binding in config["providers"]["register"]["operations"].values():
            binding["attemptTimeoutMilliseconds"] = 30000
        settings = hosted.runtime(root, build["digest"], address)
        settings["maximumDelaySeconds"] = 120
        settings["clients"]["counter-intake"] = dict(
            role="counter-intake", scopes={"flow:start": "start", "flow:own": "read-own",
                                           "flow:result": "read-result"})
        write(root / "runtime.yaml", settings)
        write(root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                         kind="RStackService", roles=roles))
        body = register._stocktake(service)
        relabel(service, body["other"], 1, "East")
        body["label"] = "East"
        witness = Witness()
        with delivery_loss.transport(service.origins["breg"], ROUTES, witness) as endpoint:
            config["providers"]["register"]["endpoint"] = endpoint
            write(root / "installation.yaml", config)
            command = [binaries / "flow-host", "--posture", "development", "--runtime", root / "runtime.yaml",
                       "--installation", root / "installation.yaml"]
            host = hosted.Host(origin, command, env, None)
            work = inspection["plan"]["processes"]["count"]["work"]
            assert config["workLimits"]["tables"] == 4 and work["tables"] == 5
            currency.require_refusal(host, root, config, "four-table-budget", "capabilities")
            config["workLimits"]["tables"] = work["tables"]
            write(root / "installation.yaml", config)
            steps = host.cli("capabilities")["processes"]["count"]["steps"]
            assert steps["search"]["destination"] == "breg.inventory"
            assert steps["search"]["profile"] == "inventory_read"
            assert steps["search"]["inputBindings"]["label"]["from"] == "select.label"
            host.cli("migrate")
            plan = host.cli("plan")
            host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
            print("Approved installation", plan["planDigest"], flush=True)
            drive(host, service, witness, body)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without Python optimization to keep assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=os.environ.get("FLOW_BIN_DIR", PRODUCTS.parent / "target/debug"))
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="local-origin-") as directory:
        exercise(Path(directory), args.bin_dir.resolve(), args.postgres_bin_dir.resolve())
    print("Flow, BReg and TLS database teardown passed")

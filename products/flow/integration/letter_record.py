# SPDX-License-Identifier: Apache-2.0
"""A French inspection letter from a signed licensing filing, with no decision or delivery grant."""

import argparse
from contextlib import ExitStack
from copy import deepcopy
from datetime import datetime, timezone
from functools import partial
import json
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import urlsplit

import psycopg

import delivery_runs as delivery
import hosted
import issuance_runs
import licensing
import projects
import register_runs as register
import upgrade
from delivery import check_pdf, digest, reject_leaks
from projects import PRODUCTS, TEXT, closed, read, write
from receiver import wait_for

LIMIT = 2
FILING_TIME = "data.values.first-submitted-at"
WORKER = "licensing-worker"
REGISTER = "breg.licensing"
HISTORY = "breg.inspections"
PRESS = "render.licensing"
CONNECTIONS = dict(register=REGISTER, history=HISTORY, press=PRESS)
FIELDS = dict(name="holder", residence="residenceId", agent="agentId", issuedAt="firstSubmittedAt")
ITEMS = delivery.confirmed(dict(inspection=delivery.REF,
                                version=dict(type="integer", minimum=1, maximum=9007199254740991),
                                finding=dict(type="string", maximumLength=64)))
INSPECTIONS = dict(type="collection", maximumItems=LIMIT, maximumBytes=32768, identity="inspection",
                   items=ITEMS, basis="confirmed")


def register_project(root, origin, *, capture=False):
    """Keep clerk filing, event and inspection roles. Flow can only read these Records."""
    starter = PRODUCTS / "breg/examples/minimal"
    service = dict(read(starter / "service.yaml"), roles={})
    dev = dict(read(starter / "dev.yaml"), people={})
    register.licensing(root, origin, service, dev, "sha256:" + "0" * 64, trigger="letter")
    endpoint = "events" if capture else "hooks"
    dev["externalBreg"]["hooks"]["submissions"]["path"] = "/v1/triggers/letter/" + endpoint
    model = read(root / "breg/registry.yaml")
    profiles, actions = model["accessProfiles"], model["actions"]
    del actions["renew_licence"], model["reviewAuthorities"], profiles["licensing_write"]
    del dev["bindings"], dev["people"]["write-worker"], service["roles"]["licensing_write"]
    record = model["recordTypes"]
    record["licence"]["hooks"][0]["projection"] = ["first-submitted-at"]
    create = actions["create_licence"]
    clerk = profiles["licensing_clerk"]["permissions"]
    clerk["actions"][0]["targets"].append(dict(recordType="address", rowBoundaries="unrestricted"))

    def text(key):
        return register._field(key, "string", minimumLength=1, maximumLength=64)

    def address(key):
        return register._field(key, "reference", api=key + "Id", target="address")

    for field in (text("holder"), address("residence"), address("agent")):
        record["licence"]["fields"].append(field)
        create["inputs"].append(field)
        create["plan"]["effects"][0]["set"][field["id"]] = dict(fromInput=field["id"])
    immutable = dict(primaryDataset="licensing", mutationMode="create-only", classification="restricted")
    record["address"] = dict(immutable, route="addresses", fields=[text("street")])
    licence = register._field("licence", "reference", api="licenceId", target="licence")
    record["inspection"] = dict(immutable, route="inspections", fields=[licence, text("finding")],
                                indexes=[dict(id="by-licence", fields=["licence"])])
    clerk["records"] = [dict(register._read(kind, ["create", "get"], fields), writableFields=fields)
                        for kind, fields in [("address", ["street"]), ("inspection", ["licence", "finding"])]]
    clerk["records"].append(dict(recordType="licence", operations=["reference"], rowBoundaries="unrestricted"))
    fields = ["holder", "residence", "agent", "first-submitted-at"]
    profiles["licensing_inspector"]["permissions"]["records"][0]["readableFields"].extend(fields)
    profiles["licensing_read"]["permissions"]["records"] = [
        dict(register._read("licence", ["revisions"], fields), revisionAccess=True),
        register._read("address", ["get"], ["street"]),
        dict(register._read("inspection", ["list"], ["licence", "finding"]), filterableFields=["licence"])]
    write(root / "breg/registry.yaml", model)
    journeys = read(starter / "dev-journeys.yaml")
    journeys["journeys"] = [dict(id="empty", steps=[dict(
        id="read", product="breg", **{"as": "inspector"}, method="GET",
        path="/v1/records/licences?accessProfile=licensing_inspector", expect={"status": 200})])]
    write(root / "dev-journeys.yaml", journeys)
    return service, dev


def owners(root, bin_dir, origin, *, historical=True, capture=False):
    source = root / "service"
    source.mkdir(mode=0o700)
    service, dev = register_project(source, origin, capture=capture)
    projects.render(source, bin_dir)
    starter = PRODUCTS / "document-generation/examples/starter"
    service["products"]["documentGeneration"] = dict(path="document-generation")
    service["roles"]["reader"] = read(starter / "service.yaml")["roles"]["reader"]
    plan = read(starter / "dev.yaml")
    dev["audiences"].update(plan["audiences"])
    dev["people"]["document-generation-reader"] = plan["people"]["reader"]
    write(source / "dev.yaml", dev)
    write(source / "service.yaml", service)
    render = source / "document-generation"
    model = read(render / "document-generation.yaml")
    labels = read(render / "labels/en.yaml")
    labels["labels"]["title"] = "Avis de visite"
    write(render / "labels/fr.yaml", labels)
    (render / "labels/en.yaml").rename(root / "unused-labels.yaml")
    model["documentTypes"] = [dict(id="letter", version=3, labels=["fr"],
                                   entryFile="templates/letter.typ", schemaFile="schemas/letter.schema.json")]
    items = closed(inspection=TEXT, version=dict(type="integer", minimum=1), finding=TEXT)
    schema = closed(name=TEXT, address=TEXT, inspections=dict(type="array", minItems=0, maxItems=LIMIT, items=items))
    clock = "Dépôt #payload.issuedAt"
    if historical:
        schema["properties"]["filedAt"] = dict(type="string", minLength=1, maxLength=40)
        schema["required"].append("filedAt")
        clock = "Dépôt #d.filedAt\n\nÉmission #payload.issuedAt"
    write(render / "schemas/letter.schema.json", schema)
    (render / "templates/letter.typ").write_text(
        '#let payload = json(bytes(sys.inputs.data))\n#let d = payload.data\n'
        '#set text(font: "Libertinus Serif")\n= #payload.labels.fr.title\n\n'
        f'#d.name\n\n#d.address\n\n{clock}\n\n'
        '#if d.inspections.len() == 0 [Aucune visite]\n'
        '#for entry in d.inspections [Visite #entry.finding #linebreak()]\n')
    write(render / "document-generation.yaml", model)
    return source


def mapping(*, historical=True):
    spec = read(PRODUCTS / "flow/mappings/renewal-business/breg.json")
    fields = spec["events"]["renewal_filed"]["fields"]
    if historical:
        fields["filedAt"] = dict(type="string", maximumLength=40, basis="confirmed")
    else:
        fields["issuedAt"] = dict(type="instant", basis="confirmed")
    filing, address = spec["operations"]["read"]
    spec["operations"] = dict(read=[filing, address])
    filing.pop("proposed")
    filing.update(outputs=FIELDS, requiredOutputs=["issuedAt"])
    status = dict(type="code", codes=["filed"], basis="confirmed")
    filing["contract"].update(settings=dict(projection="filing"), outputs=dict(status=status))
    address.update(recordType="address", outputs=dict(address="street"))
    address["contract"].update(purpose="letter-address", settings=dict(projection="residence"),
                               inputs=dict(address=delivery.REF), origins=dict(address=source("filing", "residence")))
    return spec


def source(projection, field, provider=REGISTER):
    return dict(group=projection, field=field, provider=provider, operation="read",
                settings=dict(projection=projection))


def check_effects(effects, record, home, agent, stamp, expected, printed):
    assert set(effects) == {"intake", "address", "visits", "print_letter"}
    assert all(phase == "confirmed" for phase, _, _ in effects.values())
    _, intake, filing = effects["intake"]
    assert filing["historical"] and (filing["recordId"], filing["revision"]) == (record, 2)
    assert datetime.fromisoformat(intake["issuedAt"]) == datetime.fromisoformat(stamp)
    assert intake == dict(status="filed", name=expected["name"], residence=home, agent=agent,
                          issuedAt=intake["issuedAt"])
    _, address, proof = effects["address"]
    assert home != agent and proof["recordId"] == home and proof["revision"] == 1
    assert address == dict(address=expected["address"], status="current")
    rows = expected["inspections"]
    _, output, visits = effects["visits"]
    assert output == dict(status="loaded", inspections=rows)
    assert visits["members"] == [dict(recordId=row["inspection"], revision=row["version"]) for row in rows]
    assert visits["pages"] == max(1, len(rows))
    assert effects["print_letter"][1]["digest"] == printed


def check_excess(effects):
    assert set(effects) == {"intake", "address", "visits"}
    assert effects["intake"][0] == effects["address"][0] == "confirmed"
    phase, output, evidence = effects["visits"]
    assert phase != "confirmed" and output is None and evidence is None


def project(root, owner, binaries, *, historical=True):
    """Export the two single-row reads natively and bind the list to its own provider."""
    flow, path = binaries / "flow", root / "authored"
    contracts = path / "contracts/providers"
    contracts.mkdir(parents=True)
    spec = mapping(historical=historical)
    write(root / "selection.json", spec)
    report = licensing.report(binaries / "bregctl", "explain", "model", owner / "breg")
    write(root / "model.json", report)
    export = contracts / (REGISTER + ".json")
    licensing.report(flow, "export", root / "selection.json", "--owner-report", root / "model.json",
                     "--output", export)
    filing, address = read(export)["operations"]["read"]
    visits = dict(activity="read-record", recipient="licensing", purpose="inspections",
                  settings=dict(projection="visits"), inputs=dict(licence=delivery.REF),
                  outputs=dict(status=dict(type="code", codes=["loaded"], basis="confirmed"),
                               inspections=INSPECTIONS),
                  origins=dict(licence=filing["origins"]["recordId"]), recovery=filing["recovery"])
    write(contracts / (HISTORY + ".json"), delivery.provider(HISTORY, operations=dict(read=[visits])))
    compose = read(PRODUCTS / "flow/examples/issuance/contracts/providers/render.licensing.json")[
        "operations"]["compose"][0]
    timestamp = dict(filing["origins"]["revision"], field="issuedAt")
    compose.update(settings=delivery.LETTER, purpose="inspection-letter",
                   inputs=dict(name=filing["outputs"]["name"], address=address["outputs"]["address"],
                               issuedAt=filing["outputs"]["issuedAt"], inspections=INSPECTIONS),
                   origins=dict(name=source("filing", "name"), address=source("residence", "address"),
                                issuedAt=timestamp, inspections=source("visits", "inspections", HISTORY)))
    inputs = dict(name="intake.name", address="address.address", issuedAt="start.issuedAt",
                  inspections="visits.inspections")
    if historical:
        compose["inputs"]["filedAt"] = spec["events"]["renewal_filed"]["fields"]["filedAt"]
        compose["origins"].update(filedAt=dict(timestamp, field="filedAt"), issuedAt=source("filing", "issuedAt"))
        inputs.update(filedAt="start.filedAt", issuedAt="intake.issuedAt")
    write(contracts / (PRESS + ".json"), delivery.provider(PRESS, operations=dict(compose=[compose])))

    journey = delivery.Journey("letter")
    journey.nodes[0] = ('<startEvent id="start"><extensionElements>'
                        '<flow:event ref="register.renewal_filed" version="1"/></extensionElements>'
                        '<messageEventDefinition messageRef="submission"/></startEvent>')
    journey.call("intake", "register", "read", filing)
    journey.call("address", "register", "read", address, dict(address="intake.residence"))
    journey.call("visits", "history", "read", visits, dict(licence="start.recordId"))
    journey.call("print_letter", "press", "compose", compose, inputs)
    journey.end("completed", digest="print_letter.digest")
    body = "\n".join(journey.nodes + journey.edges)
    model = f"""<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:letter"
    expressionLanguage="urn:registry:flow:condition:1">
  <message id="submission" name="Filing"/>
  <process id="letter" isExecutable="true">
{body}
  </process>
</definitions>
"""
    bpmn = path / "processes/letter.bpmn"
    bpmn.parent.mkdir()
    bpmn.write_text(model)
    process = dict(file="processes/letter.bpmn", asService=dict(role=WORKER, products=list(CONNECTIONS)))
    write(path / "flow.yaml", dict(apiVersion="id.registrystack.org/formats/flow/project/v1alpha1",
                                   kind="FlowProject", capabilityVersion=2,
                                   project=dict(id="letter", version="1"), processes=dict(letter=process),
                                   connections=CONNECTIONS))
    licensing.report(flow, "check", path)
    # Swapping either a same-type subject or a same-type timestamp must break its origin pin.
    changes = [("foreign-address", "intake.residence", "intake.agent", "address.address")]
    if not historical:
        changes.append(("record-clock", "start.issuedAt", "intake.issuedAt", "print_letter.issuedAt"))
    for label, good, other, field in changes:
        assert model.count(good) == 1
        bpmn.write_text(model.replace(good, other))
        negative = subprocess.run([flow, "check", path, "--format", "json"], capture_output=True,
                                  timeout=60, check=False)
        bpmn.write_text(model)
        assert negative.returncode == 1
        assert any(d["code"] == "flow.mapping.origin" and d["field"] == field
                   for d in json.loads(negative.stdout)["diagnostics"])
        print("Rejected", label, "flow.mapping.origin", flush=True)
    return path


def installation(service, path, env, *, historical=True):
    trigger, hook = licensing.hook_binding("letter", service)
    hook["projection"]["filedAt" if historical else "issuedAt"] = FILING_TIME
    env["EVENT_KEY"] = (service.source / "fixture/submissions-key").read_text()
    dev = read(service.source / "dev.yaml")
    roles = {"flow-operator": hosted.role(flow=["inspect"]),
             WORKER: hosted.role(breg=["licensing_read"], **{"document-generation": ["render"]})}
    providers = {}

    def add(alias, product, profile, actor, operation, variants):
        token, ref = alias.upper() + "_TOKEN", alias.upper() + "_EXPORT"
        raw = (path / "contracts/providers" / (CONNECTIONS[alias] + ".json")).read_bytes()
        env[ref] = raw.decode()
        env[token] = service.token(actor)["Authorization"].split(" ", 1)[1]
        grant = dict(hosted.grant(profile, WORKER, token), variants=variants, attemptTimeoutMilliseconds=60000)
        providers[alias] = dict(provider=CONNECTIONS[alias], contractRef="secret:env/" + ref,
                                expectedDigest=digest(raw), endpoint=service.origins[product],
                                audience=dev["audiences"][product], operations={operation: grant})

    meta = service.request("breg", "/v1/registry?accessProfile=licensing_read", "read-worker")[1]
    assert meta["id"] == "licensing"
    owner = dict(source="licensing", registryRevision=meta["revision"])
    intake = dict(recordType="licence", route="licences", dataset="licensing", status="filed",
                  recordId="recordId", revision="revision", historical=True, fields=FIELDS)
    address = dict(recordType="address", route="addresses", dataset="licensing", status="current",
                   recordId="address", fields=dict(address="street"))
    records = [dict(settings=dict(projection=name), register=dict(owner, read=binding))
               for name, binding in (("filing", intake), ("residence", address))]
    add("register", "breg", "licensing_read", "read-worker", "read", records)
    inspections = dict(recordType="inspection", route="inspections", dataset="licensing", status="loaded",
                       output="inspections", identity="inspection", version="version", fields=dict(finding="finding"),
                       maximumBytes=32768, maximumItems=LIMIT, pageSize=1, maximumPages=LIMIT,
                       request=dict(type="query", snapshot=False, equals=dict(licenceId="licence")))
    add("history", "breg", "licensing_read", "read-worker", "read",
        [dict(settings=dict(projection="visits"), register=dict(owner, collection=inspections))])
    bundle = service.request("document-generation", "/v1/document-types", "document-generation-reader")[1]["bundleHash"]
    render = dict(type="render", packageDigest="sha256:" + bundle,
                  data=dict(name="name", address="address", inspections="inspections"))
    if historical:
        render["data"]["filedAt"] = "filedAt"
    add("press", "document-generation", "render", "document-generation-reader", "compose", [dict(settings=delivery.LETTER, delivery=render)])
    config = dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha1",
                  kind="FlowInstallation", capabilityVersion=2, secretProviders=dict(environment={}),
                  workLimits=delivery.WORK_LIMITS, providers=providers, hooks={trigger: hook})
    return config, roles, hook


def activate(root, host, config, package):
    write(root / "installation.yaml", config)
    host.cli("capabilities")
    host.cli("migrate")
    plan = host.cli("plan")
    assert plan["packageDigest"] == package
    assert plan["operations"] == ["history.read", "press.compose", "register.read"]
    steps = plan["processes"]["letter"]["steps"]
    assert {key: step["activity"] for key, step in steps.items()} == dict(
        intake="read-record", address="read-record", visits="read-record", print_letter="render-document")
    wrong = deepcopy(config)
    variants = wrong["providers"]["register"]["operations"]["read"]["variants"]
    fields = variants[0]["register"]["read"]["fields"]
    fields["residence"], fields["agent"] = fields["agent"], fields["residence"]
    write(root / "swapped.yaml", wrong)
    refused = subprocess.run([*host.command[:-1], root / "swapped.yaml", "plan"], env=host.env,
                             capture_output=True, timeout=90, check=False)
    assert refused.returncode > 0 and not refused.stdout
    assert json.loads(refused.stderr) == {"code": "flow.deployment.incompatible"}
    print("Rejected exchanged-address-fields flow.deployment.incompatible", flush=True)
    host.cli("apply", "--operator", "supervisor", "--approved-plan", plan["planDigest"])
    print("Activated letter", package, plan["planDigest"], flush=True)
    print("Operations", json.dumps(plan["operations"]), flush=True)


def add(service, route, key, **values):
    path = "/v1/records/" + route + "?accessProfile=licensing_clerk"
    row = service.request("breg", path, "clerk", method="POST", key=key,
                          body=dict(data=values), expected=(201,))[1]["data"]
    assert row["domainData"] == values and row["revisionId"] == "1"
    return row["recordId"]


def submit(service, index, count, home, agent):
    """The clerk alone adds test rows, then files with BReg's own guarded Action."""
    key = f"inspection-{index}"

    def post(path, body, nonce=None):
        return service.request("breg", "/v1/actions/" + path, "clerk", method="POST", key=nonce, body=body)[1]

    name = ["Lou Brown", "Morgan Bell", "Alex Mason"][index]
    intake = dict(registrationNumber=key, category="retail", currentExpiry=register.CURRENT,
                  holder=name, residenceId=home, agentId=agent)
    record = post("create_licence", dict(input=intake), "start-" + key)["results"]["licence"]["recordId"]
    rows = []
    for number in range(count):
        finding = f"Lot-{index}-{number}"
        identifier = add(service, "inspections", finding, licenceId=record, finding=finding)
        rows.append(dict(inspection=identifier, version=1, finding=finding))
    rows.sort(key=lambda row: row["inspection"])
    target = dict(licenceId=record)
    conditions = post("file_renewal/target-conditions", dict(input=target))
    request = dict(input=dict(target, proposedExpiry="2028-01-31"), preconditions=conditions["preconditions"])
    receipt = post("file_renewal", request, "file-" + key)
    assert receipt == post("file_renewal", dict(lookupReceipt=request), "file-" + key)
    assert receipt["results"]["licence"]["revision"] == 2
    readback = register.inspect_licence(service, record)
    assert readback["revisionId"] == "2"
    assert all(readback["domainData"][field] == value for field, value in intake.items())
    street = service.request("breg", "/v1/records/addresses/" + home + "?accessProfile=licensing_clerk",
                             "clerk")[1]["data"]["domainData"]["street"]
    return record, readback["domainData"]["firstSubmittedAt"], dict(name=name, address=street, inspections=rows)


def register_observer(service):
    state = Path(service.env["RSTACK_DEV_STATE_DIR"]) / service.run
    url = urlsplit((state / "breg-runtime-url").read_text())
    assert url.hostname == "127.0.0.1" and service.run in url.path
    return psycopg.connect(service.env["RSTACK_DEV_DATABASE_URL"], dbname=url.path[1:],
                           sslmode="verify-full", sslrootcert=service.env["RSTACK_DEV_DATABASE_CA"],
                           options="-c default_transaction_read_only=on")


def event(service, hook, index, record, stamp):
    """Read the exact committed event in the disposable register. The host checks the signed delivery."""
    with register_observer(service) as db:
        assert db.pgconn.ssl_in_use
        rows = db.execute(
            "SELECT event_id, record_reference, record_revision, payload, state "
            "FROM registry_internal.registry_outbox JOIN registry_internal.registry_webhook_delivery_state "
            "USING (event_id) WHERE event_type = %s ORDER BY created_at", (hook["eventType"],)).fetchall()
    assert len(rows) == index + 1
    identifier, ref, revision, payload, state = rows[index]
    assert revision == 2
    if hasattr(service, "events"):
        captured = wait_for(lambda: next((body for _, body, _ in service.events
                                         if json.loads(body)["id"] == str(identifier)), None), 90)
        assert payload is None or bytes(payload) == captured
        payload = captured
    if payload is None:
        # A successful direct delivery can erase the disposable outbox payload first.
        # Require the owner acknowledgement, the independent read and the host's protected producer.
        assert state == "delivered"
        timestamp = stamp
    else:
        signed = json.loads(payload)
        assert signed["id"] == str(identifier) and signed["source"] == hook["source"]
        assert signed["subject"]["recordReference"] == ref and signed["data"]["recordId"] == record
        assert signed["dataschema"] == hook["schema"] and signed["data"]["revision"] == 2
        values = signed["data"]["values"]
        assert set(values) == {"first-submitted-at"}
        timestamp = values["first-submitted-at"]
    assert datetime.fromisoformat(timestamp) == datetime.fromisoformat(stamp)
    historical = service.request("breg", "/v1/records/licences/" + record +
                                 "/revisions/2?accessProfile=licensing_read", "read-worker")[1]["data"]
    prior = historical["domainData"]["firstSubmittedAt"]
    print("BReg time event", timestamp if payload else "cleared", "revision", prior, "inspector", stamp, flush=True)
    assert datetime.fromisoformat(timestamp) == datetime.fromisoformat(prior)
    return str(identifier), ref, timestamp


def admitted(service, host, identifier, ref):
    """Require the original owner delivery and one matching public admission."""
    if hasattr(service, "events"):
        delivered = wait_for(lambda: next((row for row in service.events
                                          if json.loads(row[1])["id"] == identifier), None), 90)
        path, raw, _ = delivered
        hook = json.loads(raw)
        assert path == "/v1/triggers/letter/events"
        checks = dict(source=hook["source"] == host.hook["source"], schema=hook["dataschema"] == host.hook["schema"],
                      event=hook["type"] == host.hook["eventType"], subject=hook["subject"]["recordReference"] == ref,
                      record=hook["data"]["recordType"] == host.hook["objectType"])
        print("Owner envelope checks", checks, flush=True)
        admission = upgrade.deliver(host, delivered)
        assert all(checks.values()) and host.admitted(ref)["run"] == admission["run"]
        return admission
    return host.admitted(ref)


def acknowledgements(service, host, cases):
    """Keep Flow admission and webhook settlement at BReg as independent checks."""
    with register_observer(service) as db:
        assert db.pgconn.ssl_in_use
        previous = None
        initial = None

        def settled():
            nonlocal previous, initial
            outcomes = db.execute(
                "SELECT event_id::text, state, attempt, dead_letter_reason "
                "FROM registry_internal.registry_webhook_delivery_state ORDER BY event_id").fetchall()
            assert {row[0] for row in outcomes} == set(cases)
            if initial is None:
                initial = {key: attempts for key, _, attempts, _ in outcomes}
            if outcomes != previous:
                for event_id, state, attempt, reason in outcomes:
                    ref, final = cases[event_id]
                    only, = host.lookup(ref)
                    assert only["run"] == final["run"] and only.get("receipt") == final.get("receipt")
                    print("Owner hook", state, "attempt", attempt, "reason", reason,
                          "Flow run", final["run"], "state", final["state"], flush=True)
                previous = outcomes
            return (all(row[1] == "delivered" for row in outcomes)
                    or any(state in ("dead-lettered", "expired")
                           or state == "pending" and attempts > initial[key] and attempts >= 3
                           for key, state, attempts, _ in outcomes))

        wait_for(settled, 90)
        assert all(row[1] == "delivered" for row in previous), "BReg did not accept the acknowledgements"
        if not hasattr(service, "events"):
            assert all(attempt == 1 and reason is None for _, _, attempt, reason in previous), (
                "Each direct hook must settle on the first attempt")


def observed(root, host, run, event_id, reference, stamp, expected):
    """Use only the disposable host's read-only ledger to compare its receipt with owner facts."""
    with psycopg.connect(host.env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
                         options="-c default_transaction_read_only=on") as db:
        assert db.pgconn.ssl_in_use
        rows = db.execute(
            "SELECT step, phase, output, evidence, request->'call'->'values', "
            "request->'protected'->'producer' FROM registry_flow.flow_effects WHERE run_id=%s", (run,)).fetchall()
    assert rows
    effects = {}
    for step, phase, output, proof, values, producer in rows:
        assert producer["eventId"] == event_id and producer["reference"] == reference
        assert producer["revision"] == 2 and producer["source"] == host.hook["source"]
        if step == "print_letter":
            assert datetime.fromisoformat(values["issuedAt"]) == datetime.fromisoformat(stamp)
            assert values == dict(expected, issuedAt=values["issuedAt"])
        assert step not in effects
        effects[step] = phase, output, proof
    return effects


def reference(service, stamp, expected, other_address):
    """Render independent BReg observations, then compare the PDF digest with Flow's only output."""
    body = dict(locale="fr", issuedAt=stamp, data=expected)
    rows = expected["inspections"]
    excess = len(rows) > LIMIT
    status, pdf, headers = service.request("document-generation", "/v1/render/letter", "document-generation-reader", method="POST",
                                          body=body, expected=(400,) if excess else (200,))
    if excess:
        assert pdf["code"] == "render.data-invalid" and pdf["pointers"] == ["/data/inspections"]
        return None
    assert status == 200 and headers.get_content_type() == "application/pdf"
    assert headers["X-Registry-Document-Version"] == "letter v3"
    assert headers["X-Registry-Pdf-Digest"] == digest(pdf) and headers["X-Registry-Warning-Count"] == "0"
    display = datetime.fromisoformat(stamp).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    check_pdf(pdf, "Avis de visite", expected["name"], expected["address"], display)
    if "filedAt" in expected:
        check_pdf(pdf, stamp)
    text = subprocess.run(["pdftotext", "-", "-"], input=pdf, capture_output=True,
                          timeout=15, check=True).stdout.decode()
    assert other_address not in text and ("Aucune visite" in text) == (not rows)
    assert [line for line in text.splitlines() if line.startswith("Visite ")] == [
        "Visite " + row["finding"] for row in rows]
    return digest(pdf)


def exercise(args):
    with tempfile.TemporaryDirectory(prefix="inspection-letters-") as private, ExitStack() as stack:
        root = Path(private)
        print("Signed filing text with revision clock" if args.historical else "Signed filing instant", flush=True)
        address, origin, env = issuance_runs.host_environment(args, root, stack)
        prepare = partial(owners, historical=args.historical, capture=args.capture)
        target = origin
        if args.capture:
            from issuance_evidence import replay_listener
            receiver = replay_listener(stack)
            target = f"http://127.0.0.1:{receiver.server_port}"
        service = stack.enter_context(delivery.owners(args.bin_dir, args.postgres_bin_dir, target, prepare=prepare))
        if args.capture:
            receiver.binding = "/v1/triggers/letter/events", (service.source / "fixture/submissions-key").read_bytes()
            service.events = receiver.events
        assert set(service.origins) == {"breg", "document-generation"}
        path = project(root, service.source, args.bin_dir, historical=args.historical)
        package = upgrade.build(args.bin_dir / "flow", path, root / "package", env)
        if args.expected_digest:
            assert package == args.expected_digest
        config, roles, hook = installation(service, path, env, historical=args.historical)
        host = issuance_runs.create_host(args, root, env, address, origin, hook, roles, package)
        activate(root, host, config, package)
        streets = ["14 Rue Rouge", "12 Rue Verte", "15 Rue Bleue"]
        addresses = [add(service, "addresses", f"house-{i}", street=street) for i, street in enumerate(streets)]
        assert len(set(addresses)) == 3
        receipts = set()
        cases = {}
        stack.enter_context(hosted.serving(host.command, env, origin))
        for index, count in enumerate([0, LIMIT, LIMIT + 1]):
            other = (index + 1) % len(streets)
            home, agent = addresses[index], addresses[other]
            record, stamp, expected = submit(service, index, count, home, agent)
            assert expected["address"] == streets[index]
            identifier, ref, stamp = event(service, hook, index, record, stamp)
            if args.historical:
                # The exact signed spelling is visible in the letter. Only the owner adapter
                # derives a typed UTC clock from the historical Record at that signed revision.
                expected["filedAt"] = stamp
            admission = admitted(service, host, identifier, ref)
            if count > LIMIT:
                def finished():
                    state = host.status(admission)
                    return state if state["state"] in ("completed", "failed", "blocked") else None
                final = wait_for(finished, 90)
                assert (final["state"], final["reason"]) == ("blocked", "invalid-evidence")
                assert not final.get("outcome") and not final.get("receipt") and "output" not in final
                check_excess(observed(root, host, admission["run"], identifier, ref, stamp, expected))
                assert reference(service, stamp, expected, streets[other]) is None
                print("Three inspections refused before dispatch and by the native template", flush=True)
                cases[identifier] = (ref, final)
                continue
            final = host.completed(admission, "completed", ref)
            reject_leaks(final, expected["name"], expected["address"], streets[other], stamp)
            printed = reference(service, stamp, expected, streets[other])
            assert printed and host.output(final) == dict(digest=printed)
            effects = observed(root, host, admission["run"], identifier, ref, stamp, expected)
            check_effects(effects, record, home, agent, stamp, expected, printed)
            receipts.add(final["receipt"])
            cases[identifier] = (ref, final)
            print("French letter rows", count, "signed filing", stamp, "PDF", printed, flush=True)
        assert len(receipts) == 2
        acknowledgements(service, host, cases)


def main():
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, required=True)
    parser.add_argument("--expected-digest")
    parser.add_argument("--capture", action="store_true",
                        help="Observe admission of the original signed delivery via the local test receiver")
    parser.add_argument("--historical", action=argparse.BooleanOptionalAction, default=True,
                        help="Show the signed filing text and take the Document Generation issuance clock from its exact revision")
    args = parser.parse_args()
    args.flow_bin_dir = args.bin_dir
    exercise(args)


if __name__ == "__main__":
    main()

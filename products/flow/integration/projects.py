# SPDX-License-Identifier: Apache-2.0
"""Synthetic projects derived from the products' own local starter configurations."""

import json
import secrets
import shutil
from copy import deepcopy
from pathlib import Path

import yaml

from services import PLATFORM, STACK

PRODUCTS = STACK / "products"
CASEWORK = PRODUCTS / "casework/examples/standalone-decision"
PERMITS = PRODUCTS / "platform/examples/service-previews/permit-review"
ISSUER = "https://identity.standalone.example.test"
BANDS = {"type": "string", "enum": ["lower", "higher"]}
TEXT = {"type": "string", "minLength": 1, "maxLength": 120}
NUMBER = {"type": "integer"}
CONDITIONS = "Keep the east exit open"


def read(path):
    return yaml.safe_load(path.read_text())


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n" if path.suffix == ".json"
                    else yaml.safe_dump(json.loads(json.dumps(data)), sort_keys=False))


def closed(**fields):
    return dict(type="object", required=list(fields), additionalProperties=False,
                properties=deepcopy(fields))


def submission(root, origin):
    """Use the exact installed proposal contract, including its native hook."""
    source = PRODUCTS / "breg/examples/conditional-documents"
    shutil.copytree(source, root / "breg")
    role = "clerk"
    starter = PRODUCTS / "breg/examples/minimal"
    service = read(starter / "service.yaml")
    service["products"]["breg"]["projects"]["breg"]["path"] = "breg"
    service["roles"] = {role: dict(actorKind="human", claims=["jurisdiction"],
                                  accessProfiles={"breg": [role]})}
    dev = read(starter / "dev.yaml")
    dev["issuer"] = "https://identity.licences.example.test"
    dev["audiences"]["breg"] = "urn:example:licences"
    dev["people"] = {role: dict(subject="synthetic-clerk", client="licence-desk", roles=[role],
                                claims={"breg": {"jurisdiction": "zone-a"}},
                                purposes={"breg": "registry-administration"})}
    bind_hook(root, dev, "submissions", origin, "conditional_submit")
    tests = read(starter / "tests/journeys.yaml")
    tests["journeys"] = [dict(id="empty-licences", steps=[dict(
        id="list", actor=role, recordType="licence", accessProfile=role,
        claims=dict(principal="synthetic-clerk", scopes=["proposal:manage"],
                    purpose="registry-administration", directClaims={"jurisdiction": "zone-a"}),
        request={"type": "list"}, expect=dict(outcome="success", status=200, count=0)
    )])]
    write(root / "breg/tests/journeys.yaml", tests)
    return service, dev, ("breg", role, "/v1/records/licences")


def move(root, origin):
    """The resident registry deliberately has no projected street values."""
    starter = PRODUCTS / "breg/examples/minimal"
    shutil.copytree(PRODUCTS / "breg/examples/residents", root / "breg")
    service = read(starter / "service.yaml")
    service["products"]["breg"]["projects"]["breg"]["path"] = "breg"
    service["roles"] = {"counter": dict(actorKind="human", accessProfiles={"breg": ["counter"]})}
    dev = read(starter / "dev.yaml")
    dev["issuer"] = "https://identity.residents.example.test"
    dev["audiences"]["breg"] = "urn:example:residents"
    dev["people"] = {"clerk": dict(subject="synthetic-clerk", client="counter", roles=["counter"])}
    bind_hook(root, dev, "change-notices", origin, "notify")
    tests = read(starter / "tests/journeys.yaml")
    tests["journeys"] = [dict(id="create-resident", steps=[dict(
        id="create", actor="clerk", recordType="resident", accessProfile="counter",
        claims=dict(principal="synthetic-clerk", scopes=["registry:residents:write"]),
        request={"type": "create", "data": {"street": "First Way"}},
        expect=dict(outcome="success", status=201, fields={"street": "First Way"})
    )])]
    write(root / "breg/tests/journeys.yaml", tests)
    return service, dev, ("breg", "clerk", "/v1/records/residents")


def bind_hook(root, dev, destination, origin, trigger):
    secret = root / "fixture" / (destination + "-key")
    secret.parent.mkdir(exist_ok=True, mode=0o700)
    secret.write_bytes(secrets.token_hex(32).encode())
    secret.chmod(0o600)
    dev["externalBreg"] = {"hooks": {destination: {
        "origin": origin, "path": f"/v1/triggers/{trigger}/events",
        "keyRef": f"secret:file/{secret.name}",
    }}}


def baseline_permits(root, origin):
    """The maintained permit preview can check a condition, but has no issuance Action."""
    shutil.copytree(PERMITS / "project", root / "breg")
    registry = read(root / "breg/registry.yaml")
    registry["recordTypes"]["permit-application"]["hooks"] = [{
        "id": "application-submitted", "phase": "after", "trigger": "created",
        "projection": ["status"], "handler": {"type": "url", "destinationId": "submissions"},
    }]
    write(root / "breg/registry.yaml", registry)
    original = read(PERMITS / "dev.yaml")
    service = read(PERMITS / "service.yaml")
    roles = {key: {"accessProfiles": {"breg": role["accessProfiles"]["breg"]},
                   "actorKind": role["actorKind"], "claims": role["claims"]}
             for key, role in service["roles"].items() if "breg" in role["accessProfiles"]}
    people = {k: v for k, v in original["people"].items() if set(v["roles"]) <= set(roles)}
    dev = dict(apiVersion=original["apiVersion"], kind=original["kind"], issuer=ISSUER,
               audiences={"breg": original["audiences"]["permits"]}, people=people,
               journeyFile="dev-journeys.yaml")
    bind_hook(root, dev, "submissions", origin, "application-submitted")
    return dict(apiVersion=service["apiVersion"], kind=service["kind"], roles=roles,
                products={"breg": {"projects": {"breg": {"path": "breg"}}}}), dev


def offices(root, variant):
    project = read(CASEWORK / "casework.yaml")
    producer = project["trustedProducers"]["requester"]
    producer["sourceNamespaces"] = ["events", "counter"]
    producer["reviewPolicies"] = []
    project["queues"] = {}
    project["reviewPolicies"] = {}
    source = read(PERMITS / "casework/casework.yaml")["reviewPolicies"]["permit-review"]
    source["stages"][0]["decidingProfiles"] = ["staff"]

    def add(name, display, result=None, exclude=False):
        policy = deepcopy(source)
        policy["displaySchema"] = display
        policy["stages"][0].update(queue=name, excludeInitiator=exclude)
        if result is not None:
            policy.update(purpose="answer", resultSchema=result, outcomes={
                "answered": dict(label="Answer", settlement="answered",
                                 reasonRequired=False, publicReason="none", resultRequired=True),
                "unable": dict(label="Unable to assess", settlement="answered",
                               reasonRequired=False, publicReason="optional"),
            })
        else:
            policy["outcomes"]["approved"]["label"] = "Approve"
            policy["outcomes"]["rejected"]["label"] = "Refuse"
        project["queues"][name] = {"label": name.replace("-", " ").title()}
        project["reviewPolicies"][name] = policy
        producer["reviewPolicies"].append(name)

    if variant == "documents":
        add("certificate", closed(name=TEXT))
    else:
        add("street-event", closed(venue=TEXT, day=TEXT, band=BANDS), exclude=True)
    if variant == "offices":
        add("public-places", closed(venue=TEXT, day=TEXT), closed(free={"type": "boolean"}))
        add("fire-safety", closed(venue=TEXT, day=TEXT),
            closed(access={"type": "string", "enum": ["clear", "blocked"]},
                   capacity=NUMBER, conditions=TEXT))
    write(root / "casework/casework.yaml", project)
    service, dev = read(CASEWORK / "service.yaml"), read(CASEWORK / "dev.yaml")
    service["products"]["casework"]["path"] = "casework"
    people = dev["people"]
    for name in ("clerk", "relief", "fire", "places"):
        people[name] = dict(people["staff"], subject=name)
    return service, dev


def documents(root):
    starter = PRODUCTS / "documents/examples/development-starter"
    model = read(starter / "documents.yaml")
    model["documentPolicies"] = {
        "issued_certificates": model["documentPolicies"]["institutional-custody"]
    }
    model["accessProfiles"]["custodian-app"]["institution"] = "office"
    write(root / "documents/documents.yaml", model)


def messaging(root):
    starter = PRODUCTS / "messaging/examples/starter"
    model = read(starter / "messaging.yaml")
    del model["providers"]["mail-relay"]
    model["senderProfiles"] = {"counter": model["senderProfiles"]["reminders-sms"]}
    model["templates"] = []
    model["accessProfiles"]["case-notices"].update(
        senderProfiles=["counter"], templates=["ready", "refused"])
    shutil.copytree(starter / "providers", root / "messaging/providers")
    for template, version, field, example in [
            ("ready", "2", "document", "synthetic-1"),
            ("refused", "1", "publicReason", "Venue unavailable")]:
        model["templates"].append(dict(id=template, version=version))
        dest = root / "messaging/templates" / template / version
        shutil.copytree(starter / "templates/appointment-reminder-sms/1", dest)
        write(dest / "schema.json", closed(**{field: TEXT}))
        write(dest / "sample.json", {field: example})
        (dest / "en/text.j2").write_text("{{ " + field + " }}")
    write(root / "messaging/messaging.yaml", model)


def render(root, bin_dir):
    dest = root / "render"
    PLATFORM["checked"](bin_dir / "registry-render", "init", dest)
    model = read(dest / "render.yaml")
    model["documentTypes"] = []
    for name, version, schema, body in [
            ("certificate", 2, closed(name=TEXT), "Certificate for #d.name"),
            ("permit", 1, closed(permit=TEXT, capacity=NUMBER, conditions=TEXT),
             "Permit #d.permit · Capacity #d.capacity · #d.conditions")]:
        model["documentTypes"].append(dict(id=name, version=version, labels=["en"],
                                          entryFile=f"templates/{name}.typ",
                                          schemaFile=f"schemas/{name}.schema.json"))
        write(dest / f"schemas/{name}.schema.json", schema)
        (dest / f"templates/{name}.typ").write_text(
            "#let payload = json(bytes(sys.inputs.data))\n#let d = payload.data\n"
            "#set text(font: \"Libertinus Serif\")\n" + body + "\n\nIssued #payload.issuedAt\n")
    write(dest / "render.yaml", model)


def project(root: Path, variant, hook_origin=None, bin_dir=None):
    """Write one new fixture in a private directory. Start with a read-only journey."""
    root = root / "service"
    root.mkdir(mode=0o700)
    if variant == "submission":
        service, dev, probe = submission(root, hook_origin)
    elif variant == "move":
        service, dev, probe = move(root, hook_origin)
    else:
        service, dev = offices(root, variant)
        probe = ("casework", "staff", "/v1/review-policies")
        if variant in ("permits", "offices"):
            register, callers = baseline_permits(root, hook_origin)
            service["products"].update(register["products"])
            service["roles"].update(register["roles"])
            dev["people"].update(callers["people"])
            dev["audiences"].update(callers["audiences"])
            dev["externalBreg"] = callers["externalBreg"]
        if variant in ("documents", "offices"):
            documents(root)
            messaging(root)
            if bin_dir:
                render(root, bin_dir)
            for name, starter in [("documents", "development-starter"),
                                  ("messaging", "starter"), ("render", "starter")]:
                source = PRODUCTS / name / "examples" / starter
                service["products"][name] = {"path": name}
                plan = read(source / "dev.yaml")
                dev["audiences"].update(plan["audiences"])
                for key, role in read(source / "service.yaml")["roles"].items():
                    service["roles"][f"{name}-{key}"] = role
                for key, identity in plan["people"].items():
                    identity["roles"] = [f"{name}-{role}" for role in identity["roles"]]
                    dev["people"][f"{name}-{key}"] = identity
            dev["people"]["other-reader"] = dict(dev["people"]["documents-staff"],
                                                   subject="other-reader")
    product, person, path = probe
    journeys = read(CASEWORK / "dev-journeys.yaml")
    journeys["journeys"] = [dict(id="read", steps=[{
        "id": "read", "product": product, "as": person, "method": "GET",
        "path": path, "expect": {"status": 200},
    }])]
    if variant == "move":
        # The maintained residents profile intentionally has no list permission.
        journeys["journeys"] = [dict(id="create", steps=[dict(
            id="create", product="breg", **{"as": "clerk"}, method="POST", path=path,
            headers={"Idempotency-Key": "journey-resident"}, body={"data": {"street": "Test Way"}},
            expect={"status": 201}
        )])]
    for file, value in (("dev.yaml", dev), ("service.yaml", service), ("dev-journeys.yaml", journeys)):
        write(root / file, value)
    return root

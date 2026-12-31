# SPDX-License-Identifier: Apache-2.0
"""Synthetic projects derived from the products' own local starter configurations."""

import json
import os
import secrets
import shutil
from copy import deepcopy
from pathlib import Path

import yaml

from services import PLATFORM, STACK

PRODUCTS = STACK / "products"
PERMIT_BUNDLE = STACK / "crates/registry-flow-delivery/fixtures/permits"
CASEWORK = PRODUCTS / "casework/examples/standalone-decision"
CERTIFICATES = PRODUCTS / "casework/examples/certificate-review"
MUNICIPAL = PRODUCTS / "casework/examples/municipal-review"
TEXT = {"type": "string", "minLength": 1, "maxLength": 128}
NUMBER = {"type": "integer"}


def response(example, step):
    """Select the sole answer to a step in a single-pass example."""
    [answer] = [event["response"] for event in example["events"] if event.get("step") == step]
    return answer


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
    registry = root / "breg/registry.yaml"
    model = read(registry)
    if "package" not in model:
        model["package"] = {"sourceRevision": "conditional-documents-1"}
        write(registry, model)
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
        claims=dict(principal="synthetic-clerk", actorKind="human", scopes=["registry:residents:write"]),
        request={"type": "create", "data": {"street": "First Way"}},
        expect=dict(outcome="success", status=201, fields={"street": "First Way"})
    )])]
    write(root / "breg/tests/journeys.yaml", tests)
    return service, dev, ("breg", "clerk", "/v1/records/residents")


def bind_hook(root, dev, destination, origin, trigger):
    filename = destination + "-key"
    directory = root / "fixture"
    directory.mkdir(exist_ok=True, mode=0o700)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    with os.fdopen(os.open(directory / filename, flags, 0o600), "wb") as key:
        key.write(secrets.token_hex(32).encode())
    dev["externalBreg"] = {"hooks": {destination: {
        "origin": origin, "path": f"/v1/triggers/{trigger}/hooks",
        "keyRef": f"secret:file/{filename}",
    }}}


def permits(root, origin, service, dev, *, cross_office=False):
    """Keep permit read, issuance and review on separate authenticated profiles."""
    example = "event-permits-cross-office" if cross_office else "event-permits"
    shutil.copytree(PRODUCTS / "breg/examples" / example, root / "breg")
    service["products"]["breg"] = {"projects": {"breg": {"path": "breg"}}}
    dev["audiences"]["breg"] = "urn:example:events"
    dev["bindings"] = {"bregReviewAuthority": {
        "id": "municipal", "producer": "registry", "identity": "permit-worker",
    }}
    profiles = {
        "counter": "counter", "inspector": "inspector", "issue-worker": "permit_issuer",
        "read-worker": "permit_review_attendance" if cross_office else "permit_review",
    }
    if cross_office:
        profiles["readback-worker"] = "permit_readback"
    for person, profile in profiles.items():
        machine = person.endswith("-worker")
        identity = "permit-worker" if machine else person
        service["roles"][person] = dict(actorKind="service" if machine else "human",
                                        accessProfiles={"breg": [profile]})
        dev["people"][person] = dict(subject=identity, client=identity, roles=[person])
    dev["people"]["counter"]["purposes"] = {"breg": "event-permits"}
    starter = PRODUCTS / "breg/examples/minimal"
    tests = read(starter / "tests/journeys.yaml")
    tests["journeys"] = [dict(id="empty-permits", steps=[dict(
        id="list", actor="inspector", recordType="permit", accessProfile="inspector",
        claims=dict(principal="inspector", actorKind="human", scopes=["registry:events:inspect"]),
        request={"type": "list"}, expect=dict(outcome="success", status=200, count=0)
    )])]
    write(root / "breg/tests/journeys.yaml", tests)
    bind_hook(root, dev, "submissions", origin, "request" if cross_office else "permit_issue")


def offices(root, variant):
    service, dev = read(CASEWORK / "service.yaml"), read(CASEWORK / "dev.yaml")
    service["products"]["casework"]["path"] = "casework"
    source = CERTIFICATES if variant in ("documents", "certificate") else MUNICIPAL
    if variant == "offices":
        source = PRODUCTS / "casework/examples/municipal-review-cross-office"
    shutil.copytree(source, root / "casework")
    # Check the sample's trust declaration independently of the identity we issue for the test.
    issuer = "https://identity.municipal.example.test"
    worker = "certificate-worker" if source == CERTIFICATES else "permit-worker"
    producer = read(source / "casework.yaml")["trustedProducers"]["registry"]
    if (producer["issuer"], producer["subject"], producer["profile"]) != (issuer, worker, "producer"):
        raise ValueError("unexpected registry producer in the Casework example")
    dev["issuer"] = issuer
    dev["audiences"]["casework"] = "urn:example:municipal"
    service["roles"].pop("requester")
    service["roles"][worker] = dict(actorKind="service", accessProfiles={"casework": ["producer"]})
    people = dev["people"]
    people.pop("requester")
    people[worker] = dict(subject=worker, client=worker, roles=[worker])
    for name in ("clerk", "relief", "fire"):
        people[name] = dict(people["staff"], subject=name)
    if variant == "offices":
        people["places"] = dict(people["staff"], subject="places")
    return service, dev


def documents(root):
    starter = PRODUCTS / "documents/examples/development-starter"
    model = read(starter / "documents.yaml")
    model["documentPolicies"] = {
        "issued_certificates": model["documentPolicies"]["institutional-custody"]
    }
    model["accessProfiles"]["custodian-app"]["institution"] = "office"
    write(root / "documents/documents.yaml", model)


def notifications(root):
    starter = PRODUCTS / "notifications/examples/starter"
    model = read(starter / "notifications.yaml")
    del model["providers"]["mail-relay"]
    model["senderProfiles"] = {"counter": model["senderProfiles"]["reminders-sms"]}
    model["templates"] = []
    model["accessProfiles"]["case-notices"].update(
        senderProfiles=["counter"], templates=["ready", "refused"])
    shutil.copytree(starter / "providers", root / "notifications/providers")
    for template, version, field, example in [
            ("ready", "2", "document", "synthetic-1"),
            ("refused", "1", "publicReason", "Venue unavailable")]:
        model["templates"].append(dict(id=template, version=version))
        dest = root / "notifications/templates" / template / version
        shutil.copytree(starter / "templates/appointment-reminder-sms/1", dest)
        write(dest / "schema.json", closed(**{field: TEXT}))
        write(dest / "sample.json", {field: example})
        (dest / "en/text.j2").write_text("{{ " + field + " }}")
    write(root / "notifications/notifications.yaml", model)


def publication_templates():
    return [
        (item["id"], item["version"], read(PERMIT_BUNDLE / item["schemaFile"]),
         (PERMIT_BUNDLE / item["entryFile"]).read_text())
        for item in read(PERMIT_BUNDLE / "document-generation.yaml")["documentTypes"]
    ]


def render(root, bin_dir, *, publication=False):
    dest = root / "document-generation"
    if publication:
        shutil.copytree(PERMIT_BUNDLE, dest)
        return
    PLATFORM["checked"](bin_dir / "registry-document-generation", "init", dest)
    model = read(dest / "document-generation.yaml")
    model["documentTypes"] = []
    templates = [
            ("certificate", 2, closed(name=TEXT), "Certificate for #d.name"),
            ("permit", 1, closed(permit=TEXT, capacity=NUMBER, conditions=TEXT),
             "Permit #d.permit · Capacity #d.capacity · #d.conditions")]
    for name, version, schema, body in templates:
        model["documentTypes"].append(dict(id=name, version=version, labels=["en"],
                                          entryFile=f"templates/{name}.typ",
                                          schemaFile=f"schemas/{name}.schema.json"))
        write(dest / f"schemas/{name}.schema.json", schema)
        (dest / f"templates/{name}.typ").write_text(
            "#let payload = json(bytes(sys.inputs.data))\n#let d = payload.data\n"
            "#set text(font: \"Libertinus Serif\")\n" + body + "\n\nIssued #payload.issuedAt\n")
    write(dest / "document-generation.yaml", model)


def project(root: Path, variant, hook_origin=None, bin_dir=None):
    """Write one new fixture in a private directory."""
    root = root / "service"
    root.mkdir(mode=0o700)
    import licensing
    if variant == "different-enquiry":
        import enquiry_variation
        service, dev, probe = licensing.project(root, "enquiry", hook_origin, bin_dir)
        enquiry_variation.policy(root)
    elif variant == "grouped":
        import group_runs
        service, dev, probe = group_runs.project(root, hook_origin, bin_dir)
    elif variant == "amended-renewal":
        import filing_order
        service, dev, probe = licensing.project(root, "renewal", hook_origin, bin_dir)
        filing_order.amendable(root)
    elif variant in licensing.PROJECTS:
        service, dev, probe = licensing.project(root, variant, hook_origin, bin_dir)
    elif variant == "proposal-enquiry":
        from proposal_runs import project as enquiry
        service, dev, probe = enquiry(root, hook_origin)
    elif variant == "stocktaking":
        from register_runs import stocktaking
        service, dev, probe = stocktaking(root)
    elif variant == "inventory":
        from register_runs import inventory
        service, dev, probe = inventory(root)
    elif variant == "submission":
        service, dev, probe = submission(root, hook_origin)
    elif variant == "move":
        service, dev, probe = move(root, hook_origin)
    else:
        service, dev = offices(root, variant)
        probe = ("casework", "staff", "/v1/review-policies")
        if variant in ("permits", "offices"):
            permits(root, hook_origin, service, dev, cross_office=variant == "offices")
        if variant in ("documents", "offices"):
            documents(root)
            notifications(root)
            if bin_dir:
                render(root, bin_dir, publication=variant == "offices")
            for name, starter in [("documents", "development-starter"),
                                  ("notifications", "starter"), ("document-generation", "starter")]:
                source = PRODUCTS / name / "examples" / starter
                service["products"]["documentGeneration" if name == "document-generation" else name] = {"path": name}
                plan = read(source / "dev.yaml")
                dev["audiences"].update(plan["audiences"])
                for key, role in read(source / "service.yaml")["roles"].items():
                    service["roles"][f"{name}-{key}"] = role
                for key, identity in plan["people"].items():
                    identity["roles"] = [f"{name}-{role}" for role in identity["roles"]]
                    dev["people"][f"{name}-{key}"] = identity
            dev["people"]["documents-reader"]["subject"] = "office"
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

# SPDX-License-Identifier: Apache-2.0
"""Disposable owner definitions and native exports for the issuance example."""
import json
import shutil
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

import delivery_runs as delivery
import licensing
import projects
import register_runs as register
from projects import PRODUCTS, TEXT, closed, read, write

PROJECT = PRODUCTS / "flow/examples/issuance"
MAPPINGS = PRODUCTS / "flow/mappings/issuance"
MANDATE = "1b5b8c32-5cc4-4237-9e45-05c2d63c10f2"
LETTER = "renewal_letters"
LICENCE = "current_licences"
POLICIES = {LETTER: ("Renewal letters", 12, 24), LICENCE: ("Current licences", 48, 168)}
PROJECTION = dict(registrationNumber="registrationNumber", currentExpiry="currentExpiry",
                  holder="holder", issuedAt="issuedAt", mandate="mandateId")


def register_project(source, *, issue=True):
    """Cover the relationship in the signed subject, without exposing a contact to the reviewer."""
    path = source / "breg/registry.yaml"
    model = read(path)
    mandate = register._field("mandate", "uuid", api="mandateId")
    holder = register._field("holder", "string", minimumLength=1, maximumLength=64)
    issued = register._field("issued-at", "timestamp", api="issuedAt", required=False)
    model["recordTypes"]["licence"]["fields"].extend([holder, mandate, issued])
    create = model["actions"]["create_licence"]
    create["inputs"].extend([holder, mandate])
    create["plan"]["effects"][0]["set"].update(holder=dict(fromInput="holder"),
                                              mandate=dict(fromInput="mandate"))
    renewal = model["actions"]["renew_licence"]
    if issue:
        renewal["plan"]["effects"][0]["set"]["issued-at"] = dict(fromSystem="request-time")
    renewal["commitGuards"]["approval"]["subjectFields"].extend(["holder", "mandate"])
    profiles = model["accessProfiles"]
    for role in ("licensing_read", "licensing_inspector"):
        profiles[role]["permissions"]["records"][0]["readableFields"].extend(["holder", "mandate"])
    profiles["licensing_inspector"]["permissions"]["records"][0]["readableFields"].append("issued-at")
    fields = ["registration-number", "current-expiry", "holder", "issued-at", "mandate"]
    profiles["licensing_issued"] = register._profile("service", "issued", records=[
        dict(register._read("licence", ["revisions"], fields), revisionAccess=True)])
    write(path, model)


def delivery_projects(source):
    path = source / "documents/documents.yaml"
    model = read(path)
    original = model["documentPolicies"].pop(delivery.PIN)
    for name, (label, hours, grace) in POLICIES.items():
        policy = deepcopy(original)
        policy["label"] = label
        policy["mandatoryRestrictions"].update(
            allowedContentTypes=["application/pdf"], grantExpiryHours=hours,
            maximumGrantExpiryHours=hours, cleanupGraceHours=grace)
        model["documentPolicies"][name] = policy
    write(path, model)

    render = source / "document-generation"
    model = read(render / "document-generation.yaml")
    model["documentTypes"] = []
    for template, version, title in [("letter", 2, "Licence renewal letter"),
                                      ("licence-pdf", 1, "Licence certificate")]:
        model["documentTypes"].append(dict(id=template, version=version, labels=["en"],
                                          entryFile=f"templates/{template}.typ",
                                          schemaFile=f"schemas/{template}.schema.json"))
        fields = dict(holder=TEXT, registrationNumber=TEXT)
        page = "The renewal of #d.registrationNumber has been approved."
        if template == "licence-pdf":
            fields.update(currentExpiry=TEXT)
            page = "Registration #d.registrationNumber · Valid until #d.currentExpiry"
        write(render / f"schemas/{template}.schema.json", closed(**fields))
        (render / f"templates/{template}.typ").write_text(
            '#let payload = json(bytes(sys.inputs.data))\n#let d = payload.data\n'
            '#set text(font: "Libertinus Serif")\n= ' + title + '\n\n#d.holder\n\n'
            + page + '\n\nIssued #payload.issuedAt\n')
    write(render / "document-generation.yaml", model)
    notifications = source / "notifications"
    model = read(notifications / "notifications.yaml")
    model["templates"] = [dict(id="ready", version="1")]
    model["senderProfiles"].pop("library")
    for unused in ("reminder", "due"):
        (notifications / "templates" / unused).rename(source.parent / unused)
    model["accessProfiles"]["case-notices"].update(senderProfiles=["mobile"], templates=["ready"])
    write(notifications / "notifications.yaml", model)
    (notifications / "templates/ready/1/en/text.j2").write_text("Licence ready {{ document }}")


def owners(root, bin_dir, origin, *, issue=True, capture=False):
    source = projects.project(root, "renewal", origin, bin_dir)
    service, dev = read(source / "service.yaml"), read(source / "dev.yaml")
    suffix = "events" if capture else "hooks"
    dev["externalBreg"]["hooks"]["submissions"]["path"] = f"/v1/triggers/issuance/{suffix}"
    register_project(source, issue=issue)
    service["roles"]["licensing_issued"] = dict(actorKind="service", accessProfiles=dict(breg=["licensing_issued"]))
    dev["people"]["issued-worker"] = dict(dev["people"]["read-worker"], roles=["licensing_issued"])
    # Compose only the three delivery products. Keep the licensing issuer, roles and review authority.
    extra = root / "delivery"
    extra.mkdir(mode=0o700)
    products = delivery.owner_projects(extra, bin_dir)
    specs = read(products / "service.yaml")
    plan = read(products / "dev.yaml")
    for product in ("document-generation", "documents", "notifications"):
        (products / product).rename(source / product)
        key = "documentGeneration" if product == "document-generation" else product
        service["products"][key] = specs["products"][key]
        dev["audiences"][product] = plan["audiences"][product]
        for key, role in specs["roles"].items():
            if key.startswith(product + "-"):
                service["roles"][key] = role
        for key, identity in plan["people"].items():
            if key.startswith(product + "-") or key == "other-reader":
                dev["people"][key] = identity
    delivery_projects(source)
    write(source / "service.yaml", service)
    write(source / "dev.yaml", dev)
    return source


def export(source, bin_dir, flow, destination):
    """Produce the two native exports with the unmodified public CLIs."""
    destination.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="issuance-exports-") as private:
        for name, args in (("breg", ["explain", "model"]), ("casework", ["explain"])):
            explanation = licensing.report(bin_dir / (name+"ctl"), *args, source / name)
            report = Path(private) / (name + ".json")
            report.write_text(json.dumps(explanation))
            mapping = MAPPINGS / (name + ".json")
            path = destination / (name + ".licensing.json")
            result = licensing.report(flow, "export", mapping, "--owner-report", report, "--output", path)
            print("Owner export", name, result["digest"], flush=True)


def authored(root, service, flow, *, issue=True):
    """Install exactly the reviewed project, after matching both fresh exports byte for byte."""
    providers = root / "exports"
    export(service.source, service.bin_dir, flow, providers)
    if not issue:
        # A second native register never writes the required timestamp. The authenticated
        # read must block before either render, even after a successful approval and patch.
        project = shutil.copytree(PROJECT, root / "no-time")
        for path in providers.iterdir():
            shutil.copyfile(path, project / "contracts/providers" / path.name)
        licensing.report(flow, "check", project)
        return project
    for path in providers.iterdir():
        if path.read_bytes() != (PROJECT / "contracts/providers" / path.name).read_bytes():
            raise ValueError(f"{path.name} differs from the native owner export")
    licensing.report(flow, "check", PROJECT)
    return PROJECT

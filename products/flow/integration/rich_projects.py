# SPDX-License-Identifier: Apache-2.0
"""Owner definitions for a site visit and selective use of its evidence."""

import shutil
from copy import deepcopy

import human_runs as office
import licensing
import projects
import register_runs as register
import signed_runs
from projects import PRODUCTS, closed, read, response, write

PROJECT = PRODUCTS / "flow/examples/inspection"
MAPPINGS = PRODUCTS / "flow/mappings/inspection"
ANSWERS = {"inspection": "inspect"}
PDF = {"x-registry-file": dict(mediaTypes=["application/pdf"], maximumBytes=5 * 1024 * 1024)}
JPEG = {"x-registry-file": dict(mediaTypes=["image/jpeg"], maximumBytes=2 * 1024 * 1024)}


def result_schema():
    fields = closed(**office.VISIT, capacity=dict(type="integer", minimum=0, maximum=10000), report=PDF)
    fields["properties"].update(photos=dict(type="array", minItems=0, maxItems=10, items=JPEG),
                                observations=dict(type="string", minLength=1, maxLength=512))
    return fields


def define_office(source, binaries, shown):
    """Pin the exact first policy using Casework's checker before defining the second."""
    path = source / "casework/casework.yaml"
    model = read(path)
    policies = model["reviewPolicies"]
    policies.pop("premises_inspection")
    policies.pop("filing_check")
    policies["site_visit"]["resultSchema"] = result_schema()
    model["trustedProducers"]["flow"].update(issuer=signed_runs.ISSUER,
                                             trustedInitiatorIssuer=signed_runs.ISSUER,
                                             reviewPolicies=list(policies))
    write(path, model)
    visit = licensing.policies(source, binaries)["site_visit"]
    decision = policies["licence_renewal"]
    display = decision["displaySchema"]
    selected = {"finding": office.VISIT["finding"]}
    if shown:
        selected["report"] = PDF
    display["required"].extend(selected)
    display["properties"].update(selected)
    binding = dict(policy=visit["id"], procedure="inspection", step="inspect", untimed=True,
                   question=dict(registrationNumber="registrationNumber"), result={k: k for k in selected})
    decision["requiredAnswers"] = dict(inspection={
        "from": binding, "version": visit["version"], "digest": visit["digest"], "outcome": "inspected"})
    write(path, model)
    return licensing.policies(source, binaries)["licence_renewal"]


def owners(root, binaries, origin, shown):
    """Construct the native projects before custody, live capability checks or Flow export."""
    source = projects.project(root, "renewal", origin, binaries)
    dev = read(source / "dev.yaml")
    dev["issuer"] = signed_runs.ISSUER
    dev["externalBreg"]["hooks"]["submissions"]["path"] = "/v1/triggers/inspection/hooks"
    write(source / "dev.yaml", dev)
    pin = define_office(source, binaries, shown)
    model = register.licensing_project(pin["digest"], answers=ANSWERS)
    model["vocabularies"]["finding"] = dict(values=office.VISIT["finding"]["enum"])
    action = model["actions"]["renew_licence"]
    action["inputs"].append(register._field("finding", "vocabulary-code", vocabulary="finding"))
    guard = action["commitGuards"]["approval"]
    guard["contextInputs"].append("finding")
    if shown:
        action["inputs"].append(register._field("report", "string", minimumLength=1, maximumLength=16384))
        guard["contextFiles"] = ["report"]
    write(source / "breg/registry.yaml", model)
    return source


def custody(private, base):
    """Allow JPEG in the private Documents policy for this invocation only."""
    destination = private / "example"
    shutil.copytree(base.EXAMPLE, destination)
    base.EXAMPLE = destination
    # The laboratory seed reserves room for one PDF. This exercise runs four
    # separate filings and each may carry the complete form.
    photos = result_schema()["properties"]["photos"]
    per_visit = (PDF["x-registry-file"]["maximumBytes"]
                 + photos["maxItems"] * JPEG["x-registry-file"]["maximumBytes"])
    base.CUSTODY_BYTES = max(base.CUSTODY_BYTES, 4 * per_visit)
    path = destination / "document-store/documents.yaml"
    model = read(path)
    restrictions = model["documentPolicies"]["case-files"]["mandatoryRestrictions"]
    assert restrictions["allowedContentTypes"] == ["application/pdf"]
    restrictions["allowedContentTypes"].append("image/jpeg")
    write(path, model)


def human_bindings(bindings, shown):
    question = office.human_variant(bindings["site_visit"])
    question["human"].update(initiatorIssuer=signed_runs.ISSUER, results=dict(finding="finding"))
    decision = office.human_variant(bindings["licence_renewal"])
    decision["human"].update(initiatorIssuer=signed_runs.ISSUER, answers=dict(ANSWERS))
    decision["human"]["display"]["finding"] = "finding"
    if shown:
        question["human"]["fileVersions"] = dict(reportVersion=dict(field="report"))
        decision["human"]["shownFiles"] = dict(report=dict(
            input="report", role="inspection", source=dict(field="report")))
    return question, decision


def bind_action(action, shown):
    action["inputs"]["finding"] = "finding"
    guard = action["approval"]
    guard.update(answers=dict(ANSWERS))
    guard["contextInputs"].append("finding")
    if shown:
        guard["contextFiles"] = ["report"]


def with_report(root):
    """Build the report-visible version independently in a private authoring tree."""
    project = root / "examples/inspection"
    mappings = root / "mappings/inspection"
    shutil.copytree(PROJECT, project, ignore=shutil.ignore_patterns("providers"))
    shutil.copytree(MAPPINGS, mappings)
    manifest = read(project / "flow.yaml")
    manifest["project"]["version"] = "2"
    write(project / "flow.yaml", manifest)
    office_mapping = read(mappings / "casework.json")
    ask = office_mapping["operations"]["ask"][0]["contract"]
    ask["outputs"]["reportVersion"] = dict(type="reference", basis="confirmed", on=["answered"])
    review = office_mapping["operations"]["review"][0]
    review["inputs"]["report"] = "report"
    origin = dict(review["contract"]["origins"]["finding"], field="reportVersion")
    review["contract"]["origins"]["report"] = origin
    write(mappings / "casework.json", office_mapping)
    registry = read(mappings / "breg.json")
    proof = registry["operations"]["action"][0]["contract"]["origins"]["approval"]
    proof["inputs"]["report"] = deepcopy(origin)
    write(mappings / "breg.json", registry)
    process = project / "processes/service.bpmn"
    finding = '<flow:input name="finding" from="inspect.finding"/>'
    report = '<flow:input name="report" from="inspect.reportVersion"/>'
    original = process.read_text()
    assert original.count(finding) == 2
    process.write_text(original.replace(finding, finding + "\n          " + report, 1))
    for example in ("success", "declined"):
        path = project / "examples" / (example + ".json")
        scenario = read(path)
        fixture = "fixture:report-version"
        response(scenario, "inspect")["reportVersion"] = fixture
        call, = [c for c in scenario["expect"]["calls"] if c["step"] == "decide"]
        call["values"]["report"] = fixture
        write(path, scenario)
    return project

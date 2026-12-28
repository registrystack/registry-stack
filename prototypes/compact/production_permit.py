# SPDX-License-Identifier: Apache-2.0
"""Synthetic permit decisions for the Evidence test register."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import shutil

import yaml

REQUIREMENT = "urn:example:requirement:permit-review:v1"
CONCEPT = "urn:example:concept:permit-review-approved:v1"
TYPE = "urn:example:evidence-type:permit-review:v1"
PURPOSE = "check-permit-review"
PROFILE = "permit-service"
ACCEPTED = "review-approved"
REJECTED = "review-rejected"
PRIVATE = "PRIVATE_PERMIT_NOTES_CANARY"


def stage_project(source, work, authority):
    """Add one governed permit route and a separate grant to a disposable project."""
    project = work / "project"
    for name in ("adapter-packs", "functions", "projections", "schemas", "fixtures"):
        shutil.copytree(source / name, project / name)

    pack = project / "adapter-packs/synthetic-register"
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["outcome"],
        "properties": {"outcome": {"type": "string", "enum": [ACCEPTED, REJECTED]}},
    }
    (pack / "schemas/permit.json").write_text(json.dumps(schema))
    script = pack / "scripts/lookup.rhai"
    with script.open("a") as file:
        file.write("""
fn permit(exchange) {
    let record = unique_record(exchange);
    if record == () { return unresolved_count(exchange); }
    #{lookup: "matched", facts: #{outcome: record.outcome}}
}
""")
    plan = yaml.safe_load((pack / "pack.yaml").read_text())
    plan["scripts"][0]["digest"] = "sha256:" + sha256(script.read_bytes()).hexdigest()
    route = deepcopy(next(r for r in plan["sourceRoutes"] if r["id"] == "person"))
    route["id"] = "permit"
    route["evidence"]["factsSchema"] = {
        "path": "schemas/permit.json",
        "digest": "sha256:"
        + sha256((pack / "schemas/permit.json").read_bytes()).hexdigest(),
    }
    route["steps"][1]["to"]["parameters"]["path"] = "/permits/{{record-id}}"
    route["steps"][2]["setBody"]["rhai"]["entrypoint"] = "permit"
    plan["sourceRoutes"].append(route)
    (pack / "pack.yaml").write_text(yaml.safe_dump(plan))

    model = yaml.safe_load((source / "evidence.yaml").read_text())
    model["derivations"]["derive-permit-review"] = {
        "interface": "assertion-derive/v1",
        "source": "functions/derive-permit-review.rhai",
    }
    (project / "functions/derive-permit-review.rhai").write_text("""
fn derive(facts, selectors, context) {
    [#{output: "approved", value: facts.outcome == "review-approved"}]
}
""")
    lookup = deepcopy(model["sources"]["person-record"])
    del lookup["projection"]
    lookup["route"] = "permit"
    lookup["inputs"]["recordId"]["selector"]["role"] = "application"
    model["sources"]["permit-record"] = lookup
    definitions = model["assertionDefinitions"]
    definition = deepcopy(definitions["adult-status"])
    definition["fixtures"] = "fixtures/permit-review.yaml"
    shutil.copyfile(
        Path(__file__).with_name("permit-review.yaml"), project / definition["fixtures"]
    )
    definition["semantics"].update(requirement=REQUIREMENT, evidenceType=TYPE)
    definition.update(
        question="Was the application approved in the synthetic register?",
        purpose=PURPOSE,
        subjects=[{"role": "application", "selectors": ["record-by-id"]}],
        acquisition={"source": "permit-record"},
        derive={"derivation": "derive-permit-review"},
        outputs={"approved": {"concept": CONCEPT, "type": "boolean"}},
        observationTimezone="UTC",
    )
    definitions["permit-review"] = definition
    (project / "evidence.yaml").write_text(yaml.safe_dump(model))
    profiles = authority["accessProfiles"]
    profile = deepcopy(profiles["standalone-service"])
    profile["requesterTags"] = [PROFILE]
    grant = next(g for g in profile["grants"] if g["definition"] == "adult-status")
    grant.update(definition="permit-review", purpose=PURPOSE)
    grant["subjects"][0]["role"] = "application"
    profile["grants"] = [grant]
    profiles[PROFILE] = profile
    return project

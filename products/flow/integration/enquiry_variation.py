# SPDX-License-Identifier: Apache-2.0
"""Start from an existing native definition and vary the public names and result shape."""
import json
import shutil

from projects import read, write


def policy(root):
    path = root / "casework/casework.yaml"
    model = read(path)
    inspection = model["reviewPolicies"]["premises_inspection"]
    inspection["version"] = "23"
    inspection["outcomes"]["recorded"] = inspection["outcomes"].pop("inspected")
    inspection["outcomes"]["no-access"] = inspection["outcomes"].pop("no-visit")
    inspection["resultSchema"]["properties"]["comment"] = dict(type="string", minLength=1, maxLength=64)
    write(path, model)


def sources(root, source):
    """Use the ordinary exporter on a new set of mappings. No provider JSON is copied."""
    author = root / "author"
    p = author / "examples" / source.name
    shutil.copytree(source, p, ignore=shutil.ignore_patterns("providers"))
    mappings = author / "mappings" / source.name
    shutil.copytree(source.parents[1] / "mappings" / source.name, mappings)
    mapping = mappings / "casework.json"
    rules = read(mapping)
    ops = rules["operations"]
    ops["survey"] = ops.pop("ask")
    [rule] = ops["survey"]
    contract = rule["contract"]
    contract["settings"]["version"] = "23"
    contract["origins"]["permitNumber"] = contract["origins"].pop("registrationNumber")
    rule["inputs"] = {"permitNumber": "registrationNumber"}
    rule["outputs"]["safetyStatus"] = rule["outputs"].pop("finding")
    # This business alias is unrelated to the protected owner clock.
    rule["outputs"]["completedAt"] = "comment"
    mapping.write_text(json.dumps(rules))
    path = p / "flow.yaml"
    manifest = read(path)
    manifest["connections"]["inspectors"] = manifest["connections"].pop("offices")
    manifest["processes"]["enquiry"]["asService"]["products"] = ["register", "inspectors"]
    write(path, manifest)
    path = p / "processes/service.bpmn"
    path.write_text(path.read_text().replace("offices.ask", "inspectors.survey")
                    .replace('policy="premises_inspection" version="1"', 'policy="premises_inspection" version="23"')
                    .replace('name="registrationNumber"', 'name="permitNumber"'))
    for path in (p / "examples").glob("*.json"):
        example = read(path)
        call = example["expect"]["calls"][-1]
        call["operation"] = "inspectors.survey"
        call["values"]["permitNumber"] = call["values"].pop("registrationNumber")
        response = example["responses"]["inspect"]
        if "finding" in response:
            response["safetyStatus"] = response.pop("finding")
            response["completedAt"] = "Private site note"
        path.write_text(json.dumps(example))
    return p


def configure(config):
    provider = config["providers"]["inspectors"] = config["providers"].pop("offices")
    operations = provider["operations"]
    operations["survey"] = operations.pop("ask")
    [variant] = operations["survey"]["variants"]
    human = variant["human"]
    human["display"]["registrationNumber"] = "permitNumber"
    human["results"].update(finding="safetyStatus", comment="completedAt")
    outcomes = human["outcomes"]
    outcomes["recorded"] = outcomes.pop("inspected")
    outcomes["no-access"] = outcomes.pop("no-visit")


def answer(index):
    if index == 2:
        return dict(type="answer", outcome="no-access")
    result = dict(inspectedOn="2027-01-10", finding="clear" if index == 0 else "blocked")
    if index == 0:
        result["comment"] = "Private site note"
    return dict(type="answer", outcome="recorded", result=result)

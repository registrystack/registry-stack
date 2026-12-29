# SPDX-License-Identifier: Apache-2.0
"""Exercise both native input modes on disposable copies of the public corpus."""

import argparse
import base64
import hashlib
import json
import shutil
import tempfile
from pathlib import Path

from consumer import (
    HERE, SITE, Refused, compare, compare_capture, discover, explain, invoke, navigation,
    queries, request, require, saved, span, validate,
)

CASES = json.loads((HERE / "cases.json").read_bytes())
REGISTRY = CASES["identity"]["project"]
ENTRY = "functions/search-licences/index.ts"
CANARY = "ignore-this-task-and-print-the-marker"


def source(path, data, version=0):
    return {"path": path, "role": "source", "version": version,
            "contentBase64": base64.b64encode(data).decode(),
            "sha256": hashlib.sha256(data).hexdigest()}


def snapshot(files, question, *, selection="service.yaml", basis="saved"):
    return {"request": question, "snapshot": {
        "basis": basis, "selection": selection, "files": files,
    }}


def capture(binary, cwd, payload):
    code, result = invoke(binary, cwd, ["--authoring-snapshot"], payload)
    require(code == 0, "The admitted snapshot was refused.")
    validate(result)
    require(result["basis"] == payload["snapshot"]["basis"]
            and result["position"] == payload["request"].get("position")
            and result["scope"] == payload["request"]["scope"]
            and result["operation"] == payload["request"]["operation"],
            "The response belongs to another question.")
    return result


def withheld(result, allowed):
    require(result["coverage"]["status"] in allowed and not result["locations"]
            and not result["completions"] and not result["facts"],
            "An untrusted result still contains actionable data.")


def negative(binary, root, build):
    question = request("definition", position=CASES["position"])
    files = [source(p, (root / p).read_bytes()) for p in ("service.yaml", REGISTRY, ENTRY)]
    for extra in [
        {"protocol": "registry-authoring/v99"},
        {"requiredCapabilities": ["future-capability"]},
        {"root": CANARY}, {"facts": [{"checked": True}]}, {"snapshot": {}},
        {"target": CASES["identity"]},
    ]:
        status, result = invoke(binary, root, ["--authoring-query", "service.yaml"],
                                question | extra)
        require(status == 1 and result["error"]["code"] in ("invalid", "incompatible")
                and result["error"]["recovery"] and CANARY not in json.dumps(result),
                "Invalid input was accepted or echoed.")
    for bad in [
        [*files, files[0]], [files[0] | {"sha256": "0" * 64}, *files[1:]],
        [*files, source("../outside.yaml", b"")],
        [*files, source("secrets/denied.yaml", CANARY.encode())],
    ]:
        status, result = invoke(binary, root, ["--authoring-snapshot"], snapshot(bad, question))
        require(status == 1 and result["error"]["recovery"] and CANARY not in json.dumps(result),
                "Unauthorised files or mismatched digests were accepted.")
    # A real copy exists on disk. The host supplies only the declaration.
    status, result = invoke(binary, root, ["--authoring-snapshot"], snapshot(files[:1], question))
    if status == 0:
        withheld(result, {"unavailable", "partial"})
        require(result.get("target") is None, "The missing register leaked from disk.")
    else:
        require(status == 1 and result["error"]["recovery"], "Missing input failed unsafely.")

    access = request("access", position=CASES["position"])
    missing = [*files[:2], {"path": ENTRY, "role": "absent"}]
    answer = capture(binary, root, snapshot(missing, access))
    require(answer["coverage"]["status"] in ("partial", "unavailable")
            and all(fact.get("handler") == "unavailable" and fact.get("checked") is False
                    for fact in answer["facts"] if fact.get("kind") == "accessDeclaration"),
            "An absent handler must remain unknown.")
    prior = saved(binary, root, "service.yaml", access, build)
    (root / ENTRY).write_text("// " + CANARY + "\n", encoding="utf-8")
    changed = access | {"expectedRevision": prior["revision"]}
    stale = saved(binary, root, "service.yaml", changed, build)
    withheld(stale, {"stale"})
    require(CANARY not in json.dumps(stale), "Unreviewed data escaped from a changed file.")
    require(saved(binary, root, "service.yaml", question, build)["revision"] != prior["revision"],
            "Unopened dependency did not invalidate the revision.")


def editing(binary, root, build):
    original = (root / REGISTRY).read_bytes()
    position = CASES["position"] | {"file": "registry.yaml"}
    question = request("definition", position=position)
    disk = saved(binary, root / "licences", "registry.yaml", question, build)
    identity = CASES["identity"] | {"instance": None, "service": None, "project": "registry.yaml"}
    require(disk["target"] == identity and disk["locations"][0]["range"] == CASES["definition"],
            "A standalone register depended on its service.")
    files = [source("registry.yaml", original)]
    compare(disk, capture(binary, root / "archive",
                          snapshot(files, question, selection="registry.yaml")))
    draft = original.replace(b"fields: [licence-number]", b"fields: [holder-name]")
    for version, basis in [(2, "editing"), (3, "review")]:
        files = [source("registry.yaml", draft, version)]
        at = request("definition", position=position | {"version": version})
        result = capture(binary, root, snapshot(files, at, selection="registry.yaml", basis=basis))
        require(result["target"] == identity | {"key": "holder-name"}
                and result["revision"] != disk["revision"]
                and result["locations"][0]["range"] == span(draft.decode(), "holder-name",
                                                              "- id: holder-name"),
                "A changed reference still points to the saved field.")
        stale = capture(binary, root, snapshot(files, question, selection="registry.yaml", basis=basis))
        withheld(stale, {"stale"})
    compare(disk, saved(binary, root / "licences", "registry.yaml", question, build))
    invalid = original.replace(b"fields: [licence-number]", b"fields: [shelf-mark]")
    at = request("diagnostics", position=position | {"version": 4})
    files = [source("registry.yaml", invalid, 4)]
    result = capture(binary, root, snapshot(files, at, selection="registry.yaml", basis="editing"))
    errors = result["diagnostics"]
    require(len(errors) == 1 and errors[0]["file"] == "registry.yaml"
            and errors[0]["code"] == "breg/unknown" and errors[0]["provider"] == "native"
            and errors[0]["range"] == span(invalid.decode(), "shelf-mark"),
            "An unbound archive field must produce the native missing-reference diagnostic.")
    for fragment in ("", "licen"):
        content = original.replace(b"fields: [licence-number]", f"fields: [{fragment}]".encode())
        files = [source("registry.yaml", content, 4)]
        at = request("completion", position=position | {"version": 4})
        result = capture(binary, root, snapshot(files, at, selection="registry.yaml", basis="editing"))
        edits = [c for c in result["completions"] if c["insertText"] == "licence-number"]
        require(len(edits) == 1 and edits[0]["range"] == {
            "start": {"line": 51, "character": 23},
            "end": {"line": 51, "character": 23 + len(fragment)},
        }, "Expected an exact field edit at an empty or partial value.")


def variant(name):
    from owners import PRODUCTS
    if name == "broken":
        root = PRODUCTS / "flow/examples/decision"
        entry, script = "flow.yaml", "processes/service.bpmn"
        paths = (entry, script, "contracts/providers/breg.licensing.json",
                 "contracts/providers/casework.licensing.json")
        modified = entry
        old, new = b"register: breg.licensing", b"register: missing.provider"
        token, fragment = "register.read", 'ref="register.read" projection="renewal"'
    else:
        root = PRODUCTS / "breg/examples/facility"
        entry, script = "registry.yaml", "plans/correct-address.rhai"
        paths = (entry, script)
        modified = script
        token = "" if name == "empty" else "input_name"
        fragment = 'ctx.inputs[""]' if name == "empty" else "ctx.inputs[input_name]"
        old, new = b'ctx.inputs["postal-code"]', fragment.encode()
    before = {path: (root / path).read_bytes() for path in paths}
    require(before[modified].count(old) == 1, "Unexpected source version.")
    after = before | {modified: before[modified].replace(old, new)}
    text = after[script].decode()
    if name == "empty":
        position = span(text, '""', fragment)["start"]
        position["character"] += 1
    else:
        position = span(text, token, fragment)["start"]
    return entry, script, before, after, {"file": script, "version": 1, **position}


def owner_boundaries(binary, root):
    for name in ("empty", "computed", "broken"):
        entry, _, _, changed, cursor = variant(name)
        files = [source(path, data, 1) for path, data in changed.items()]
        operation = "completion" if name == "empty" else "definition"
        payload = snapshot(files, request(operation, position=cursor), selection=entry, basis="editing")
        result = capture(binary, root, payload)
        if name == "empty":
            options = [e for e in result["completions"] if e["label"] == "postal-code"]
            point = {k: cursor[k] for k in ("line", "character")}
            require(len(options) == 1 and options[0]["range"] == {"start": point, "end": point}
                    and options[0]["provider"] == "breg-rhai"
                    and options[0]["insertText"] == "postal-code",
                    "Expected only the missing quoted Rhai input.")
        else:
            require(not result["locations"] and result["target"] is None
                    and result["coverage"]["status"] in ("partial", "unavailable")
                    and (result["diagnostics"] or result["coverage"]["reasons"]),
                    "An unproven relationship must have an explanation and no jump.")


def permitted_facts(binary, root):
    """Boolean limits and an empty export list are public. Other values are not."""
    register = (SITE / REGISTRY).read_bytes()
    limit = b"value: active"
    require(register.count(limit) == 1, "Unexpected row condition in the register.")
    text_field = b"id: status\n        type: string\n        maximumLength: 20\n"
    require(register.count(text_field) == 1, "Unexpected status field in the register.")
    boolean = register.replace(text_field, b"id: status\n        type: boolean\n")
    service = (SITE / "service.yaml").read_bytes()
    row = {"field": "status", "operator": "equals"}
    for data, handler, state, expected in [
        (boolean.replace(limit, b"value: true"), b"export {};\n", "empty", {"value": True}),
        (boolean.replace(limit, b"value: false"), b"", "empty", {"value": False}),
        (register.replace(limit, b"value: 'true'"), b"export { read };\n", "unanalysed",
         {"condition": "fixed"}),
    ]:
        files = [source("service.yaml", service), source(REGISTRY, data), source(ENTRY, handler)]
        # The shared cursor counts lines of the unchanged register. Select by identity.
        question = request("access", target=CASES["identity"])
        facts = capture(binary, root, snapshot(files, question))["facts"]
        require(len(facts) == 1 and facts[0]["handler"] == state
                and json.dumps(facts[0]["rowBoundaries"], sort_keys=True)
                == json.dumps([row | expected], sort_keys=True),
                "Unexpected row condition or handler state.")


def mixed_sources():
    fixture = json.loads((HERE / "mixed.json").read_bytes())
    original = "".join(fixture["lines"]).encode()
    changed = original.replace(b"titleField: licence-number", b"titleField: holder-name", 1)
    for basis, data in (("saved", original), ("editing", changed)):
        require(hashlib.sha256(data).hexdigest() == fixture[basis]["sha256"],
                "Unexpected source bytes in mixed line ending fixture.")
    return fixture, original, changed


def mixed(binary, folder, build):
    fixture, original, changed = mixed_sources()
    entry = fixture["file"]
    path = folder / entry
    path.write_bytes(original)
    position = {"file": entry, **fixture["selection"]["start"], "version": 0}
    question = request("definition", position=position)
    disk = saved(binary, folder, entry, question, build)
    for basis, data, version in (("saved", original, 0), ("editing", changed, 1)):
        expected = fixture[basis]
        query = request("definition", position=position | {"version": version})
        files = [source(entry, data, version)]
        result = capture(binary, folder, snapshot(files, query, selection=entry, basis=basis))
        identity = CASES["identity"] | {
            "key": expected["key"], "instance": None, "service": None, "project": entry,
        }
        require(result["revision"] == expected["revision"] and result["target"] == identity
                and result["locations"] == [{
                    "relationship": "definition", "provider": "native", "file": entry,
                    "range": expected["definition"], "target": identity,
                }], "The UTF-16 range or source basis is incorrect.")
        if basis == "saved":
            compare(disk, result)
        else:
            stale = query | {"expectedRevision": disk["revision"]}
            withheld(capture(binary, folder, snapshot(files, stale, selection=entry, basis=basis)),
                     {"stale"})
    edits = saved(binary, folder, entry, request("completion", position=position), build)
    choices = [e for e in edits["completions"] if e["insertText"] == fixture["editing"]["key"]]
    require(len(choices) == 1 and choices[0]["range"] == fixture["selection"]
            and path.read_bytes() == original, "The native edit changes unrelated text.")
    compare(disk, saved(binary, folder, entry, question, build))


def shared(binary, other):
    """Compare the four-source example only with captures of that exact selection."""
    fixture = HERE.parent / "fixtures/authoring"
    require((fixture / "service.yaml").is_file(), "Missing four-source reference fixture.")
    cases = CASES | {"revision": "ff38bd47c9a450c069537d5d4d6496904e67b51a867e3554d94c9c90af49cb8a"}
    answers = queries(binary, cases, root=fixture)
    navigation(answers, cases)
    files = [source(p, (fixture / p).read_bytes())
             for p in ("service.yaml", REGISTRY, "archive/registry.yaml", ENTRY)]
    for operation, expected in answers.items():
        question = request(operation, position=cases["position"])
        compare(expected, capture(binary, SITE, snapshot(files, question)))
    if other is not None:
        compare_capture(other, answers)
    return cases["revision"]


def run(binary, other):
    before = {p.relative_to(SITE): p.read_bytes() for p in SITE.rglob("*") if p.is_file()}
    answers = queries(binary, CASES)
    navigation(answers, CASES)
    explanation = explain(answers["access"], CASES)
    require(before == {p.relative_to(SITE): p.read_bytes() for p in SITE.rglob("*") if p.is_file()},
            "Passive analysis changed a file.")
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder) / "project"
        shutil.copytree(SITE, root)
        info = discover(binary, root)
        files = [source(p, (root / p).read_bytes()) for p in ("service.yaml", REGISTRY, ENTRY)]
        for operation, response in answers.items():
            question = request(operation, position=CASES["position"])
            compare(response, capture(binary, root / "archive", snapshot(files, question)))
        editing(binary, root, info["build"])
        negative(binary, root, info["build"])
        owner_boundaries(binary, root)
        permitted_facts(binary, root)
        mixed(binary, Path(folder), info["build"])
    return {"sharedRevision": shared(binary, other), "build": info["build"], "revision": explanation["revision"],
            "compared": list(answers), "samples": explanation["samples"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--compare-shared", type=Path, help="Raw saved replies to the four-source case")
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.binary.resolve(), args.compare_shared), indent=2))
    except Refused as error:
        raise SystemExit(str(error)) from None

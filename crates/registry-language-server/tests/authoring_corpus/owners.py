# SPDX-License-Identifier: Apache-2.0
"""Query supported owner destinations on public test projects, without executing them."""

import argparse
import asyncio
import json
import tempfile
from dataclasses import dataclass
from pathlib import Path

from consumer import HERE, Refused, compare, discover, request, require, saved, span
from exercise import capture, snapshot, source, withheld
from measure import stdio

PRODUCTS = HERE.parents[3] / "products"


@dataclass(frozen=True)
class Example:
    name: str
    root: Path
    entry: str
    file: str
    fragment: str
    token: str
    destination: str
    product: str
    line: int | None = None
    kind: str | None = None
    container: str | None = None
    declaration: str | None = None

    def cursor(self):
        text = (self.root / self.file).read_bytes().decode()
        start = span(text, self.token, self.fragment)["start"]
        return {"file": self.file, **start, "version": 0}

    def expected_range(self):
        if self.line is not None:
            line = (self.root / self.destination).read_bytes().decode().splitlines()[self.line]
            expected = span(line, self.declaration or self.token)
            for point in expected.values():
                point["line"] = self.line
            return expected
        if self.product in ("notifications", "document-generation"):
            # File destinations use an empty range at the start of the file.
            return {end: {"line": 0, "character": 0} for end in ("start", "end")}
        return None

    async def legacy(self, binary):
        async with stdio(binary, self.root, [self.root]) as (info, _, send):
            path = self.root / self.file
            document = {"uri": path.as_uri()}
            await send("textDocument/didOpen", {"textDocument": document | {
                "languageId": "yaml", "version": 1, "text": path.read_bytes().decode(),
            }}, notify=True)
            cursor = self.cursor()
            result = await send("textDocument/definition", {
                "textDocument": document, "position": {k: cursor[k] for k in ("line", "character")},
            })
            require(result == [{"uri": (self.root / self.destination).as_uri(),
                                "range": self.expected_range()}], "Wrong stdio destination.")
            return {"build": info["serverInfo"]["version"], "destination": self.destination,
                    "range": self.expected_range()}

    def query(self, binary, build):
        question = request("definition", position=self.cursor())
        result = saved(binary, self.root, self.entry, question, build)
        if self.product == "document-generation":
            # Disk discovery admits only the asset name. The host owns this
            # synthetic template and can supply its exact source separately.
            withheld(result, {"unavailable"})
            require(result["target"] is None, "A name-only template became navigable.")
            disk_revision = result["revision"]
            files = [source(path, (self.root / path).read_bytes())
                     for path in (self.entry, self.destination)]
            files.append({"path": "schemas/note.json", "role": "asset"})
            result = capture(binary, HERE, snapshot(files, question, selection=self.entry))
            require(result["build"] == build and result["revision"] != disk_revision,
                    "The admitted template must change the capture revision.")
        target = result["target"]
        locations = result["locations"]
        status = result["coverage"]["status"]
        require(status in ("complete", "partial") and target and target["product"] == self.product
                and len(locations) == 1 and locations[0]["file"] == self.destination
                and locations[0]["target"] == target and locations[0]["provider"]
                and locations[0]["relationship"] == "definition",
                "No unique evidenced destination.")
        if self.kind:
            require(target["kind"] == self.kind and target["key"] == (self.declaration or self.token)
                    and target["container"] == self.container, "Wrong native identity.")
        if self.expected_range() is not None:
            require(locations[0]["range"] == self.expected_range(), "Destination token differs.")
        provider = "breg-rhai" if self.file.endswith(".rhai") else "native"
        require(locations[0]["provider"] == provider, "Wrong definition provider.")
        if self.product == "flow":
            require(status == "partial", "Flow declarations alone cannot prove eligibility.")
        return result


def examples(folder):
    # Two files have the same display name and key. Their products and versions differ.
    files = {
        "mail/notifications.yaml": """apiVersion: id.registrystack.org/formats/notifications/project/v1alpha1
kind: NotificationsProject
templates: [{id: note, version: '1'}]
""",
        "mail/templates/note/1/template.yaml": "channel: email\nlocales: [en]\nparts: [text]\n",
        "mail/templates/note/1/en/text.j2": "Note",
        "mail/templates/note/1/schema.json": "{}",
        "mail/templates/note/1/sample.json": "{}",
        "pdf/document-generation.yaml": """apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1
kind: DocumentGenerationProject
project: {id: forms, version: '1'}
documentTypes:
  - id: note
    version: 2
    entryFile: templates/note.typ
    schemaFile: schemas/note.json
""",
        "pdf/templates/note.typ": '#text("Note")',
        "pdf/schemas/note.json": "{}",
    }
    for path, data in files.items():
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_text(data, encoding="utf-8")
    facility = PRODUCTS / "breg/examples/facility"
    script = "plans/correct-address.rhai"
    return [
        Example("Rhai " + kind, facility, "registry.yaml", script, fragment, token,
                "registry.yaml", "breg", line, kind, container)
        for kind, fragment, token, line, container in [
            ("action-input", 'ctx.inputs["postal-code"]', "postal-code", 340, "correct-address"),
            ("field", '"postal-code": postal_code', "postal-code", 113, "facility"),
            ("action-effect", 'id: "facility-address"', "facility-address", 350, "correct-address"),
            ("action-refusal", 'code: "invalid-postal-code"', "invalid-postal-code", 356, "correct-address"),
        ]
    ] + [
        Example("Renewal action declaration", PRODUCTS / "platform/examples/service-previews/medical-renewal",
                "service.yaml", "project/registry.yaml", "\n  renew:\n", "renew",
                "project/registry.yaml", "breg", 201),
        Example("Flow Decision", PRODUCTS / "flow/examples/decision", "flow.yaml",
                "processes/service.bpmn", 'ref="register.read" projection="company"', "register.read",
                "contracts/providers/breg.licensing.json", "flow", 34, "operation", "breg.licensing", "read"),
        Example("Standalone Quote", PRODUCTS / "flow/examples/quote", "flow.yaml",
                "processes/quote.bpmn", 'ref="fee_band"', "fee_band",
                "decisions/fee_band.dmn", "flow", 2),
        Example("Casework policy", PRODUCTS / "casework/examples/standalone-decision",
                "casework.yaml", "casework.yaml", "reviewPolicies: [decision]", "decision",
                "casework.yaml", "casework", 26),
        Example("Evidence derivation", PRODUCTS / "evidence/examples/standalone", "evidence.yaml",
                "evidence.yaml", "derivation: derive-adult-status", "derive-adult-status",
                "evidence.yaml", "evidence", 14),
        Example("Notifications Note 1", folder / "mail", "notifications.yaml", "notifications.yaml",
                "id: note", "note", "templates/note/1/template.yaml", "notifications"),
        Example("Document Generation Note 2", folder / "pdf", "document-generation.yaml", "document-generation.yaml",
                "entryFile: templates/note.typ", "templates/note.typ", "templates/note.typ", "document-generation"),
    ]


def run(binary, legacy=False, other=None):
    build = None if legacy else discover(binary, HERE)["build"]
    comparison = json.loads(other.read_bytes()) if other else None
    results = {}
    with tempfile.TemporaryDirectory() as temp:
        cases = examples(Path(temp))
        if comparison is not None:
            require(isinstance(comparison, dict) and comparison.keys() == {c.name for c in cases},
                    "Different owner case sets.")
        for case in cases:
            try:
                if legacy:
                    if not case.file.endswith(".yaml"):
                        continue
                    output = asyncio.run(asyncio.wait_for(case.legacy(binary), 30))
                    results[case.name] = output
                    build = output["build"]
                    continue
                reply = case.query(binary, build)
                if comparison is not None:
                    compare(reply, comparison[case.name])
                results[case.name] = {"status": reply["coverage"]["status"],
                                      "mode": "snapshot" if case.product == "document-generation" else "disk",
                                      "provider": reply["locations"][0]["provider"],
                                      "revision": reply["revision"]}
                if case.product == "document-generation":
                    results[case.name]["nameOnlyDiskStatus"] = "unavailable"
            except (Refused, ValueError, KeyError, TypeError, TimeoutError):
                results[case.name] = {"status": "unverified"}
    print(json.dumps({"build": build, "transport": "stdio" if legacy else "v1", "cases": results}, indent=2))
    return int(any(item.get("status") == "unverified" for item in results.values()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--stdio", action="store_true", help="Check the five legacy YAML destinations only")
    options.add_argument("--compare", type=Path, help="Raw v1 definition replies keyed by case name")
    args = parser.parse_args()
    try:
        raise SystemExit(run(args.binary.resolve(), args.stdio, args.compare))
    except Refused as error:
        raise SystemExit(str(error)) from None

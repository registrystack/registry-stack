# SPDX-License-Identifier: Apache-2.0
"""Install one reviewed wait under two names in unrelated hosted services."""

import argparse
import hashlib
import os
import tempfile
from pathlib import Path
from xml.dom.minidom import parse

import occurrences
import register_runs
from licensing import report
from projects import read, write


def adopt(flow, source, destination, supply, alias):
    """Use public CLI output, local import and the existing BPMN interchange."""
    [path] = (source / "processes").glob("*.bpmn")
    doc = parse(str(path))
    [process] = doc.getElementsByTagName("process")
    [start] = doc.getElementsByTagName("startEvent")
    [first] = [edge for edge in process.getElementsByTagName("sequenceFlow")
               if edge.getAttribute("sourceRef") == start.getAttribute("id")]
    call = doc.createElement("callActivity")
    call.setAttribute("id", "release_window")
    call.setAttribute("calledElement", alias)
    edge = doc.createElement("sequenceFlow")
    edge.setAttribute("id", "released")
    edge.setAttribute("sourceRef", "release_window")
    edge.setAttribute("targetRef", first.getAttribute("targetRef"))
    first.setAttribute("targetRef", "release_window")
    process.insertBefore(call, first)
    process.appendChild(edge)
    path.write_text(doc.documentElement.toxml()+"\n")
    for example in (source / "examples").glob("*.json"):
        body = read(example)
        body["events"].insert(0, {"advanceSeconds": 4})
        write(example, body)
    report(flow, "procedure", "import", source, "--source", supply, "--process", "pause",
           "--alias", alias, "--output", destination)
    pin = read(destination / "flow.yaml")["imports"][alias]
    assert (destination / pin["file"]).read_bytes() == supply.read_bytes()
    result = report(flow, "test", destination)
    assert result["digest"] == report(flow, "review", destination)["review"]["digest"]
    print(alias, pin["digest"], result["digest"], flush=True)
    return destination


def warehouse(flow, root, supply):
    """Select by-key settlement on the hand-authored inventory contracts."""
    paths = Path("examples/inventory")
    source = root / "transfer"
    for path in ["flow.yaml", "contracts/providers/breg.inventory.json",
                 "contracts/providers/service.inventory.json", "examples/transfer.json"]:
        doc = occurrences.versioned(paths / path)
        if path.endswith("breg.inventory.json"):
            for action in doc["operations"]["action"]:
                action["recovery"]["settlement"] = "by-key"
        if path.startswith("examples/"):
            replies = doc.pop("responses")
            doc["events"] = [dict(step=c["step"], response=replies[c["step"]])
                             for c in doc["expect"]["calls"]]
        write(source / path, doc)
    process = Path("processes/transfer.bpmn")
    (source / process).parent.mkdir()
    (source / process).write_bytes((occurrences.FLOW / paths / process).read_bytes())
    return adopt(flow, source, root / "inventory", supply, "dispatch_hold")


def exercise(args):
    with tempfile.TemporaryDirectory(prefix="flow-reuse-") as private:
        root = Path(private)
        flow = args.bin_dir / "flow"
        executables = [flow, args.bin_dir / "flow-host"]

        def digests():
            result = []
            for p in executables:
                with p.open("rb") as binary:
                    result.append(hashlib.file_digest(binary, "sha256").hexdigest())
            return result

        before = digests()
        supply = root / "reviewed.flowpkg"
        child = occurrences.FLOW / "examples/notice-period"
        report(flow, "test", child)
        report(flow, "procedure", "export", child, "--output", supply)
        inventory = warehouse(flow, root, supply)
        if not args.offline:
            register_runs._exercise_register(args, "inventory", project=inventory)
            assert digests() == before
            occurrences.exercise_conditional(
                args, prepare=lambda project: adopt(flow, project, root / "licences", supply, "notice"))
            assert digests() == before
            print("Both installed services used flow and flow-host", *before, flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, required=True)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    args.flow_bin_dir = args.bin_dir
    args.recovery = False
    args.expected_digest = None
    exercise(args)

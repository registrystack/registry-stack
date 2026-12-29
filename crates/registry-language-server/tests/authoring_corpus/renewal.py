# SPDX-License-Identifier: Apache-2.0
"""Follow saved Medical renewal calls through the built Node and native tools."""

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from consumer import HERE, PROTOCOL, Refused, discover, invoke, request, require, saved, span
from exercise import source, withheld

CLIENT = HERE.parents[3] / "clients/typescript"
EXAMPLE = HERE.parents[3] / "products/platform/examples/service-previews/medical-renewal"
SERVICE = "service.yaml"
PROJECT = "project/registry.yaml"
ENTRY = "functions/renew/index.ts"
HELPER = "functions/renew/helper.js"
DEPENDENCIES = (SERVICE, PROJECT, "project/plans/issue.rhai", "project/plans/renew.rhai")
SCRIPTS = (ENTRY, "functions/renew/renew.ts", "web/src/renewal-date.ts", HELPER)
JAVASCRIPT = b"""/**
 * @param {import("@registrystack/client/functions").FunctionContext<"renew">} ctx
 */
export function submit(ctx) {
  const { licences } = ctx.asCaller
  return licences.invoke("renew", { licenceId: "id", newExpiresOn: "2030-01-01" },
    { preconditions: { licenceId: { ifMatch: "revision" } } })
}
"""


def read(root):
    # The test host selects the files. No request can add a path or supply code.
    return {name: (root / name).read_bytes() for name in DEPENDENCIES + SCRIPTS}


def basis(files, build):
    hashes = {name: hashlib.sha256(files[name]).hexdigest() for name in DEPENDENCIES}
    return {"service": SERVICE, "serviceDigest": hashes.pop(SERVICE),
            "dependencies": hashes, "generatorVersion": build}


def node_tool(node, name, payload):
    child = subprocess.run(
        [node, "--max-old-space-size=384", CLIENT / "dist" / name], cwd=CLIENT, env={},
        input=json.dumps(payload | {"version": 1}).encode(), capture_output=True, timeout=20, check=False,
    )
    require(child.returncode == 0 and not child.stderr and len(child.stdout) <= 8 * 1024 * 1024,
            "Build the matching TypeScript client and check the Node version.")
    return json.loads(child.stdout)


def definition(result, before, current, revision):
    # Native discovery includes the entry point but not every imported helper.
    require(current == before and result.get("coverage") == "complete" and result.get("target"),
            "The saved call changed or its target is uncertain.")
    return request("definition", target=result["target"], expectedRevision=revision)


def exercise(binary, node, root):
    build = discover(binary, root)["build"]
    before = read(root)
    revision = saved(binary, root, SERVICE, request("symbols"), build)["revision"]
    capture = [source(path, before[path]) for path in sorted(DEPENDENCIES)]
    code, plan = invoke(binary, root, ["--authoring-prepare"], {
        "protocol": PROTOCOL, "snapshot": {"selection": SERVICE, "basis": "saved", "files": capture},
    })
    digest = hashlib.sha256((PROTOCOL + "\0" + SERVICE + "\0").encode())
    for file in capture:
        digest.update(file["path"].encode() + b"\0\1" + bytes.fromhex(file["sha256"]))
    require(code == 0 and plan["build"] == build and plan["service"] == SERVICE
            and plan["revision"] == digest.hexdigest() and plan["dependencies"] == sorted(DEPENDENCIES),
            "The prepared declarations do not match the selected sources.")
    declarations = node_tool(node, "function-declarations-cli.js", {
        "basis": basis(before, build), "registers": plan["registers"],
        "functions": plan["functions"], "products": plan["products"],
    })
    scripts = {path: before[path].decode() for path in SCRIPTS}
    registry = before[PROJECT].decode()
    destinations = {}
    for path in (ENTRY, HELPER):
        for kind, key, use, token, declaration in (
            ("register", "licences", "{ licences } = ctx.asCaller", "licence-registry", "id: licence-registry\n"),
            ("action", "renew", 'licences.invoke("renew"', "renew", "\n  renew:\n"),
        ):
            location = span(scripts[path], key, use)["start"]
            position = {"file": path, "version": 0, **location}
            query = {"files": scripts, "declarations": declarations, "position": position,
                     "expected": basis(read(root), build)}
            result = node_tool(node, "function-provider.js", query)
            question = definition(result, before, read(root), revision)
            prefix = scripts[path][:scripts[path].index(use) + use.index(key)]
            require(result["range"] == {"start": len(prefix.encode("utf-16-le")) // 2, "length": len(key)},
                    "The provider selected a different call token.")
            reply = saved(binary, root, SERVICE, question, build)
            target = result["target"]
            require(read(root) == before and target == reply["target"] == {
                "product": "breg", "service": SERVICE, "project": PROJECT, "instance": "licences",
                "kind": kind, "key": key, "module": None, "container": None,
            }, "The resolved identity differs from the saved binding.")
            require(reply["coverage"]["status"] in ("complete", "partial") and len(reply["locations"]) == 1,
                    "No unique saved definition.")
            site = reply["locations"][0]
            require(site["target"] == target and site["provider"] == "native" and site["file"] == PROJECT
                    and site["relationship"] == "definition" and site["range"] == span(registry, token, declaration),
                    "Wrong native definition token.")
            destinations[kind] = site

    # A change outside native discovery still invalidates the host's result.
    (root / HELPER).write_bytes(before[HELPER] + b"// updated\n")
    try:
        definition(result, before, read(root), revision)
    except Refused:
        pass
    else:
        raise Refused("A changed helper retained its destination.")
    (root / HELPER).write_bytes(before[HELPER])
    (root / SERVICE).write_bytes(before[SERVICE].replace(b"    asCaller: [licences]\n", b""))
    stale = node_tool(node, "function-provider.js", query | {"expected": basis(read(root), build)})
    require(stale.get("coverage") == "stale" and "target" not in stale,
            "The provider retained a stale binding.")
    withheld(saved(binary, root, SERVICE, question, build), {"stale"})
    return {"build": build, "basis": "saved", "revision": revision, "sources": [ENTRY, HELPER],
            "definitions": destinations, "changedHelper": "withheld", "changedBinding": "stale"}


def run(binary):
    node = shutil.which("node")
    require(node, "Select Node 24 and build the TypeScript client.")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        for path in DEPENDENCIES + SCRIPTS:
            destination = root / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(JAVASCRIPT if path == HELPER else (EXAMPLE / path).read_bytes())
        return exercise(binary, Path(node).resolve(), root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    try:
        print(json.dumps(run(parser.parse_args().binary.resolve()), indent=2))
    except Refused as error:
        raise SystemExit(str(error)) from None
    except (KeyError, TypeError, ValueError, OSError, subprocess.TimeoutExpired):
        raise SystemExit("Check the built tools and the Medical renewal fixture.") from None

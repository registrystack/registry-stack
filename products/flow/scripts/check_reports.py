#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check shipped examples and actual command output against the public schemas."""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from jsonschema import Draft202012Validator

FLOW = Path(__file__).resolve().parents[1]


def validators(name: str) -> dict[str, Draft202012Validator]:
    versions = {}
    for suffix in ("", ".v1alpha2"):
        path = FLOW / "generated/authoring" / f"{name}{suffix}.schema.json"
        schema = json.loads(path.read_bytes())
        Draft202012Validator.check_schema(schema)
        versions[schema["properties"]["apiVersion"]["const"]] = Draft202012Validator(schema)
    return versions


def validate(body: object, versions: dict[str, Draft202012Validator]) -> None:
    version = body.get("apiVersion") if isinstance(body, dict) else None
    if not isinstance(version, str) or version not in versions:
        raise ValueError("Missing or unsupported Flow apiVersion for this document")
    versions[version].validate(body)


def check_build_identity(tools: Path) -> str:
    """The offline checker and both installed hosts must name the same build."""
    version = ""
    for binary in ("flow", "flow-runtime", "flow-host"):
        result = subprocess.run(
            [tools / binary, "--version"], capture_output=True, text=True, check=True
        )
        if binary == "flow":
            version = result.stdout.removeprefix("flow ").strip()
        if result.stderr or len(version.split()) != 1 or result.stdout != f"{binary} {version}\n":
            raise ValueError(f"{binary} must report its command name and the same version as flow")
    return version


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    tools = parser.parse_args().bin_dir.resolve()
    version = check_build_identity(tools)
    reports = validators("report")
    examples = validators("example")

    def check(binary: str, *args: str, code: int = 0) -> None:
        result = subprocess.run(
            [tools / binary, *args, "--format", "json"], capture_output=True, check=False
        )
        if result.returncode != code or result.stderr:
            raise RuntimeError(f"{binary} {args} exited {result.returncode} or wrote to stderr")
        body = json.loads(result.stdout)
        validate(body, reports)
        if body["version"] != version:
            raise ValueError(f"{binary} {args} reported a different build than --version")
        if body["ok"] != (code == 0) or (code and not body["diagnostics"]):
            raise ValueError(f"{binary} {args} did not report the expected outcome")

    for sample in sorted((FLOW / "examples/ctl-report").glob("*.json")):
        validate(json.loads(sample.read_bytes()), reports)

    projects = sorted((FLOW / "examples").glob("*/flow.yaml"))
    if not projects:
        raise ValueError("No Flow projects found")
    for project in projects:
        for sample in sorted((project.parent / "examples").glob("*.json")):
            validate(json.loads(sample.read_bytes()), examples)
        check("flow", "check", str(project.parent))

    # These reports contain a direct mapping expanded from a project request.
    # The input provider contains only its approved signature.
    for request in ("search", "submit"):
        project_dir = FLOW / "integration/http_requests" / request
        for command in ("check", "inspect", "test", "review"):
            check("flow", command, str(project_dir))

    # Shared reader errors have no process or mapping. A failed simulation does.
    with tempfile.TemporaryDirectory() as work:
        draft = Path(work) / "draft"
        check("flow", "init", str(draft))
        sample = draft / "examples/received.json"
        refusal = json.loads(sample.read_bytes())
        refusal["expect"]["end"] = "wrong_end"
        sample.write_text(json.dumps(refusal), encoding="utf-8")
        check("flow", "test", str(draft), code=1)
        source = draft / "flow.yaml"
        source.write_text("kind: FlowProject\nkind: FlowProject\n", encoding="utf-8")
        check("flow", "check", str(draft), code=1)
        for tool, option in [("flow-host", "--installation"), ("flow-runtime", "--runtime")]:
            check(tool, "--posture", "development", option, str(source), "check", code=1)
    print(f"Checked {len(projects)} Flow projects and all three commands' refusal reports.")


if __name__ == "__main__":
    main()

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


def validator(name: str) -> Draft202012Validator:
    schema = json.loads((FLOW / "generated/authoring" / f"{name}.schema.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    tools = parser.parse_args().bin_dir.resolve()
    report = validator("report")
    example = validator("example")

    def check(binary: str, *args: str, code: int = 0) -> None:
        result = subprocess.run(
            [tools / binary, *args, "--format", "json"], capture_output=True, check=False
        )
        if result.returncode != code or result.stderr:
            raise RuntimeError(f"{binary} {args} exited {result.returncode} or wrote to stderr")
        body = json.loads(result.stdout)
        if body["ok"] != (code == 0) or (code and not body["diagnostics"]):
            raise ValueError(f"{binary} {args} did not report the expected outcome")
        report.validate(body)

    projects = sorted((FLOW / "examples").glob("*/flow.yaml"))
    if not projects:
        raise ValueError("No Flow projects found")
    for project in projects:
        for sample in sorted((project.parent / "examples").glob("*.json")):
            example.validate(json.loads(sample.read_bytes()))
        check("flow", "check", str(project.parent))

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

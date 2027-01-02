#!/usr/bin/env python3
"""Run the self-contained part of Flow's installed suite on a schedule."""

import json
import os
import re
import runpy
import subprocess
import sys
import tempfile
import tomllib
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
SUITE = HERE.parents[1] / "products/flow/integration"


def inventory() -> tuple[list[str], set[str]]:
    # Ask the suite for every command, including the ones requiring operator inputs.
    args = SimpleNamespace(bin_dir=None, postgres_bin_dir=None, expiry_clock=True, candidate=True, expected_digest=None)
    cases = runpy.run_path(str(SUITE / "reuse.py"))["cases"]
    commands = list(cases(args))
    names = [name for name, _ in commands]
    if len(names) != len(set(names)):
        raise ValueError("duplicate Flow check")
    manual = set()
    scripts = {"reuse.py"}
    for group in tomllib.loads((HERE / "manual_tests.toml").read_text())["flow"]:
        if not re.fullmatch(r"(By design|Covered|Gap): \S.*", group["reason"]):
            raise ValueError(f"missing Flow reason: {group}")
        for name in group.get("checks", []):
            if name in manual or name not in names:
                raise ValueError(f"unknown or repeated Flow check: {name}")
            manual.add(name)
        for path in group.get("scripts", []):
            if path in scripts or not (SUITE / path).is_file():
                raise ValueError(f"unknown or repeated Flow script: {path}")
            scripts.add(path)
    selected = [name for name in names if name not in manual]
    scheduled = {arg.name for name, command in commands if name in selected
                 for arg in command if isinstance(arg, Path) and arg.parent == SUITE}
    if scheduled & scripts:
        raise ValueError(f"scheduled Flow scripts listed as manual: {sorted(scheduled & scripts)}")
    return selected, scheduled | scripts


def verify(evidence: Path, selected: list[str]) -> None:
    rows = [json.loads(line) for line in (evidence / "checks.jsonl").read_text().splitlines()]
    if not selected or Counter(row["name"] for row in rows) != Counter(selected):
        raise RuntimeError("missing, extra or repeated Flow checks")
    for row in rows:
        name = row["name"]
        log = (evidence / (name + ".log")).read_text(errors="replace")
        if row["exitCode"] != 0 or row.get("skipped") or re.search(
            r"^(?:skip(?:ped)?\b|OK \(skipped=)", log, re.I | re.M
        ):
            raise RuntimeError(f"failed or skipped Flow check: {name}")
        if name == "authoring" and not re.search(r"^Ran [1-9]\d* tests? in .+\n\nOK$", log, re.M):
            raise RuntimeError("Flow authoring did not complete its tests")


def main() -> None:
    selected, _ = inventory()
    with tempfile.TemporaryDirectory() as folder:
        evidence = Path(folder) / "checks"
        subprocess.run([
            sys.executable, "-u", SUITE / "reuse.py", "--jobs", "2",
            "--bin-dir", os.environ["FLOW_BIN_DIR"], "--postgres-bin-dir", os.environ["FLOW_PG_BIN"],
            "--evidence", evidence, *(arg for name in selected for arg in ("--only", name)),
        ], check=True)
        verify(evidence, selected)


if __name__ == "__main__":
    main()

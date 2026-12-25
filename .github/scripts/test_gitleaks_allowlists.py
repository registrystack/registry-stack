#!/usr/bin/env python3
"""Check that an allowlist for one value does not hide other secrets in its file.

Each allowlist of .gitleaks.toml that combines paths and regexes must name its
rules and require both the path and the value. Then copy the files it names, add
a made-up token of another kind, and scan the copies. The token must be found in
every copy, and nothing else.
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import subprocess
import tempfile
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG = REPO_ROOT / ".gitleaks.toml"
PLANTED_RULE = "github-pat"


def excused_files(config: dict, tracked: list[str]) -> set[str]:
    files: set[str] = set()
    for allowlist in config["allowlists"]:
        if not (allowlist.get("paths") and allowlist.get("regexes")):
            continue
        if not allowlist.get("targetRules") or allowlist.get("condition") != "AND":
            raise SystemExit(
                f"{CONFIG.name}: an allowlist with paths and regexes needs targetRules "
                f'and condition = "AND": {allowlist["description"]}'
            )
        for pattern in allowlist["paths"]:
            matching = {path for path in tracked if re.search(pattern, path)}
            if not matching:
                raise SystemExit(f"{CONFIG.name}: no tracked file matches {pattern}")
            files |= matching
    return files


def scan(gitleaks: str, directory: Path) -> set[tuple[str, str]]:
    report = directory.parent / "report.json"
    subprocess.run(
        [gitleaks, "dir", ".", "--config", CONFIG, "--no-banner", "--redact",
         "--log-level", "error", "--exit-code", "0",
         "--report-format", "json", "--report-path", report],
        cwd=directory, check=True, timeout=120,
    )
    return {(found["File"], found["RuleID"]) for found in json.loads(report.read_text())}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gitleaks", default="gitleaks", help="gitleaks binary")
    arguments = parser.parse_args()

    config = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
    tracked = subprocess.run(
        ["git", "ls-files"], cwd=REPO_ROOT, check=True, capture_output=True, text=True
    ).stdout.splitlines()
    files = excused_files(config, tracked)

    with tempfile.TemporaryDirectory() as temporary:
        copies = Path(temporary) / "copies"
        for name in files:
            # Hexadecimal digits cannot spell a word that gitleaks ignores.
            token = "ghp_" + secrets.token_hex(18)
            copy = copies / name
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_bytes((REPO_ROOT / name).read_bytes() + f"\n{token}\n".encode())
        found = scan(arguments.gitleaks, copies)

    expected = {(name, PLANTED_RULE) for name in files}
    for name, _ in sorted(expected - found):
        print(f"{name}: a planted token is not found; the allowlist hides the whole file")
    for name, rule in sorted(found - expected):
        print(f"{name}: {rule} is reported although an allowlist names this file")
    if found != expected:
        raise SystemExit(1)
    print(f"A planted token is found in all {len(files)} files with an allowlist.")


if __name__ == "__main__":
    main()

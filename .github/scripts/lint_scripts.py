#!/usr/bin/env python3
"""Lint every shell and Python script in the repository.

Scripts are found by extension or by first line, so a new one is covered
without a list. The rules are in .shellcheckrc and ruff.toml at the root.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHELLCHECK = "shellcheck-py==0.12.0.1"
RUFF = "ruff==0.16.9"
SHEBANG_RE = re.compile(rb"#!\s*\S*/(?:env\s+(?:-S\s+)?)?(bash|sh|dash|python)[0-9.]*(?:\s|$)")


def language(path: Path) -> str | None:
    """`shell` or `python` for a script, None for any other file."""
    if path.is_symlink() or not path.is_file():
        return None
    if path.suffix in {".sh", ".bash"}:
        return "shell"
    if path.suffix in {".py", ".pyi"}:
        return "python"
    if path.suffix:
        return None
    with path.open("rb") as stream:
        shebang = SHEBANG_RE.match(stream.readline(200))
    if shebang is None:
        return None
    return "python" if shebang[1] == b"python" else "shell"


def find_scripts(root: Path) -> dict[str, list[str]]:
    """Each script git tracks or would add, by language."""
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root, capture_output=True, text=True, check=True,
    ).stdout
    found: dict[str, list[str]] = {"shell": [], "python": []}
    for name in sorted(set(filter(None, listed.split("\0")))):
        kind = language(root / name)
        if kind is not None:
            found[kind].append(name)
    return found


def run(command: list[str], names: list[str], parts: int) -> bool:
    """Lint the files in parallel parts and print each part's findings. True if all pass."""
    chunks = [chunk for part in range(parts) if (chunk := names[part::parts])]
    with ThreadPoolExecutor(parts) as pool:
        results = list(pool.map(
            lambda chunk: subprocess.run([*command, *chunk], cwd=ROOT, stdout=subprocess.PIPE, check=False), chunks,
        ))
    for result in results:
        if result.returncode:
            print(result.stdout.decode(), end="")
    return all(result.returncode == 0 for result in results)


def main() -> int:
    found = find_scripts(ROOT)
    if not found["shell"] or not found["python"]:
        print("found no scripts to lint; run this inside a checkout", file=sys.stderr)
        return 2
    shellcheck = ["uv", "tool", "run", "--from", SHELLCHECK, "shellcheck", "--"]
    ruff = ["uv", "tool", "run", "--from", RUFF, "ruff", "check", "--no-cache", "--config", "ruff.toml", "--"]
    failed = []
    # shellcheck uses one core, and ruff uses them all.
    if not run(shellcheck, found["shell"], os.cpu_count() or 1):
        failed.append("shell")
    if not run(ruff, found["python"], 1):
        failed.append("python")
    if failed:
        print(
            f"\n{' and '.join(failed)} findings are above. Fix the code. If a finding is wrong, silence that one"
            " line with a reason: `# shellcheck disable=SC0000 # why` or `# noqa: X000 - why`.",
            file=sys.stderr,
        )
        return 1
    print(f"{len(found['shell'])} shell and {len(found['python'])} Python scripts are clean.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Require every workspace crate to apply the workspace lints.

Cargo applies `[workspace.lints]` only to a crate whose manifest has a `[lints]`
table with `workspace = true`. A crate without the table compiles and passes
clippy, with none of the lints. A crate that needs one scoped `unsafe` item
cannot inherit `unsafe_code = "forbid"`, so it repeats the workspace table with
`unsafe_code = "deny"` and nothing else changed.

A Node.js binding takes every JavaScript number as `f64`, which
`check_napi_numbers.py` checks. Its table also has `cast_possible_truncation`,
which refuses `limit as u32`: that reads 1.5 as 1.

Clippy reads one `clippy.toml` for each crate, and a nearer file replaces the
root one. So each nearer file must repeat every root entry.
"""

from __future__ import annotations

import copy
import sys
import tomllib
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
CLIPPY_LISTS = ("disallowed-methods", "disallowed-types", "disallowed-macros")


def read(path: Path) -> dict[str, Any]:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def manifest_problem(name: str, manifest: dict[str, Any], workspace_lints: dict[str, Any]) -> str | None:
    lints = manifest.get("lints")
    node_binding = "napi-derive" in manifest.get("dependencies", {})
    if lints is None:
        return f"{name} has no [lints] table, so no workspace lint applies. Add:\n\n    [lints]\n    workspace = true\n"
    if lints == {"workspace": True}:
        return None
    own = copy.deepcopy(workspace_lints)
    own.setdefault("rust", {})["unsafe_code"] = "deny"
    if node_binding:
        own.setdefault("clippy", {})["cast_possible_truncation"] = "warn"
    if lints == own:
        return None
    different = sorted(
        f"{tool}.{lint}"
        for tool in own.keys() | lints.keys()
        for lint in _table(own, tool).keys() | _table(lints, tool).keys()
        if _table(own, tool).get(lint) != _table(lints, tool).get(lint)
    )
    return (
        f"{name} has its own [lints] table, and it differs from [workspace.lints] in: {', '.join(different)}. "
        "Use `workspace = true`. If the crate needs a scoped `unsafe`, copy [workspace.lints] and change only "
        '`unsafe_code` to "deny". A Node.js binding also adds `cast_possible_truncation = "warn"`'
    )


def _table(lints: dict[str, Any], tool: str) -> dict[str, Any]:
    table = lints.get(tool, {})
    return table if isinstance(table, dict) else {"": table}


def clippy_problems(name: str, nearer: dict[str, Any], root: dict[str, Any]) -> list[str]:
    return [
        f"{name} replaces the root clippy.toml for its crate, and it lacks the {key} entry for "
        f"`{_path(entry)}`. Copy that entry from clippy.toml"
        for key in CLIPPY_LISTS
        for entry in root.get(key, [])
        if entry not in nearer.get(key, [])
    ]


def _path(entry: Any) -> str:
    return entry["path"] if isinstance(entry, dict) else str(entry)


def problems(root: Path) -> tuple[int, list[str]]:
    """Read the workspace at `root`. Return the number of crates and the problems."""
    workspace = read(root / "Cargo.toml")["workspace"]
    crates = sorted(path for member in workspace["members"] for path in root.glob(member))
    found = []
    root_clippy = read(root / "clippy.toml")
    for crate in crates:
        name = crate.relative_to(root).as_posix()
        problem = manifest_problem(f"{name}/Cargo.toml", read(crate / "Cargo.toml"), workspace["lints"])
        if problem:
            found.append(problem)
        for config in ("clippy.toml", ".clippy.toml"):
            if (crate / config).is_file():
                found.extend(clippy_problems(f"{name}/{config}", read(crate / config), root_clippy))
    return len(crates), found


def main() -> int:
    crates, found = problems(ROOT)
    for problem in found:
        print(f"- {problem}", file=sys.stderr)
    if found:
        return 1
    print(f"{crates} crates apply the workspace lints")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

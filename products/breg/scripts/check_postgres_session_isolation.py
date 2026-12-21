#!/usr/bin/env python3
"""Reject session-level PostgreSQL role switches in shipped BReg source."""

from __future__ import annotations

import argparse
import importlib.util
import re
import sys
from pathlib import Path


def _load_source_neutrality():
    script_path = Path(__file__).with_name("check_source_neutrality.py")
    spec = importlib.util.spec_from_file_location("breg_source_neutrality_helpers", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load helper script {script_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_HELPERS = _load_source_neutrality()

SOURCE_ROOT = Path("crates/registry-breg")
WS = r"(?:\s|\\[nrt])"
# Matches `SET ROLE ...` and `SET SESSION ROLE ...` while allowing
# `SET LOCAL ROLE ...` and `RESET ROLE`.
SESSION_SET_ROLE = re.compile(
    rf"(?i)\bSET{WS}+(?:SESSION{WS}+)?ROLE\b"
)
# Matches `set_config('role', ..., false)` with optional `pg_catalog.` prefix
# and type casts. Parameterized setting names (for example `$1`) and `true`
# (transaction-local) are allowed.
_SET_CONFIG_VALUE_ARG = r"(?:[^,()]|\([^()]*\))+"
SESSION_SET_CONFIG_ROLE = re.compile(
    rf"(?is)\b(?:pg_catalog{WS}*\.\s*)?set_config{WS}*\({WS}*'role'"
    rf"(?:{WS}*::{WS}*text)?{WS}*,{_SET_CONFIG_VALUE_ARG},{WS}*false"
    rf"(?:{WS}*::{WS}*bool(?:ean)?)?{WS}*\)"
)


def strip_sql_comments(sql: str) -> str:
    """Replace SQL line and block comments with spaces while keeping quotes intact."""
    result: list[str] = []
    index = 0
    length = len(sql)
    block_depth = 0
    in_single_quote = False
    while index < length:
        if block_depth:
            if sql.startswith("/*", index):
                result.append("  ")
                block_depth += 1
                index += 2
            elif sql.startswith("*/", index):
                result.append("  ")
                block_depth -= 1
                index += 2
            else:
                result.append("\n" if sql[index] == "\n" else " ")
                index += 1
            continue
        if in_single_quote:
            ch = sql[index]
            result.append(ch)
            if ch == "'":
                if index + 1 < length and sql[index + 1] == "'":
                    result.append("'")
                    index += 2
                    continue
                in_single_quote = False
            index += 1
            continue
        if sql.startswith("--", index):
            end = sql.find("\n", index)
            end = length if end < 0 else end
            result.append(" " * (end - index))
            index = end
            continue
        if sql.startswith("/*", index):
            result.append("  ")
            block_depth = 1
            index += 2
            continue
        ch = sql[index]
        if ch == "'":
            in_single_quote = True
        result.append(ch)
        index += 1
    return "".join(result)


def candidate_files(repository_root: Path) -> list[Path]:
    root = repository_root / SOURCE_ROOT
    if not root.is_dir():
        return []
    files: set[Path] = set()
    excluded = _HELPERS.EXCLUDED_SOURCE_DIRECTORIES
    src_root = root / "src"
    if src_root.is_dir():
        for path in src_root.rglob("*"):
            if not path.is_file():
                continue
            parts = set(path.relative_to(root).parts)
            if parts & excluded:
                continue
            if path.suffix == ".rs" and not path.name.endswith("_tests.rs"):
                files.add(path)
            elif path.suffix == ".sql":
                files.add(path)
    for directory_name in _HELPERS.PRODUCTION_INPUT_DIRECTORIES:
        directory = root / directory_name
        if not directory.is_dir():
            continue
        for path in directory.rglob("*.sql"):
            if path.is_file() and not (set(path.relative_to(root).parts) & excluded):
                files.add(path)
    return sorted(files)


def _check_sql_text(sql: str, relative: Path) -> list[str]:
    stripped = strip_sql_comments(sql)
    found: list[str] = []
    if SESSION_SET_ROLE.search(stripped):
        found.append(f"{relative}: contains session-level SET ROLE (use SET LOCAL ROLE or RESET ROLE)")
    if SESSION_SET_CONFIG_ROLE.search(stripped):
        found.append(
            f"{relative}: contains session-level set_config('role', ..., false) "
            "(pass true for transaction-local role changes)"
        )
    return found


def find_violations(repository_root: Path) -> list[str]:
    violations: list[str] = []
    for source in candidate_files(repository_root):
        try:
            text = source.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        relative = source.relative_to(repository_root)
        if source.suffix == ".rs":
            inspected = _HELPERS.without_cfg_test_items(text)
            for literal in _HELPERS.rust_string_literals(inspected):
                violations.extend(_check_sql_text(literal, relative))
        elif source.suffix == ".sql":
            violations.extend(_check_sql_text(text, relative))
    return sorted(set(violations))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository-root", type=Path, default=Path(__file__).resolve().parents[3])
    args = parser.parse_args()
    violations = find_violations(args.repository_root.resolve())
    if violations:
        print("Base Registry Engine PostgreSQL session-isolation check failed:", file=sys.stderr)
        print("\n".join(f"- {item}" for item in violations), file=sys.stderr)
        return 1
    print("Base Registry Engine PostgreSQL session-isolation check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

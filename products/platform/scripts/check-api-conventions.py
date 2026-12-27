#!/usr/bin/env python3
"""Check generated OpenAPI documents against Registry Stack API conventions.

Runs in strict ratchet mode against products/platform/api-conventions-allowlist.yaml:
unrecorded deviations and stale allowlist entries both fail.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[3]
ALLOWLIST_PATH = "products/platform/api-conventions-allowlist.yaml"
ISSUE_REF_RE = re.compile(r"\(#[0-9]+\)")
IDEMPOTENCY_PATTERNS = frozenset({"^[!-~]+$", r"^[\x21-\x7E]+$", r"^[\x21-\x7e]+$"})
INT64_PROPERTY_NAMES = frozenset(
    {"observedRevision", "predecessorRevision", "revision", "byteSize", "length"}
)
VALID_INT_FORMATS = frozenset({"int64", "uint64"})
# Any other status needs its own words: a 202 is pending, and a 404 is not found.
PLAIN_SUCCESS_STATUSES = frozenset({"200", "201", "204"})
SUCCESS_TEXT_RE = re.compile(r"\s*(?:(?:success(?:ful)?(?: response)?|ok|the operation succeeded)\.?)?\s*", re.IGNORECASE)


def discover_specs(root: Path) -> list[Path]:
    found = set(root.glob("products/*/generated/**/*.openapi.json"))
    found.update(root.glob("products/*/generated/**/openapi.json"))
    return sorted(found)


def _resolve_ref(doc: dict[str, Any], node: dict[str, Any]) -> dict[str, Any]:
    ref = node.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        target: Any = doc
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(target, dict) and part in target:
                target = target[part]
            else:
                return node
        if isinstance(target, dict):
            return target
    return node


def check_spec(root: Path, spec_path: Path) -> list[tuple[str, str, str]]:
    """Return sorted (rule, spec_relpath, location) tuples for deviations."""
    rel = str(spec_path.relative_to(root)).replace("\\", "/")
    raw = spec_path.read_text(encoding="utf-8")
    doc = json.loads(raw)
    findings: set[tuple[str, str, str]] = set()
    schemas = doc.get("components", {}).get("schemas", {})

    # API-PROB-1: Problem schema declares code and traceId.
    prob = schemas.get("Problem")
    if not (
        isinstance(prob, dict)
        and "code" in prob.get("properties", {})
        and "traceId" in prob.get("properties", {})
    ):
        findings.add(("API-PROB-1", rel, "#/components/schemas/Problem"))

    # API-DESC-1: No parenthesized issue refs in public OpenAPI text.
    for match in ISSUE_REF_RE.finditer(raw):
        findings.add(("API-DESC-1", rel, match.group(0)))

    # API-RESP-1, API-IDEM-1 & API-PAGE-1: Path operations.
    for path, item in doc.get("paths", {}).items():
        if not isinstance(item, dict):
            continue
        for method, operation in item.items():
            if not isinstance(operation, dict):
                continue
            for param in operation.get("parameters", []):
                if not isinstance(param, dict):
                    continue
                resolved = _resolve_ref(doc, param)
                if resolved.get("name") == "Idempotency-Key":
                    schema = resolved.get("schema", {})
                    if (
                        schema.get("maxLength") != 256
                        or schema.get("pattern") not in IDEMPOTENCY_PATTERNS
                    ):
                        findings.add(
                            ("API-IDEM-1", rel, f"{method.upper()} {path} header:Idempotency-Key")
                        )
                    resp400 = operation.get("responses", {}).get("400", {})
                    if "idempotency.key-invalid" not in json.dumps(resp400):
                        findings.add(
                            ("API-IDEM-1", rel, f"{method.upper()} {path} response:400")
                        )
            for status, resp in operation.get("responses", {}).items():
                if isinstance(resp, dict) and status not in PLAIN_SUCCESS_STATUSES:
                    description = _resolve_ref(doc, resp).get("description", "")
                    if SUCCESS_TEXT_RE.fullmatch(description):
                        findings.add(("API-RESP-1", rel, f"{method.upper()} {path} response:{status}"))
                if not (isinstance(status, str) and status.startswith("2") and isinstance(resp, dict)):
                    continue
                for media, content in resp.get("content", {}).items():
                    if "json" not in media or not isinstance(content, dict):
                        continue
                    schema = content.get("schema", {})
                    if isinstance(schema, dict):
                        schema = _resolve_ref(doc, schema)
                    props = schema.get("properties", {}) if isinstance(schema, dict) else {}
                    if ("nextCursor" in props or "pageInfo" in props) and "items" not in props:
                        findings.add(("API-PAGE-1", rel, f"{method.upper()} {path}"))

    # API-FILE-1 & API-INT-1: Component schemas.
    for name, schema in schemas.items():
        if not isinstance(schema, dict):
            continue
        props = schema.get("properties", {})
        if not isinstance(props, dict):
            continue
        if "length" in props and ("digest" in props or "mediaType" in props):
            findings.add(("API-FILE-1", rel, f"#/components/schemas/{name}"))
        for prop_name, prop_schema in props.items():
            if prop_name not in INT64_PROPERTY_NAMES or not isinstance(prop_schema, dict):
                continue
            prop_type = prop_schema.get("type")
            is_int = prop_type == "integer" or (
                isinstance(prop_type, list) and "integer" in prop_type
            )
            if is_int and prop_schema.get("format") not in VALID_INT_FORMATS:
                findings.add(("API-INT-1", rel, f"#/components/schemas/{name}.{prop_name}"))

    return sorted(findings)


def load_allowlist(path: Path) -> tuple[set[tuple[str, str, str]], list[str]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    errors: list[str] = []
    entries: set[tuple[str, str, str]] = set()
    if not isinstance(data, dict) or not isinstance(data.get("exceptions"), list):
        return set(), [f"{path}: expected top-level mapping with 'exceptions' list"]
    for idx, entry in enumerate(data["exceptions"]):
        if not isinstance(entry, dict):
            errors.append(f"{path}: exceptions[{idx}] must be a mapping")
            continue
        missing = [k for k in ("rule", "spec", "location", "reason") if not entry.get(k)]
        if missing:
            errors.append(f"{path}: exceptions[{idx}] missing {missing}")
            continue
        key = (str(entry["rule"]), str(entry["spec"]), str(entry["location"]))
        if key in entries:
            errors.append(f"{path}: duplicate entry {key}")
        entries.add(key)
    return entries, errors


def evaluate(root: Path, allowlist_path: Path) -> tuple[list[str], list[str], list[str]]:
    allowlist, allowlist_errors = load_allowlist(allowlist_path)
    actual: set[tuple[str, str, str]] = set()
    for spec in discover_specs(root):
        actual.update(check_spec(root, spec))
    unrecorded = [f"{r} {s} {loc}" for r, s, loc in sorted(actual - allowlist)]
    stale = [f"{r} {s} {loc}" for r, s, loc in sorted(allowlist - actual)]
    return allowlist_errors, unrecorded, stale


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--allowlist", type=Path, default=None)
    args = parser.parse_args(argv)
    allowlist_path = args.allowlist or (args.root / ALLOWLIST_PATH)
    allowlist_errors, unrecorded, stale = evaluate(args.root, allowlist_path)
    if allowlist_errors:
        for err in allowlist_errors:
            print(f"allowlist error: {err}", file=sys.stderr)
    if unrecorded:
        print("Unrecorded API convention violations:", file=sys.stderr)
        for item in unrecorded:
            print(f"  - {item}", file=sys.stderr)
    if stale:
        print("Stale API convention allowlist entries:", file=sys.stderr)
        for item in stale:
            print(f"  - {item}", file=sys.stderr)
    if allowlist_errors or unrecorded or stale:
        return 1
    specs = discover_specs(args.root)
    print(f"API conventions check passed across {len(specs)} OpenAPI specs.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

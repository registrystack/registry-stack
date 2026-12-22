#!/usr/bin/env python3
"""Generate the Casework source-pair route shapes from the committed OpenAPI document.

A source pair is `Registry-Source-Authorization` with `Registry-Source-Profile` on a
human Casework call. The OpenAPI document declares the `Registry-Source-Authorization`
header parameter on exactly the operations that accept the pair. This script writes
those operations, with their query and header parameter names, to
`products/casework/contracts/source-pair-routes.json`. Casework's admission table and
the development gateway's pair-mode caller are both tested against that file.

Run without arguments to write the file, or with `--check` to fail when it is stale.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OPENAPI = ROOT / "products/casework/generated/registry-casework.openapi.json"
OUTPUT = ROOT / "products/casework/contracts/source-pair-routes.json"
METHODS = ("get", "post", "put", "delete", "patch", "head", "options")
SOURCE_AUTHORIZATION = "registry-source-authorization"
# The pair's own headers are attached by the pair-mode caller, never copied from a browser.
PAIR_HEADERS = {SOURCE_AUTHORIZATION, "registry-source-profile"}
DESCRIPTION = (
    "The Casework human routes that accept a separate source credential "
    "(Registry-Source-Authorization with Registry-Source-Profile). Generated from "
    "products/casework/generated/registry-casework.openapi.json by "
    "products/casework/scripts/source-pair-routes.py. Casework's own admission table and "
    "the development gateway's pair-mode caller are both tested against this file."
)


def parameter_names(operation: dict, location: str) -> list[str]:
    return [
        parameter["name"]
        for parameter in operation.get("parameters", [])
        if parameter.get("in") == location
    ]


def json_body(operation: dict) -> bool:
    body = operation.get("requestBody")
    if body is None:
        return False
    content = set(body.get("content", {}))
    # The one body that is a file and not a document.
    if operation["operationId"] == "attachReviewTaskFile" and content == {"*/*"}:
        return False
    if content != {"application/json"}:
        raise ValueError(
            f"{operation['operationId']}: a source-pair body must be application/json only, "
            f"found {sorted(content)}"
        )
    return True


def shapes(openapi: dict) -> list[dict]:
    rows = []
    for path, item in openapi["paths"].items():
        for method in METHODS:
            operation = item.get(method)
            if operation is None:
                continue
            headers = [name.lower() for name in parameter_names(operation, "header")]
            if SOURCE_AUTHORIZATION not in headers:
                continue
            rows.append(
                {
                    "operationId": operation["operationId"],
                    "method": method.upper(),
                    "path": path,
                    "query": sorted(parameter_names(operation, "query")),
                    "headers": sorted(name for name in headers if name not in PAIR_HEADERS),
                    "jsonBody": json_body(operation),
                }
            )
    rows.sort(key=lambda row: (row["path"], row["method"]))
    if not rows:
        raise ValueError("the OpenAPI document declares no source-pair operation")
    return rows


def render(openapi: dict) -> str:
    document = {"description": DESCRIPTION, "shapes": shapes(openapi)}
    return json.dumps(document, indent=2) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail when the file is stale")
    args = parser.parse_args()
    try:
        content = render(json.loads(OPENAPI.read_text()))
    except (OSError, ValueError, KeyError) as error:
        print(f"source-pair route generation failed: {error!r}", file=sys.stderr)
        return 1
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_text() != content:
            print(
                f"stale Casework contract: {OUTPUT.relative_to(ROOT)} "
                "(run products/casework/scripts/source-pair-routes.py)",
                file=sys.stderr,
            )
            return 1
        return 0
    OUTPUT.write_text(content)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

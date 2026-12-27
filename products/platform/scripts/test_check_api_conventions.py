"""Unit tests for check-api-conventions.py."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

SCRIPT = Path(__file__).with_name("check-api-conventions.py")
SPEC = importlib.util.spec_from_file_location("check_api_conventions", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
lint = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = lint
SPEC.loader.exec_module(lint)


def _write_spec(root: Path, rel: str, doc: dict) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _write_allowlist(root: Path, entries: list[dict]) -> Path:
    path = root / "allowlist.yaml"
    path.write_text(yaml.safe_dump({"exceptions": entries}), encoding="utf-8")
    return path


def _clean_doc() -> dict:
    return {
        "openapi": "3.1.0",
        "components": {
            "schemas": {
                "Problem": {
                    "type": "object",
                    "properties": {
                        "code": {"type": "string"},
                        "traceId": {"type": "string"},
                    },
                },
                "FileRef": {
                    "type": "object",
                    "properties": {
                        "digest": {"type": "string"},
                        "byteSize": {"type": "integer", "format": "uint64"},
                    },
                },
            }
        },
        "paths": {
            "/v1/things": {
                "get": {
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "items": {"type": "array"},
                                            "nextCursor": {"type": "string"},
                                        },
                                    }
                                }
                            }
                        }
                    }
                },
                "post": {
                    "parameters": [
                        {
                            "name": "Idempotency-Key",
                            "in": "header",
                            "schema": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": 256,
                                "pattern": "^[!-~]+$",
                            },
                        }
                    ],
                    "responses": {
                        "400": {
                            "description": "The idempotency key is malformed.",
                            "content": {
                                "application/problem+json": {
                                    "examples": {
                                        "idempotency.key-invalid": {}
                                    }
                                }
                            }
                        }
                    },
                },
            }
        },
    }


class CheckApiConventionsTests(unittest.TestCase):
    def test_clean_spec_passes_with_empty_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_spec(root, "products/demo/generated/demo.openapi.json", _clean_doc())
            allowlist = _write_allowlist(root, [])
            errors, unrecorded, stale = lint.evaluate(root, allowlist)
            self.assertEqual((errors, unrecorded, stale), ([], [], []))

    def test_unrecorded_violations_fail_every_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doc = _clean_doc()
            del doc["components"]["schemas"]["Problem"]["properties"]["traceId"]
            doc["components"]["schemas"]["BadFile"] = {
                "type": "object",
                "description": "Legacy link (#9999)",
                "properties": {
                    "mediaType": {"type": "string"},
                    "length": {"type": "integer"},
                },
            }
            doc["paths"]["/v1/things"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"] = {
                "entries": {"type": "array"},
                "nextCursor": {"type": "string"},
            }
            doc["paths"]["/v1/things"]["post"]["parameters"][0]["schema"]["maxLength"] = 128
            doc["paths"]["/v1/things"]["post"]["responses"]["400"] = {"description": "Success"}
            _write_spec(root, "products/demo/generated/demo.openapi.json", doc)
            allowlist = _write_allowlist(root, [])
            errors, unrecorded, stale = lint.evaluate(root, allowlist)
            self.assertEqual(errors, [])
            self.assertEqual(stale, [])
            rules = {item.split(" ", 1)[0] for item in unrecorded}
            self.assertEqual(
                rules,
                {"API-PROB-1", "API-DESC-1", "API-IDEM-1", "API-PAGE-1", "API-INT-1", "API-FILE-1", "API-RESP-1"},
            )

    def test_only_a_plain_success_may_be_described_as_success(self) -> None:
        cases = {
            "Success": True, "successful response.": True, "OK": True, "The operation succeeded.": True, "": True,
            "The result is pending.": False, "Successor not found.": False,
        }
        for description, refused in cases.items():
            for status in ("200", "202", "404", "410", "default"):
                with self.subTest(description=description, status=status), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    doc = _clean_doc()
                    # One response is written inline and one is shared by reference.
                    doc["components"]["responses"] = {"Shared": {"description": description}}
                    responses = doc["paths"]["/v1/things"]["get"]["responses"]
                    responses[status] = {"description": description}
                    doc["paths"]["/v1/others"] = {"get": {"responses": {
                        status: {"$ref": "#/components/responses/Shared"},
                    }}}
                    spec = _write_spec(root, "products/demo/generated/demo.openapi.json", doc)
                    found = [location for rule, _, location in lint.check_spec(root, spec) if rule == "API-RESP-1"]
                    expected = [f"GET /v1/{name} response:{status}" for name in ("others", "things")]
                    self.assertEqual(found, expected if refused and status != "200" else [])

    def test_stale_allowlist_entry_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_spec(root, "products/demo/generated/demo.openapi.json", _clean_doc())
            allowlist = _write_allowlist(
                root,
                [
                    {
                        "rule": "API-PAGE-1",
                        "spec": "products/demo/generated/demo.openapi.json",
                        "location": "GET /v1/things",
                        "reason": "already fixed",
                    }
                ],
            )
            errors, unrecorded, stale = lint.evaluate(root, allowlist)
            self.assertEqual(errors, [])
            self.assertEqual(unrecorded, [])
            self.assertEqual(
                stale,
                ["API-PAGE-1 products/demo/generated/demo.openapi.json GET /v1/things"],
            )


if __name__ == "__main__":
    unittest.main()

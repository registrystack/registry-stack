"""Prove vocabulary strings survive the native Python metadata boundary."""

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from bootstrap import ensure_built

ensure_built()

from registry_breg_client import BaseRegistryClient  # noqa: E402


REVISION = "sha256:" + "a" * 64
VOCABULARIES = (
    "https://example.org/vocabularies/licence-statuses",
    "สถานะใบอนุญาต/許可状態",
    "",
    "line one\nline two\0",
)


def metadata(vocabulary: str) -> dict[str, object]:
    return {
        "id": "fixture-registry", "version": "1", "revision": REVISION,
        "metadataVersion": "2", "recordTypes": [], "operations": [],
        "statisticalDatasets": [{
            "id": "item-counts", "unitType": "item", "periodKind": "flow",
            "granularity": "month", "firstPeriod": "2025-01",
            "disclosure": {"method": "exact-public-values"},
            "definitionDigest": REVISION, "operations": ["read-live", "read-exact"],
            "dimensions": [{
                "field": "status", "vocabulary": vocabulary,
                "codes": ["active"],
            }],
        }],
        "actions": [{
            "id": "update-status", "apiName": "updateStatus", "revision": REVISION,
            "display": {"label": "Update status"},
            "execution": {"mode": "immediate"},
            "route": "/v1/actions/update-status", "inputMode": "handler",
            "maximumInputStringBytes": 16384,
            "inputs": [{
                "id": "status", "apiName": "status",
                "schema": {"type": "string", "enum": ["active"]},
                "fieldType": {
                    "type": "vocabulary-code", "vocabulary": vocabulary,
                    "values": ["active"],
                },
                "required": True, "nullable": False, "classification": "internal",
            }],
            "referenceInputs": [], "requiredConditionKeys": [], "resultEffects": [],
            "access": {"selectedProfile": "writer"},
            "routes": {"invoke": {
                "method": "POST", "path": "/v1/actions/update-status",
                "operationId": "actions.update-status.invoke",
                "requiresIdempotencyKey": True,
                "inputSchema": "action-update-status-invoke-input",
                "responseSchema": "action-update-status-invoke-response",
            }},
            "bounds": {
                "maximumTargets": 1, "maximumFieldMutations": 1,
                "maximumSnapshotBytes": 1024,
            },
        }],
    }


class MetadataVocabularyTests(unittest.TestCase):
    def test_registry_contract_preserves_every_bounded_engine_vocabulary_string(self) -> None:
        current = {"vocabulary": VOCABULARIES[0]}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = json.dumps(metadata(current["vocabulary"])).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
                self.send_header("cache-control", "no-store")
                self.send_header("vary", "authorization, accept")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: object) -> None:
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = BaseRegistryClient(f"http://127.0.0.1:{server.server_port}")
            for vocabulary in VOCABULARIES:
                current["vocabulary"] = vocabulary
                contract = client.registry_contract("writer")
                self.assertEqual(
                    contract.statistical_datasets[0]["dimensions"][0]["vocabulary"],
                    vocabulary,
                )
                self.assertEqual(
                    contract.statistical_datasets[0]["operations"],
                    ["read-live", "read-exact"],
                )
                self.assertEqual(
                    contract.actions[0]["inputs"][0]["field_type"]["vocabulary"],
                    vocabulary,
                )
                contract.select_action("update-status", "writer")
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    def test_required_filters_minimum_length_is_validated_and_exposed(self) -> None:
        state: dict[str, object] = {
            "required_filters": [
                {"fields": ["legalName"], "minimumLength": 1},
                {"fields": ["registrationNumber"], "minimumLength": 1024},
                {"fields": ["code"]},
            ]
        }

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                payload = {
                    "id": "fixture-registry", "version": "1", "revision": REVISION,
                    "metadataVersion": "2",
                    "recordTypes": [{
                        "id": "business", "datasetIdentifier": "businesses",
                        "route": "businesses", "schema": "/v1/schemas/business",
                        "operations": [{"operation": "list", "accessProfile": "reader"}],
                        "readableFields": ["legal-name", "registration-number", "code"],
                    }],
                    "operations": [{
                        "id": "records.business.list", "method": "GET",
                        "path": "/v1/records/businesses", "operation": "list",
                        "sourceRecordType": "business", "responseRecordType": "business",
                        "accessProfile": "reader", "requiredCapabilities": [],
                        "recordTypeLabel": "Business",
                        "identifier": {"apiName": "id", "location": "envelope"},
                        "titleFields": [],
                        "fields": [
                            {
                                "id": fid, "apiName": api, "label": fid,
                                "schema": {"type": "string"},
                                "required": False, "nullable": True,
                                "readOnly": False, "removable": True,
                            }
                            for fid, api in [
                                ("legal-name", "legalName"),
                                ("registration-number", "registrationNumber"),
                                ("code", "code"),
                            ]
                        ],
                        "readableFields": ["legal-name", "registration-number", "code"],
                        "createWritableFields": [], "patchWritableFields": [],
                        "selectors": [],
                        "query": {
                            "kind": "list",
                            "selectableFields": [{"id": "legal-name", "apiName": "legalName"}],
                            "filterableFields": [
                                {"id": "legal-name", "apiName": "legalName", "operators": ["equals"]},
                                {"id": "registration-number", "apiName": "registrationNumber", "operators": ["equals"]},
                                {"id": "code", "apiName": "code", "operators": ["equals"]},
                            ],
                            "sortableFields": [], "allowCount": False,
                            "defaultPageSize": 20, "maximumPageSize": 100,
                            "maximumFilterClauses": 8, "maximumInValues": 16,
                            "pagination": {
                                "parameter": "cursor",
                                "responsePath": "pageInfo.nextCursor",
                                "exclusive": True,
                            },
                            "temporal": None,
                            "requiredFilters": state["required_filters"],
                        },
                        "request": {
                            "fieldNames": "api",
                            "queryParameters": ["$filter", "cursor"],
                        },
                    }],
                }
                body = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
                self.send_header("cache-control", "no-store")
                self.send_header("vary", "authorization, accept")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: object) -> None:
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = BaseRegistryClient(f"http://127.0.0.1:{server.server_port}")
            contract = client.registry_contract("reader")
            required_filters = contract.operations[0]["query"]["requiredFilters"]
            self.assertEqual(
                required_filters,
                [
                    {"fields": ["legalName"], "minimumLength": 1},
                    {"fields": ["registrationNumber"], "minimumLength": 1024},
                    {"fields": ["code"]},
                ],
            )
            for invalid in (0, 1025, "4", 4.5, None, True):
                state["required_filters"] = [{"fields": ["legalName"], "minimumLength": invalid}]
                with self.assertRaises(Exception) as ctx:
                    client.registry_contract("reader")
                self.assertEqual(getattr(ctx.exception, "kind", None), "protocol")
        finally:
            server.shutdown()
            thread.join()
            server.server_close()


if __name__ == "__main__":
    unittest.main()

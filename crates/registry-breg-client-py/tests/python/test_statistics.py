"""Exercise every statistics operation through the native Python binding."""

import base64
import hashlib
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from bootstrap import ensure_built

ensure_built()

from registry_breg_client import (  # noqa: E402
    STATISTICS_TOTAL_TABLE,
    BaseRegistryClient,
    BaseRegistryClientError,
)

TRACEPARENT = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
DEFINITION_DIGEST = "sha256:" + "b" * 64


def problem(code: str, status: int, detail: str, **extension: str) -> bytes:
    titles = {404: "Not Found", 409: "Conflict", 410: "Gone", 422: "Unprocessable Entity", 500: "Internal Server Error"}
    return json.dumps({
        "type": "https://id.registrystack.org/problems/registry-breg/" + code.replace(".", "/"),
        "title": titles[status], "status": status, "detail": detail,
        "code": code, "traceId": TRACE_ID, **extension,
    }, separators=(",", ":")).encode()


class StatisticsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.requests = []
        requests = self.requests
        self.metadata_document = {
            "id": "fixture-registry", "version": "1", "metadataVersion": "2",
            "revision": "sha256:" + "a" * 64, "recordTypes": [], "operations": [],
        }
        metadata_document = self.metadata_document

        class Handler(BaseHTTPRequestHandler):
            def exchange(self) -> None:
                size = int(self.headers.get("content-length", "0"))
                requests.append(
                    (
                        self.command,
                        self.path,
                        self.headers.get("accept"),
                        self.headers.get("idempotency-key"),
                        self.rfile.read(size),
                    )
                )
                if self.path.startswith("/v1/registry"):
                    body = json.dumps(metadata_document).encode()
                    self.send_response(200)
                    self.send_header("content-type", "application/json")
                    self.send_header("cache-control", "no-store")
                    self.send_header("vary", "authorization, accept")
                    self.send_header("traceparent", TRACEPARENT)
                    self.send_header("content-length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                publish = self.command == "POST" and self.path.endswith(
                    "/versions?accessProfile=publisher"
                )
                failures = (
                    ("/statistics/missing:live", 404, "resource.not-found", "The requested resource was not found.", {}),
                    ("/statistics/missing:exact", 404, "resource.not-found", "The requested resource was not found.", {}),
                    ("/statistics/release-refused/", 422, "statistical-dataset.release-refused", "The statistical dataset release operation is not eligible.", {"refusalCode": "period-not-ended"}),
                    ("/statistics/code-removed-from-list/", 422, "statistical-dataset.release-refused", "The statistical dataset release operation is not eligible.", {"refusalCode": "code-removed-from-list"}),
                    ("/statistics/period-served-by-earlier-series/", 422, "statistical-dataset.release-refused", "The statistical dataset release operation is not eligible.", {"refusalCode": "period-served-by-earlier-series"}),
                    ("/statistics/code-outside-period-list/", 422, "statistical-dataset.release-refused", "The statistical dataset release operation is not eligible.", {"refusalCode": "code-outside-period-list"}),
                    ("/statistics/table-not-published", 404, "statistics.table-not-published", "The statistical dataset does not publish this table.", {}),
                    ("/statistics/version-conflict/", 409, "statistical-dataset.version-conflict", "The statistical dataset computation was superseded or its package changed.", {}),
                    ("/statistics/version-withdrawn/", 410, "statistical-dataset.version-withdrawn", "The statistical dataset version was withdrawn.", {"reasonCode": "source-data-error"}),
                    ("/statistics/dataset-disclosure-canary:live", 500, "statistical-dataset.domain-violation", "A statistical dataset contains a code outside its declared domain.", {"fieldPath": "statisticalDatasets[id=dataset-disclosure-canary].dimensions[id=category]"}),
                )
                failure = next((item for item in failures if item[0] in self.path), None)
                if failure is not None:
                    _, status, code, detail, extension = failure
                    body = problem(code, status, detail, **extension)
                    self.send_response(status)
                    self.send_header("content-type", "application/problem+json")
                    self.send_header("cache-control", "no-store")
                    self.send_header("traceparent", TRACEPARENT)
                    self.send_header("content-length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.headers.get("accept") == "text/csv":
                    body = b"period,periodStart,periodEnd,measure,value,status\r\n"
                elif "/releases:definitions" in self.path:
                    body = json.dumps({
                        "definitions": [{
                            "definitionDigest": DEFINITION_DIGEST,
                            "active": True,
                            "firstPeriod": "2025-01",
                            "lastPeriod": "2025-02",
                            "releases": 2,
                            "withdrawn": 0,
                        }]
                    }).encode()
                elif "table=_total" in self.path:
                    body = json.dumps({
                        "format": "id.registrystack.org/formats/breg/statistics/v2",
                        "tables": [{"id": "_total", "dimensions": [], "cells": []}],
                    }).encode()
                elif "table=region" in self.path:
                    body = json.dumps({
                        "format": "id.registrystack.org/formats/breg/statistics/v2",
                        "tables": [{"id": "region", "dimensions": ["region"], "cells": []}],
                    }).encode()
                else:
                    body = b'{"ok":true}'
                self.send_response(201 if publish else 200)
                self.send_header(
                    "content-type",
                    "text/csv; charset=utf-8" if self.headers["accept"] == "text/csv" else self.headers["accept"],
                )
                self.send_header("traceparent", TRACEPARENT)
                if "/cache-control-missing" not in self.path:
                    cache_control = (
                        "private" if "/cache-control-wrong" in self.path else "no-store"
                    )
                    self.send_header("cache-control", cache_control)
                if "/vary-missing" not in self.path:
                    vary = "accept" if "/vary-wrong" in self.path else "authorization, accept"
                    self.send_header("vary", vary)
                is_list_or_defs = (
                    "/releases?" in self.path
                    or self.path.endswith("/releases")
                    or "/releases:definitions" in self.path
                )
                if "/digest-missing/" not in self.path and (
                    self.command == "POST" or not is_list_or_defs
                ):
                    represented_body = b'{"wrong":true}' if "/digest-mismatch/" in self.path else body
                    digest = base64.b64encode(hashlib.sha256(represented_body).digest()).decode()
                    self.send_header("repr-digest", f"sha-256=:{digest}:")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = exchange  # noqa: N815
            do_POST = exchange  # noqa: N815

            def log_message(self, *args: object) -> None:
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.client = BaseRegistryClient(f"http://127.0.0.1:{self.server.server_port}")

    def tearDown(self) -> None:
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()

    def test_statistical_dataset_metadata(self) -> None:
        self.assertIsNone(self.client.registry_contract("reader").statistical_datasets)
        datasets = [{
            "id": "company-counts", "unitType": "company", "periodKind": "flow",
            "granularity": "month", "firstPeriod": "2025-01",
            "dimensions": [{
                "field": "category", "vocabulary": "company-category",
                "codes": ["Registered", "_U"],
                "codeLabels": {"Registered": "Registered company"},
            }],
            "disclosure": {
                "method": "minimum-count-and-rounding",
                "contributor": {"type": "each-record"},
            },
            "display": {"description": "Registered companies"},
            "measures": [{"id": "companies", "type": "count", "display": {"label": "Companies"}}],
            "definitionDigest": self.metadata_document["revision"],
            "operations": [
                "list-releases", "list-release-definitions", "read-latest-release",
                "read-release-version", "read-released-series",
            ],
        }]
        self.metadata_document["statisticalDatasets"] = datasets
        metadata = self.client.registry_contract("reader")
        self.assertEqual(metadata.statistical_datasets, datasets)
        self.assertEqual(metadata.operations, [])
        with self.assertRaises(BaseRegistryClientError) as no_entity_authority:
            metadata.select_create("records.company.create", "reader")
        self.assertEqual(no_entity_authority.exception.kind, "metadata-selection")
        self.assertEqual(no_entity_authority.exception.code, "not-found")
        self.metadata_document["statisticalDatasets"] = []
        self.assertEqual(self.client.registry_contract("reader").statistical_datasets, [])
        self.metadata_document["statisticalDatasets"] = datasets
        datasets[0]["unexpected"] = True
        datasets[0]["measures"][0]["futureDetail"] = {"enabled": True}
        self.assertEqual(
            self.client.registry_contract("reader").statistical_datasets, datasets
        )
        future_dataset = {
            **datasets[0],
            "id": "future-counts",
            "periodKind": "future-period-kind",
        }
        self.metadata_document["statisticalDatasets"] = [future_dataset, datasets[0]]
        compatible = self.client.registry_contract("reader")
        self.assertEqual(compatible.statistical_datasets, datasets)
        self.assertEqual(compatible.operations, [])
        with self.assertRaises(BaseRegistryClientError) as no_future_authority:
            compatible.select_create("records.company.create", "reader")
        self.assertEqual(no_future_authority.exception.kind, "metadata-selection")
        self.assertEqual(no_future_authority.exception.code, "not-found")
        self.metadata_document["statisticalDatasets"] = [
            {**datasets[0], "id": "malformed-counts", "periodKind": True},
            datasets[0],
        ]
        with self.assertRaises(BaseRegistryClientError) as malformed:
            self.client.registry_contract("reader")
        self.assertEqual(malformed.exception.kind, "protocol")
        self.metadata_document["statisticalDatasets"] = [{**datasets[0], "measures": []}]
        with self.assertRaises(BaseRegistryClientError) as empty_measures:
            self.client.registry_contract("reader")
        self.assertEqual(empty_measures.exception.kind, "protocol")

    def test_all_statistics_methods(self) -> None:
        live = self.client.statistics_live(
            "enrolments", from_period="2025-01", to_period="2025-02",
            access_profile="analyst", format="json"
        )
        self.assertEqual(live["media_type"], "application/json")
        self.assertTrue(live["repr_digest"].startswith("sha-256=:"))
        self.client.statistics_live("enrolments", from_period="2025-01")
        self.client.statistics_live("enrolments", to_period="2025-02")
        exact = self.client.statistics_exact(
            "enrolments", "2025-01", "2025-02", access_profile="analyst", format="json"
        )
        self.assertEqual(exact["media_type"], "application/json")
        self.assertTrue(exact["repr_digest"].startswith("sha-256=:"))
        self.client.statistics_exact("enrolments", "2025-01", "2025-02")
        tenant = BaseRegistryClient(f"http://127.0.0.1:{self.server.server_port}/tenant")
        tenant.statistics_releases(
            "enrolments",
            limit=10,
            cursor="opaque +/=",
            access_profile="reader",
            definition_digest=DEFINITION_DIGEST,
        )
        definitions = tenant.statistics_release_definitions("enrolments", access_profile="reader")
        self.assertIsNone(definitions["repr_digest"])
        self.assertEqual(
            json.loads(definitions["body"])["definitions"][0]["definitionDigest"],
            DEFINITION_DIGEST,
        )
        self.client.statistics_latest_release("enrolments", "2025-01", "final", access_profile="reader")
        self.client.statistics_release_version("enrolments", "2025-01", 7, access_profile="reader", format="json")
        self.client.statistics_release_series("enrolments", "2025-01", "2025-02", "any", access_profile="reader")
        publish = self.client.statistics_publish(
            "enrolments", "2025-01", "final", "publisher", "caller-owned-key"
        )
        withdraw = self.client.statistics_withdraw(
            "enrolments", "2025-01", 7, "disclosure-risk", "publisher", "caller-owned-key"
        )
        self.assertTrue(publish["repr_digest"].startswith("sha-256=:"))
        self.assertTrue(withdraw["repr_digest"].startswith("sha-256=:"))
        self.assertEqual(self.requests[0][1], "/v1/statistics/enrolments:live?from=2025-01&to=2025-02&accessProfile=analyst")
        self.assertEqual(self.requests[1][1], "/v1/statistics/enrolments:live?from=2025-01")
        self.assertEqual(self.requests[2][1], "/v1/statistics/enrolments:live?to=2025-02")
        self.assertEqual(self.requests[3][1], "/v1/statistics/enrolments:exact?from=2025-01&to=2025-02&accessProfile=analyst")
        self.assertEqual(self.requests[3][2], "application/json")
        self.assertEqual(self.requests[4][1], "/v1/statistics/enrolments:exact?from=2025-01&to=2025-02")
        self.assertEqual(self.requests[4][2], "application/json")
        encoded_digest = DEFINITION_DIGEST.replace(":", "%3A")
        self.assertEqual(
            self.requests[5][1],
            f"/tenant/v1/statistics/enrolments/releases?limit=10&cursor=opaque%20%2B%2F%3D&definitionDigest={encoded_digest}&accessProfile=reader",
        )
        self.assertEqual(
            self.requests[6][1],
            "/tenant/v1/statistics/enrolments/releases:definitions?accessProfile=reader",
        )
        self.assertEqual(json.loads(self.requests[10][4]), {"status": "final"})
        self.assertEqual(self.requests[10][3], "caller-owned-key")
        self.assertEqual(json.loads(self.requests[11][4]), {"reason": "disclosure-risk"})
        dry_run = self.client.statistics_release_dry_run(
            "enrolments", "2025-01", "provisional", "publisher"
        )
        self.assertEqual(dry_run["media_type"], "application/json")
        self.assertEqual(self.requests[12][0], "POST")
        self.assertEqual(
            self.requests[12][1],
            "/v1/statistics/enrolments/releases/2025-01/versions:dry-run?accessProfile=publisher",
        )
        self.assertEqual(json.loads(self.requests[12][4]), {"status": "provisional"})
        self.assertIsNone(self.requests[12][3])
        count = len(self.requests)
        with self.assertRaises(BaseRegistryClientError):
            self.client.statistics_release_version("enrolments", "2025-01", 0)
        for bad in (
            ("Bad Dataset", "2025-01", "2025-02"),
            ("enrolments", "2025-99", "2025-02"),
            ("enrolments", "2025-01", "2025\u20ac"),
        ):
            with self.assertRaises(BaseRegistryClientError):
                self.client.statistics_exact(*bad)
        for shorthand_csv in (
            lambda: self.client.statistics_live("enrolments", format="csv"),
            lambda: self.client.statistics_exact("enrolments", "2025-01", "2025-02", format="csv"),
            lambda: self.client.statistics_latest_release("enrolments", "2025-01", "any", format="csv"),
            lambda: self.client.statistics_release_version("enrolments", "2025-01", 1, format="csv"),
            lambda: self.client.statistics_release_series("enrolments", "2025-01", "2025-02", "any", format="csv"),
            lambda: self.client.statistics_releases("enrolments", definition_digest="sha256:bad"),
            lambda: self.client.statistics_release_definitions("Bad Dataset"),
        ):
            with self.assertRaises(BaseRegistryClientError) as invalid_call:
                shorthand_csv()
            self.assertEqual(invalid_call.exception.kind, "invalid-request")
        with self.assertRaises(TypeError):
            self.client.statistics_exact("enrolments", "2025-01")
        self.assertEqual(len(self.requests), count)

        self.client.statistics_live("enrolments", from_period="0001", to_period="9998")
        self.client.statistics_latest_release("enrolments", "9999-Q3", "any")
        self.client.statistics_release_version("enrolments", "9999-11", 1)
        self.client.statistics_release_series(
            "enrolments", "2024-02-29", "9999-12-30", "any"
        )
        after_canonical_periods = len(self.requests)
        for invalid_period_call in (
            lambda: self.client.statistics_publish(
                "enrolments", "2025-99", "final", "publisher", "invalid-period-key"
            ),
            lambda: self.client.statistics_withdraw(
                "enrolments", "----", 1, "source-data-error",
                "publisher", "invalid-period-key"
            ),
        ):
            with self.assertRaises(BaseRegistryClientError):
                invalid_period_call()
        for invalid_dry_run in (
            ("Bad Dataset", "2025-01", "final", "publisher"),
            ("enrolments", "2025-99", "final", "publisher"),
            ("enrolments", "2025-01", "final", "bad profile"),
            ("enrolments", "2025-01", "unknown", "publisher"),
        ):
            with self.assertRaises(BaseRegistryClientError):
                self.client.statistics_release_dry_run(*invalid_dry_run)
        with self.assertRaises(TypeError):
            self.client.statistics_release_dry_run(
                "enrolments", "2025-01", "final", "publisher", "unexpected-key"
            )
        self.assertEqual(len(self.requests), after_canonical_periods)

        for invalid_cache_read in (
            lambda: self.client.statistics_live("cache-control-missing"),
            lambda: self.client.statistics_read(
                {"dataset": "vary-wrong", "operation": "read-live", "table": STATISTICS_TOTAL_TABLE},
                format="csv",
            ),
            lambda: self.client.statistics_releases("vary-missing", limit=10),
            lambda: self.client.statistics_releases("cache-control-wrong", limit=10),
            lambda: self.client.statistics_release_definitions("cache-control-missing"),
        ):
            with self.assertRaises(BaseRegistryClientError) as cache_error:
                invalid_cache_read()
            self.assertEqual(cache_error.exception.code, "cache-policy")

        maximum_cursor = "c" * 10_978
        self.client.statistics_releases(
            "d" * 64, limit=10, cursor=maximum_cursor, access_profile="p" * 64
        )
        after_maximum_cursor = len(self.requests)
        with self.assertRaises(BaseRegistryClientError):
            self.client.statistics_releases(
                "d" * 64, limit=10, cursor=maximum_cursor + "c", access_profile="p" * 64
            )
        self.assertEqual(len(self.requests), after_maximum_cursor)

        for version_call in (
            lambda: self.client.statistics_release_version(
                "enrolments", "2025-01", 2**63
            ),
            lambda: self.client.statistics_withdraw(
                "enrolments", "2025-01", 2**63, "source-data-error",
                "publisher", "too-large-version-key"
            ),
        ):
            before_version_call = len(self.requests)
            with self.assertRaises(BaseRegistryClientError):
                version_call()
            self.assertEqual(len(self.requests), before_version_call)

        with self.assertRaises(BaseRegistryClientError) as missing_digest:
            self.client.statistics_publish(
                "digest-missing", "2025-01", "final", "publisher", "digest-missing-key"
            )
        self.assertEqual(missing_digest.exception.code, "representation-digest")

        for digest_dataset in ("digest-missing", "digest-mismatch"):
            with self.assertRaises(BaseRegistryClientError) as dry_run_digest:
                self.client.statistics_release_dry_run(
                    digest_dataset, "2025-01", "final", "publisher"
                )
            self.assertEqual(dry_run_digest.exception.code, "representation-digest")

        with self.assertRaises(BaseRegistryClientError) as mismatched_digest:
            self.client.statistics_withdraw(
                "digest-mismatch", "2025-01", 7, "source-data-error",
                "publisher", "digest-mismatch-key"
            )
        self.assertEqual(mismatched_digest.exception.code, "representation-digest")

        with self.assertRaises(BaseRegistryClientError) as missing:
            self.client.statistics_live("missing")
        self.assertEqual(missing.exception.kind, "not-found")
        self.assertEqual(missing.exception.code, "resource.not-found")

        with self.assertRaises(BaseRegistryClientError) as missing_exact:
            self.client.statistics_exact("missing", "2025-01", "2025-02")
        self.assertEqual(missing_exact.exception.kind, "not-found")
        self.assertEqual(missing_exact.exception.code, "resource.not-found")

        with self.assertRaises(BaseRegistryClientError) as refused:
            self.client.statistics_publish("release-refused", "2025-01", "final", "publisher", "refusal-key")
        self.assertEqual(refused.exception.code, "statistical-dataset.release-refused")
        self.assertEqual(refused.exception.refusal_code, "period-not-ended")

        with self.assertRaises(BaseRegistryClientError) as dry_run_refused:
            self.client.statistics_release_dry_run(
                "release-refused", "2025-01", "final", "publisher"
            )
        self.assertEqual(
            dry_run_refused.exception.code, "statistical-dataset.release-refused"
        )
        self.assertEqual(dry_run_refused.exception.refusal_code, "period-not-ended")

        for code in (
            "code-removed-from-list",
            "period-served-by-earlier-series",
            "code-outside-period-list",
        ):
            with self.assertRaises(BaseRegistryClientError) as extra_refused:
                self.client.statistics_publish(code, "2025-01", "final", "publisher", f"key-{code}")
            self.assertEqual(extra_refused.exception.code, "statistical-dataset.release-refused")
            self.assertEqual(extra_refused.exception.refusal_code, code)
            with self.assertRaises(BaseRegistryClientError) as extra_dry_run:
                self.client.statistics_release_dry_run(code, "2025-01", "final", "publisher")
            self.assertEqual(extra_dry_run.exception.code, "statistical-dataset.release-refused")
            self.assertEqual(extra_dry_run.exception.refusal_code, code)

        with self.assertRaises(BaseRegistryClientError) as not_published:
            self.client.statistics_read(
                {"dataset": "table-not-published", "operation": "read-live", "table": "missing-dim"}
            )
        self.assertEqual(not_published.exception.kind, "problem")
        self.assertEqual(not_published.exception.status, 404)
        self.assertEqual(not_published.exception.code, "statistics.table-not-published")

        with self.assertRaises(BaseRegistryClientError) as conflict:
            self.client.statistics_publish("version-conflict", "2025-01", "final", "publisher", "conflict-key")
        self.assertEqual(conflict.exception.code, "statistical-dataset.version-conflict")

        with self.assertRaises(BaseRegistryClientError) as withdrawn:
            self.client.statistics_release_version("version-withdrawn", "2025-01", 7, access_profile="reader")
        self.assertEqual(withdrawn.exception.code, "statistical-dataset.version-withdrawn")
        self.assertEqual(withdrawn.exception.reason_code, "source-data-error")
        self.assertIsNone(withdrawn.exception.refusal_code)

        with self.assertRaises(BaseRegistryClientError) as domain:
            self.client.statistics_live("dataset-disclosure-canary", access_profile="reader")
        self.assertEqual(domain.exception.code, "statistical-dataset.domain-violation")
        self.assertEqual(
            domain.exception.field_path,
            "statisticalDatasets[id=dataset-disclosure-canary].dimensions[id=category]",
        )
        self.assertNotIn("dataset-disclosure-canary", str(domain.exception))


    def test_statistics_read_selection_and_batch(self) -> None:
        raw = self.client.statistics_read(
            {
                "dataset": "enrolments", "operation": "read-live", "from": "2025-01",
                "accessProfile": "analyst", "table": "region", "measure": ["count"],
                "dimension": {"region": ["north", "_U"]},
            },
            format="csv",
        )
        self.assertTrue(raw["repr_digest"].startswith("sha-256=:"))
        self.assertEqual(
            self.requests[0][1],
            "/v1/statistics/enrolments:live?from=2025-01&table=region&measure=count&dimension.region=north%2C_U&accessProfile=analyst",
        )
        self.assertEqual(self.requests[0][2], "text/csv")
        self.client.statistics_batch_read([
            {
                "dataset": "enrolments", "operation": "read-release-version",
                "definitionDigest": DEFINITION_DIGEST, "period": "2025-01", "version": 2,
                "table": "region",
            },
            {"dataset": "arrivals", "operation": "read-live", "table": STATISTICS_TOTAL_TABLE},
        ])
        method, path, _, key, body = self.requests[1]
        self.assertEqual((method, path, key), ("POST", "/v1/statistics:batch-read", None))
        self.assertEqual(json.loads(body), {"reads": [
            {
                "dataset": "enrolments", "operation": "read-release-version",
                "definitionDigest": DEFINITION_DIGEST, "period": "2025-01", "version": 2,
                "table": "region",
            },
            {"dataset": "arrivals", "operation": "read-live", "table": "_total"},
        ]})
        count = len(self.requests)
        for bad in (
            lambda: self.client.statistics_read({"dataset": "enrolments", "operation": "read-live", "period": "2025-01"}),
            lambda: self.client.statistics_read({"dataset": "enrolments", "operation": "read-everything"}),
            lambda: self.client.statistics_read({"dataset": "enrolments", "operation": "read-live", "table": "region", "dimension": {"region": ["a,b"]}}),
            lambda: self.client.statistics_read({"dataset": "enrolments", "operation": "read-live", "dimension": {"region": ["north"]}}),
            lambda: self.client.statistics_read({"dataset": "enrolments", "operation": "read-live", "table": STATISTICS_TOTAL_TABLE, "dimension": {"region": ["north"]}}),
            lambda: self.client.statistics_read({"dataset": "enrolments", "operation": "read-live", "table": "region", "dimension": {"region": ["_T"]}}),
            lambda: self.client.statistics_read({"dataset": "enrolments", "operation": "read-live"}, format="csv"),
            lambda: self.client.statistics_read({"dataset": "enrolments", "operation": "read-live", "definitionDigest": DEFINITION_DIGEST}),
            lambda: self.client.statistics_batch_read([]),
            lambda: self.client.statistics_batch_read([{"dataset": "enrolments", "operation": "read-live"}] * 11),
        ):
            with self.assertRaises(BaseRegistryClientError):
                bad()
        self.assertEqual(len(self.requests), count)

    def test_statistics_read_one_table_and_total_table(self) -> None:
        by_region = self.client.statistics_read(
            {"dataset": "enrolments", "operation": "read-latest-release", "period": "2025-01", "table": "region"}
        )
        grand_total = self.client.statistics_read(
            {"dataset": "enrolments", "operation": "read-latest-release", "period": "2025-01", "table": STATISTICS_TOTAL_TABLE},
            format="csv",
        )
        self.assertEqual(self.requests[0][1], "/v1/statistics/enrolments/releases/2025-01?table=region")
        self.assertEqual(json.loads(by_region["body"])["tables"][0]["id"], "region")
        self.assertEqual(self.requests[1][1], "/v1/statistics/enrolments/releases/2025-01?table=_total")
        self.assertEqual(self.requests[1][2], "text/csv")
        self.assertEqual(grand_total["media_type"], "text/csv; charset=utf-8")


if __name__ == "__main__":
    unittest.main()

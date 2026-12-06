"""Exercise every operation-specific read through the native Python module."""

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from bootstrap import ensure_built

ensure_built()

from registry_breg_client import (  # noqa: E402
    BaseRegistryClient,
    BaseRegistryClientError,
)

RECORD_ID = "00000000-0000-4000-8000-000000000001"
SNAPSHOT = "breg1_00000000-0000-4000-8000-000000000002"
TRACEPARENT = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
PROFILE_LINK = (
    '<https://id.registrystack.org/profiles/registry-record/v1>; rel="profile", '
    '</v1/schemas/company>; rel="describedby"'
)


def record_data() -> dict:
    return {
        "recordId": RECORD_ID,
        "revisionId": "1",
        "domainData": {"label": "one"},
    }


def metadata() -> dict:
    return {
        "registryId": "registry",
        "datasetId": "dataset",
        "recordTypeId": "company",
    }


def feature(geometry: dict | None = None) -> dict:
    return {
        "type": "Feature",
        "id": RECORD_ID,
        "geometry": geometry
        or {
            "type": "Polygon",
            "coordinates": [
                [[100.25, 13.25], [101, 13.25], [101, 14], [100.25, 13.25]]
            ],
        },
        "properties": {"label": "one", "large": 2**63},
        "registry": {"revision": 1},
    }


class ReadParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.requests = []
        requests = self.requests

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                requests.append((self.path, self.headers.get("accept")))
                if self.path == "/v1/schemas/company":
                    self.respond({"type": "object"}, "application/json", False, False)
                    return
                if "/ingestion-runs" in self.path:
                    self.respond(
                        {"runs": [], "hasMore": False, "nextCursor": None},
                        "application/json",
                        False,
                        False,
                    )
                    return
                if self.headers.get("accept") == "application/geo+json":
                    if RECORD_ID in self.path:
                        self.respond(feature(), "application/geo+json", False, False)
                    else:
                        cursor = None if "cursor=" in self.path else "geo-next"
                        self.respond(
                            {
                                "type": "FeatureCollection",
                                "features": [
                                    feature(
                                        {
                                            "type": "MultiPolygon",
                                            "coordinates": [
                                                [
                                                    [
                                                        [100.25, 13.25],
                                                        [101, 13.25],
                                                        [101, 14],
                                                        [100.25, 13.25],
                                                    ]
                                                ]
                                            ],
                                        }
                                    )
                                ],
                                "numberReturned": 1,
                                "registry": {
                                    "pageInfo": {"nextCursor": cursor},
                                    "count": 1,
                                },
                            },
                            "application/geo+json",
                            False,
                            False,
                        )
                    return

                is_collection = any(
                    marker in self.path
                    for marker in (":current", ":as-of", ":snapshot", "/related")
                )
                if is_collection:
                    cursor = None if "cursor=" in self.path else "next"
                    value = {
                        "items": [record_data()],
                        "pageInfo": {"nextCursor": cursor},
                        "meta": metadata(),
                    }
                    if ":snapshot" in self.path:
                        value["snapshot"] = SNAPSHOT
                    self.respond(value, "application/json", True, False)
                    return
                revision_detail = "/revisions/" in self.path
                response_meta = metadata()
                if "/incomplete-meta/" in self.path:
                    del response_meta["recordTypeId"]
                self.respond(
                    {"data": record_data(), "meta": response_meta},
                    "application/json",
                    True,
                    not revision_detail,
                )

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers["content-length"])
                document = json.loads(self.rfile.read(length))
                requests.append((self.path, document))
                self.respond(
                    {"items": [
                        {"id": document["ids"][0], "problem": {"code": "resource.not-found"}},
                        {"id": RECORD_ID, "record": {"data": record_data(), "meta": metadata()}},
                    ]},
                    "application/json",
                    False,
                    False,
                )

            def respond(
                self,
                value: dict,
                media_type: str,
                link: bool,
                etag: bool,
            ) -> None:
                body = json.dumps(value, separators=(",", ":")).encode()
                self.send_response(200)
                self.send_header("content-type", media_type)
                self.send_header("traceparent", TRACEPARENT)
                if link:
                    self.send_header("link", PROFILE_LINK)
                if etag:
                    self.send_header("etag", '"breg-record-000000000001"')
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.client = BaseRegistryClient(
            f"http://127.0.0.1:{self.server.server_port}"
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()

    def test_batch_get_returns_ordered_outcomes(self) -> None:
        concealed = SNAPSHOT.removeprefix("breg1_")
        result = self.client.get_records(
            "companies", [concealed, RECORD_ID], access_profile="reader"
        )
        self.assertEqual(
            result["value"],
            [
                {"id": concealed, "problem": {"code": "resource.not-found"}},
                {"id": RECORD_ID, "record": {"data": record_data(), "meta": metadata()}},
            ],
        )
        with self.assertRaises(BaseRegistryClientError):
            self.client.get_records("companies", [RECORD_ID, RECORD_ID])
        self.assertEqual(
            self.requests,
            [("/v1/records/companies:get?accessProfile=reader", {"ids": [concealed, RECORD_ID]})],
        )

    def test_geojson_bbox_and_typed_continuation(self) -> None:
        single = self.client.get_geojson_record("companies", RECORD_ID)
        self.assertEqual(single["value"]["geometry"]["type"], "Polygon")
        self.assertEqual(
            single["value"]["geometry"]["coordinates"][0][0], [100.25, 13.25]
        )
        self.assertEqual(single["value"]["properties"]["large"], 2**63)
        self.assertIsNone(single["etag"])

        first = self.client.list_geojson_records(
            "companies",
            access_profile="map",
            limit=1,
            count=True,
            bbox=("100.1", "13.1", "100.2", "13.2"),
        )
        self.assertEqual(first["value"]["numberReturned"], 1)
        self.assertEqual(
            first["value"]["features"][0]["geometry"]["type"], "MultiPolygon"
        )
        self.assertEqual(first["continuation"]["cursor"], "geo-next")
        second = self.client.continue_geojson_list(first["continuation"])
        self.assertIsNone(second["continuation"])
        self.assertTrue(any("bbox=100.1%2C13.1%2C100.2%2C13.2" in path for path, _ in self.requests))
        request_count = len(self.requests)
        with self.assertRaises(BaseRegistryClientError) as invalid_bbox:
            self.client.list_geojson_records(
                "companies", bbox=("100", "13", "99", "14")
            )
        self.assertEqual(invalid_bbox.exception.kind, "invalid-request")
        self.assertEqual(len(self.requests), request_count)

    def test_temporal_snapshot_relationship_revision_reads(self) -> None:
        current = self.client.list_current_records("companies", limit=1)
        self.assertIsNone(
            self.client.continue_current_list(current["continuation"])["continuation"]
        )

        as_of = self.client.list_records_as_of(
            "companies", "2026-09-10T00:00:00Z", limit=1
        )
        self.assertEqual(as_of["continuation"]["asOf"], "2026-09-10T00:00:00Z")
        self.assertIsNone(
            self.client.continue_as_of_list(as_of["continuation"])["continuation"]
        )

        snapshot = self.client.list_snapshot_records("companies", limit=1)
        self.assertEqual(snapshot["snapshot"], SNAPSHOT)
        resumed = self.client.continue_snapshot_list(snapshot["continuation"])
        self.assertEqual(resumed["snapshot"], SNAPSHOT)
        self.assertIsNone(resumed["continuation"])

        related = self.client.list_relationship_records(
            "companies", RECORD_ID, "related", limit=1
        )
        self.assertEqual(related["continuation"]["pathRoute"], "related")
        self.assertIsNone(
            self.client.continue_relationship_list(related["continuation"])[
                "continuation"
            ]
        )

        revision = self.client.get_record_revision("companies", RECORD_ID, 1)
        self.assertEqual(json.loads(revision["body"])["data"]["recordId"], RECORD_ID)
        with self.assertRaises(BaseRegistryClientError) as incomplete:
            self.client.get_record("incomplete-meta", RECORD_ID)
        self.assertEqual(incomplete.exception.kind, "protocol")
        self.assertEqual(incomplete.exception.status, 200)
        count = len(self.requests)
        with self.assertRaises(TypeError):
            self.client.get_record(
                "companies", RECORD_ID, request_history_after_proposal_version=2**32 - 1,
            )
        self.assertEqual(len(self.requests), count)

    def test_record_names_are_canonical_keywords_before_io(self) -> None:
        schema = self.client.record_schema(record_type_identifier="company")
        self.assertEqual(json.loads(schema["body"]), {"type": "object"})
        with self.assertRaises(AttributeError):
            getattr(self.client, "entity_schema")

        record = self.client.get_record(
            record_route="companies", record_id=RECORD_ID
        )
        self.assertEqual(record["value"]["data"]["recordId"], RECORD_ID)
        runs = self.client.list_ingestion_runs(record_route="companies")
        self.assertEqual(runs["value"]["runs"], [])

        count = len(self.requests)
        with self.assertRaises(TypeError):
            self.client.get_record(
                entity_route="companies", record_id=RECORD_ID
            )
        with self.assertRaises(TypeError):
            self.client.list_ingestion_runs(entity_route="companies")
        self.assertEqual(len(self.requests), count)



if __name__ == "__main__":
    unittest.main()

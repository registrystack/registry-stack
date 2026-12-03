from __future__ import annotations

import copy
import hashlib
import http.server
import json
import threading
import unittest
from pathlib import Path

from bootstrap import ensure_built

ensure_built()

from registry_discovery_client import (
    DiscoveryClient,
    DiscoveryClientError,
    accept_selection,
    renew_unchanged_selection,
    select_evidence_alternative,
    select_evidence_service,
    validate_selection_structure,
)


def with_derived_binding_id(value: dict[str, object]) -> dict[str, object]:
    identity = {
        "conformsTo": value["conformsTo"],
        "endpointUrl": value["endpointUrl"],
        "evidenceTypeIds": value["evidenceTypeIds"],
        "operationFamilyIds": value["operationFamilyIds"],
        "semanticClassIds": value["semanticClassIds"],
        "serviceId": value["serviceId"],
        "serviceKind": value["serviceKind"],
    }
    canonical = json.dumps(
        identity,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    digest = hashlib.sha256(canonical).hexdigest()
    return {
        **value,
        "bindingId": f"urn:registrystack:discovery:binding:sha256:{digest}",
    }


DIGEST = "sha256:" + "1" * 64
NEXT_DIGEST = "sha256:" + "2" * 64
NEWEST_DIGEST = "sha256:" + "3" * 64
SERVICE = with_derived_binding_id({
    "recordId": "record-a",
    "serviceId": "urn:example:service:a",
    "serviceKind": "evidence",
    "title": "Evidence service",
    "description": "Issues minimum-disclosure evidence",
    "endpointUrl": "https://provider.example/evidence",
    "publisherId": "urn:example:publisher",
    "legalIssuerId": "urn:example:legal-issuer",
    "technicalProviderId": "urn:example:technical-provider",
    "jurisdictions": ["urn:example:jurisdiction"],
    "conformsTo": ["urn:example:profile"],
    "evidenceTypeIds": ["urn:example:evidence-type"],
    "semanticClassIds": [],
    "operationFamilyIds": [],
    "originId": "origin-a",
    "originUrl": "https://provider.example/catalog.jsonld",
    "originContentDigest": DIGEST,
    "originFetchedAt": "2026-08-15T00:00:00Z",
})

def evidence_resolution() -> dict[str, object]:
    return select_evidence_alternative({
        "requirementId": "urn:example:requirement",
        "jurisdiction": "urn:example:jurisdiction",
        "mappingRevision": DIGEST,
        "alternatives": [{
            "evidenceTypeListId": "urn:example:list",
            "evidenceTypeIds": ["urn:example:evidence-type"],
            "mappingId": "urn:example:mapping",
            "mappingAuthorityId": "urn:example:mapping-authority",
        }],
    })


def evidence_selection(service: dict[str, object] | None = None) -> dict[str, object]:
    selected_service = SERVICE if service is None else service
    return select_evidence_service(
        {"catalogRevision": DIGEST, "items": [selected_service]},
        {
            "recordId": selected_service["recordId"],
            "evidenceTypeId": "urn:example:evidence-type",
            "resolution": evidence_resolution(),
        },
    )


def evidence_acceptance_subject(candidate: dict[str, object]) -> dict[str, object]:
    """Project only the fields this adopter has independently pinned."""
    return {
        "serviceKind": candidate["serviceKind"],
        "serviceId": candidate["serviceId"],
        "endpointUrl": candidate["endpointUrl"],
        "publisherId": candidate.get("publisherId"),
        "legalIssuerId": candidate.get("legalIssuerId"),
        "technicalProviderId": candidate.get("technicalProviderId"),
        "jurisdictions": candidate["jurisdictions"],
        "conformsTo": candidate["conformsTo"],
        "matchedCapability": candidate["matchedCapability"],
        "evidenceResolution": candidate.get("evidenceResolution"),
        "mappingRevision": candidate.get("mappingRevision"),
        "originId": candidate["originId"],
        "originUrl": candidate["originUrl"],
    }


EVIDENCE_ACCEPTANCE_PINS = {
    "serviceKind": "evidence",
    "serviceId": "urn:example:service:a",
    "endpointUrl": "https://provider.example/evidence",
    "publisherId": "urn:example:publisher",
    "legalIssuerId": "urn:example:legal-issuer",
    "technicalProviderId": "urn:example:technical-provider",
    "jurisdictions": ["urn:example:jurisdiction"],
    "conformsTo": ["urn:example:profile"],
    "matchedCapability": {
        "kind": "evidence-type",
        "id": "urn:example:evidence-type",
    },
    "evidenceResolution": {
        "requirementId": "urn:example:requirement",
        "jurisdiction": "urn:example:jurisdiction",
        "mappingRevision": DIGEST,
        "evidenceTypeListId": "urn:example:list",
        "evidenceTypeIds": ["urn:example:evidence-type"],
        "mappingId": "urn:example:mapping",
        "mappingAuthorityId": "urn:example:mapping-authority",
    },
    "mappingRevision": DIGEST,
    "originId": "origin-a",
    "originUrl": "https://provider.example/catalog.jsonld",
}


def accepts_expected_evidence(candidate: dict[str, object]) -> bool:
    return evidence_acceptance_subject(candidate) == EVIDENCE_ACCEPTANCE_PINS


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if not self.path.startswith("/v1/services"):
            self.send_error(404)
            return
        self._json({
            "catalogRevision": DIGEST,
            "items": [{
                **SERVICE,
                "futureServiceMetadata": {"label": "ignored"},
            }],
            "futureSearchMetadata": {"label": "ignored"},
        })

    def do_POST(self) -> None:
        if self.path != "/v1/evidence-types/resolve":
            self.send_error(404)
            return
        self._json({
            "requirementId": "urn:example:requirement",
            "mappingRevision": DIGEST,
            "alternatives": [{
                "evidenceTypeListId": "urn:example:list",
                "evidenceTypeIds": ["urn:example:evidence-type"],
                "mappingId": "urn:example:mapping",
                "mappingAuthorityId": "urn:example:mapping-authority",
                "futureAlternativeMetadata": {"label": "ignored"},
            }],
            "futureResolutionMetadata": {"label": "ignored"},
        })

    def _json(self, value: object) -> None:
        body = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


class ProblemHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        name = self.path.split("/")[1]
        status, title = PROBLEMS[name]
        body = json.dumps({
            "type": f"https://id.registrystack.org/problems/registry-discovery/{name}",
            "title": title,
            "status": status,
        }).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/problem+json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


PROBLEMS = {
    "not-found": (404, "Not found"),
    "invalid-request": (400, "Invalid request"),
    "result-bound-exceeded": (422, "Result bound exceeded"),
}
CODES = {
    "not-found": "request.not-found",
    "invalid-request": "request.invalid",
    "result-bound-exceeded": "request.result-bound-exceeded",
}


class DiscoveryClientTests(unittest.TestCase):
    def test_a_problem_names_its_kind_in_kebab_case(self) -> None:
        for name, (status, _title) in PROBLEMS.items():
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ProblemHandler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                client = DiscoveryClient(
                    f"http://127.0.0.1:{server.server_port}/{name}/"
                )
                with self.assertRaises(DiscoveryClientError) as caught:
                    client.search_evidence_services({
                        "evidenceTypeId": "urn:example:evidence-type",
                    })
                self.assertEqual(caught.exception.kind, "problem")
                self.assertEqual(caught.exception.status, status)
                self.assertEqual(caught.exception.problem, name)
                self.assertEqual(caught.exception.code, CODES[name])
                self.assertIsNone(caught.exception.problem_type)
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

    def test_development_peer_is_accepted_unless_explicitly_refused(self) -> None:
        class DevelopmentHandler(Handler):
            def end_headers(self) -> None:
                self.send_header("Registry-Posture", "production, development")
                super().end_headers()

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DevelopmentHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base_url = f"http://127.0.0.1:{server.server_port}/"
            query = {"evidenceTypeId": "urn:example:evidence-type"}
            for options in ({}, {"refuse_development_peer": False}, {"refuse_development_peer": True}):
                with self.subTest(options=options):
                    client = DiscoveryClient(base_url, **options)
                    if options.get("refuse_development_peer"):
                        with self.assertRaises(DiscoveryClientError) as caught:
                            client.search_evidence_services(query)
                        self.assertEqual(caught.exception.kind, "development-peer")
                    else:
                        self.assertEqual(len(client.search_evidence_services(query)["items"]), 1)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_search_resolve_and_inert_selection(self) -> None:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = DiscoveryClient(f"http://127.0.0.1:{server.server_port}/")
            found = client.search_evidence_services({
                "evidenceTypeId": "urn:example:evidence-type",
            })
            resolved = client.resolve_evidence_types({
                "requirementId": "urn:example:requirement",
            })
            self.assertNotIn("futureSearchMetadata", found)
            self.assertNotIn("futureServiceMetadata", found["items"][0])
            self.assertNotIn("futureResolutionMetadata", resolved)
            self.assertNotIn(
                "futureAlternativeMetadata",
                resolved["alternatives"][0],
            )
            resolution = select_evidence_alternative(resolved)
            request = {
                "recordId": "record-a",
                "evidenceTypeId": "urn:example:evidence-type",
                "resolution": resolution,
            }
            selection = client.select_evidence_service(found, request)
            self.assertEqual(selection["originContentDigest"], DIGEST)
            self.assertEqual(
                select_evidence_service(found, request)["endpointUrl"],
                SERVICE["endpointUrl"],
            )
            self.assertEqual(
                selection["evidenceResolution"]["requirementId"],
                "urn:example:requirement",
            )
            self.assertEqual(validate_selection_structure(selection)["recordId"], "record-a")
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

        self.assertEqual(json.loads(json.dumps(selection))["recordId"], "record-a")

    def test_persisted_selection_refuses_positional_and_extended_capability_objects(self) -> None:
        fixture = (
            Path(__file__).resolve().parents[4]
            / "products/discovery/fixtures/compatibility/pre-retirement-evidence-selection.json"
        )
        valid = json.loads(fixture.read_text())
        fields = (
            "recordId bindingId serviceId serviceKind endpointUrl publisherId operatorId "
            "registryAuthorityId legalIssuerId technicalProviderId jurisdictions conformsTo "
            "evidenceTypeIds semanticClassIds operationFamilyIds matchedCapability evidenceResolution "
            "originId originUrl originContentDigest originFetchedAt catalogRevision mappingRevision"
        )
        for invalid in (
            [valid.get(field) for field in fields.split()],
            {**valid, "matchedCapability": {**valid["matchedCapability"], "unexpected": True}},
            {**valid, "matchedCapability": ["evidence-type", valid["matchedCapability"]["id"]]},
        ):
            with self.assertRaises(DiscoveryClientError) as caught:
                accept_selection(invalid, lambda _: self.fail("invoked acceptance"))
            self.assertEqual(caught.exception.kind, "query")
        self.assertEqual(validate_selection_structure(valid), valid)

    def test_shared_raw_http_responses(self) -> None:
        fixtures = (
            Path(__file__).resolve().parents[3]
            / "registry-discovery-client/tests/fixtures/http-responses.json"
        )
        for case in json.loads(fixtures.read_text()):
            with self.subTest(case=case["name"]):
                class FixtureHandler(Handler):
                    def do_GET(self) -> None:
                        self.respond()

                    def do_POST(self) -> None:
                        self.respond()

                    def respond(self) -> None:
                        body = case["body"].encode()
                        self.send_response(case["status"])
                        self.send_header("Content-Type", case["mediaType"])
                        self.send_header("Content-Length", str(len(body)))
                        for header in case.get("traceparents", []):
                            self.send_header("traceparent", header)
                        self.end_headers()
                        self.wfile.write(body)

                with http.server.ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler) as server:
                    thread = threading.Thread(target=server.serve_forever, daemon=True)
                    thread.start()
                    try:
                        client = DiscoveryClient(f"http://127.0.0.1:{server.server_port}/")
                        filters = {"evidenceTypeId": "urn:example:evidence-type"}
                        if case["kind"] == "success":
                            result = client.search_evidence_services(filters)
                            self.assertEqual(result["items"][0]["recordId"], "record-a")
                            self.assertNotIn("futureSearchMetadata", result)
                            self.assertNotIn("futureServiceMetadata", result["items"][0])
                        else:
                            with self.assertRaises(DiscoveryClientError) as caught:
                                if case.get("resolve"):
                                    client.resolve_evidence_types({"requirementId": "urn:example:requirement"})
                                else:
                                    client.search_evidence_services(filters)
                            error = caught.exception
                            self.assertEqual(error.kind, case["kind"])
                            if case["kind"] == "problem":
                                self.assertEqual(error.status, case["status"])
                                self.assertEqual(error.problem, case.get("problem"))
                                self.assertEqual(error.problem_type, case.get("problemType"))
                                self.assertEqual(error.code, case["code"])
                                self.assertEqual(error.trace_id, case.get("traceId"))
                                self.assertNotIn("service-text-canary", str(error))
                                self.assertNotIn("service-detail-canary", str(error))
                                self.assertNotIn("futureRecovery", vars(error))
                                if case.get("problemType"):
                                    for diagnostic in (str(error), repr(error)):
                                        self.assertNotIn(case["problemType"], diagnostic)
                                        self.assertNotIn(case["code"], diagnostic)
                    finally:
                        server.shutdown()
                        thread.join()

    def test_exact_local_acceptance_precedes_credentials_and_native_io(self) -> None:
        selection = evidence_selection()
        events: list[str] = []

        def accept(candidate: dict[str, object]) -> bool:
            events.append("local-acceptance")
            return accepts_expected_evidence(candidate)

        accepted = accept_selection(selection, accept)
        events.append("credential-construction")
        events.append("native-io")

        self.assertEqual(
            events,
            ["local-acceptance", "credential-construction", "native-io"],
        )
        self.assertEqual(accepted.endpoint_url, SERVICE["endpointUrl"])
        self.assertEqual(accepted.selection, selection)

        mutations: dict[str, dict[str, object]] = {}

        changed = copy.deepcopy(selection)
        changed["endpointUrl"] = "https://attacker.example/evidence"
        mutations["endpoint"] = with_derived_binding_id(changed)

        changed = copy.deepcopy(selection)
        changed["serviceId"] = "urn:example:service:other"
        mutations["service identity"] = with_derived_binding_id(changed)

        changed = copy.deepcopy(selection)
        changed["legalIssuerId"] = "urn:example:legal-issuer:other"
        mutations["legal issuer"] = changed

        changed = copy.deepcopy(selection)
        changed["technicalProviderId"] = "urn:example:technical-provider:other"
        mutations["technical provider"] = changed

        changed = copy.deepcopy(selection)
        changed["conformsTo"] = ["urn:example:profile:other"]
        mutations["profile"] = with_derived_binding_id(changed)

        changed = copy.deepcopy(selection)
        changed["jurisdictions"] = ["urn:example:jurisdiction:other"]
        changed["evidenceResolution"]["jurisdiction"] = (
            "urn:example:jurisdiction:other"
        )
        mutations["jurisdiction"] = changed

        changed = copy.deepcopy(selection)
        changed["evidenceTypeIds"] = ["urn:example:evidence-type:other"]
        changed["matchedCapability"]["id"] = "urn:example:evidence-type:other"
        changed["evidenceResolution"]["evidenceTypeIds"] = [
            "urn:example:evidence-type:other"
        ]
        mutations["capability"] = with_derived_binding_id(changed)

        changed = copy.deepcopy(selection)
        changed["evidenceResolution"]["mappingAuthorityId"] = (
            "urn:example:mapping-authority:other"
        )
        mutations["mapping context"] = changed

        changed = copy.deepcopy(selection)
        changed.pop("evidenceResolution")
        changed.pop("mappingRevision")
        mutations["missing resolution context"] = changed

        for label, candidate in mutations.items():
            with self.subTest(label=label):
                self.assertEqual(validate_selection_structure(candidate), candidate)
                rejected_events: list[str] = []

                def reject_unpinned(value: dict[str, object]) -> bool:
                    rejected_events.append("local-acceptance")
                    return accepts_expected_evidence(value)

                with self.assertRaises(DiscoveryClientError) as caught:
                    accepted_candidate = accept_selection(candidate, reject_unpinned)
                    rejected_events.append("credential-construction")
                    _ = accepted_candidate.endpoint_url
                    rejected_events.append("native-io")
                self.assertEqual(caught.exception.kind, "local-acceptance-refused")
                self.assertEqual(rejected_events, ["local-acceptance"])

    def test_renewal_only_updates_provenance_for_the_same_accepted_subject(self) -> None:
        previous = evidence_selection()
        current = copy.deepcopy(previous)
        current["originContentDigest"] = NEXT_DIGEST
        current["originFetchedAt"] = "2026-08-25T00:00:00Z"
        current["catalogRevision"] = NEWEST_DIGEST

        renewed = renew_unchanged_selection(previous, current)
        self.assertEqual(renewed, current)
        self.assertEqual(renewed["originContentDigest"], NEXT_DIGEST)
        self.assertEqual(renewed["originFetchedAt"], "2026-08-25T00:00:00Z")
        self.assertEqual(renewed["catalogRevision"], NEWEST_DIGEST)
        self.assertEqual(
            accept_selection(renewed, accepts_expected_evidence).endpoint_url,
            SERVICE["endpointUrl"],
        )

        token_constructions = 0
        native_calls = 0

        def continue_after_renewal(
            baseline: dict[str, object],
            candidate: dict[str, object],
        ) -> dict[str, object]:
            nonlocal token_constructions, native_calls
            result = renew_unchanged_selection(baseline, candidate)
            token_constructions += 1
            native_calls += 1
            return result

        changed_subjects: dict[str, dict[str, object]] = {}

        changed = copy.deepcopy(current)
        changed["legalIssuerId"] = "urn:example:legal-issuer:other"
        changed_subjects["issuer"] = changed

        changed = copy.deepcopy(current)
        changed["jurisdictions"] = ["urn:example:jurisdiction:other"]
        changed["evidenceResolution"]["jurisdiction"] = (
            "urn:example:jurisdiction:other"
        )
        changed_subjects["jurisdiction"] = changed

        changed = copy.deepcopy(current)
        changed["mappingRevision"] = NEXT_DIGEST
        changed["evidenceResolution"]["mappingRevision"] = NEXT_DIGEST
        changed_subjects["mapping revision"] = changed

        changed = copy.deepcopy(current)
        changed["evidenceResolution"]["mappingAuthorityId"] = (
            "urn:example:mapping-authority:other"
        )
        changed_subjects["mapping authority"] = changed

        changed = copy.deepcopy(current)
        changed.pop("evidenceResolution")
        changed.pop("mappingRevision")
        changed_subjects["missing resolution context"] = changed

        changed = copy.deepcopy(current)
        changed["endpointUrl"] = "https://provider.example/evidence-v2"
        changed_subjects["endpoint"] = with_derived_binding_id(changed)

        changed = copy.deepcopy(current)
        changed["conformsTo"] = ["urn:example:profile:other"]
        changed_subjects["profile"] = with_derived_binding_id(changed)

        changed = copy.deepcopy(current)
        changed["evidenceTypeIds"] = ["urn:example:evidence-type:other"]
        changed["matchedCapability"]["id"] = "urn:example:evidence-type:other"
        changed["evidenceResolution"]["evidenceTypeIds"] = [
            "urn:example:evidence-type:other"
        ]
        changed_subjects["capability"] = with_derived_binding_id(changed)

        for label, candidate in changed_subjects.items():
            with self.subTest(label=label), self.assertRaises(
                DiscoveryClientError
            ) as caught:
                continue_after_renewal(previous, candidate)
            self.assertEqual(caught.exception.kind, "selection-changed")

        reselected = changed_subjects["issuer"]
        new_pins = copy.deepcopy(EVIDENCE_ACCEPTANCE_PINS)
        new_pins["legalIssuerId"] = "urn:example:legal-issuer:other"
        explicitly_accepted = accept_selection(
            reselected,
            lambda candidate: evidence_acceptance_subject(candidate) == new_pins,
        )
        self.assertEqual(
            explicitly_accepted.selection["legalIssuerId"],
            "urn:example:legal-issuer:other",
        )

        with self.assertRaises(DiscoveryClientError) as caught:
            reselected = select_evidence_service(
                {"catalogRevision": NEWEST_DIGEST, "items": []},
                {
                    "recordId": previous["recordId"],
                    "evidenceTypeId": "urn:example:evidence-type",
                    "resolution": evidence_resolution(),
                },
            )
            token_constructions += 1
            native_calls += 1
            _ = reselected
        self.assertEqual(caught.exception.kind, "no-matching-service")
        self.assertEqual(token_constructions, 0)
        self.assertEqual(native_calls, 0)

    def test_configuration_failure_has_a_stable_kind(self) -> None:
        with self.assertRaises(DiscoveryClientError) as caught:
            DiscoveryClient("http://provider.example.invalid/")
        self.assertEqual(caught.exception.kind, "configuration")

    def test_supported_large_response_remains_selectable(self) -> None:
        items = []
        for index in range(1_100):
            suffix = f"{index:04d}"
            items.append(with_derived_binding_id({
                **SERVICE,
                "recordId": f"record-{suffix}",
                "serviceId": f"urn:example:service:{suffix}",
                "description": "x" * 4_096,
            }))
        response = {"catalogRevision": DIGEST, "items": items}
        encoded = json.dumps(response, separators=(",", ":")).encode()
        self.assertGreater(len(encoded), 4 * 1024 * 1024)
        self.assertLess(len(encoded), 16 * 1024 * 1024)

        selection = select_evidence_service(response, {
            "recordId": "record-0000",
            "evidenceTypeId": "urn:example:evidence-type",
        })
        self.assertEqual(selection["recordId"], "record-0000")

    def test_configuration_values_are_bounded_and_value_free(self) -> None:
        invalid_configurations = [
            {"attempt_timeout_seconds": 1e300},
            {"connect_timeout_seconds": float("inf")},
            {"maximum_response_bytes": True},
            {"trusted_root_certificates": bytearray(b"not ordinary bytes")},
            {"trusted_root_certificates": b"x" * (4 * 1024 * 1024 + 1)},
        ]
        for options in invalid_configurations:
            with self.subTest(options=options), self.assertRaises(DiscoveryClientError) as caught:
                DiscoveryClient("https://provider.example.invalid/", **options)
            self.assertEqual(caught.exception.kind, "configuration")
            self.assertEqual(
                str(caught.exception),
                "the Discovery client configuration is invalid",
            )

        with self.assertRaises(DiscoveryClientError) as caught:
            DiscoveryClient(1)
        self.assertEqual(caught.exception.kind, "configuration")
        self.assertEqual(
            str(caught.exception),
            "the Discovery client configuration is invalid",
        )

    def test_none_means_omission_for_optional_configuration(self) -> None:
        client = DiscoveryClient(
            "https://provider.example.invalid/",
            attempt_timeout_seconds=None,
            connect_timeout_seconds=None,
            maximum_response_bytes=None,
            trusted_root_certificates=None,
        )
        self.assertIsInstance(client, DiscoveryClient)

        with self.assertRaises(TypeError):
            DiscoveryClient(
                "https://provider.example.invalid/", request_timeout_seconds=1.0
            )

    def test_query_and_selection_values_use_stable_errors(self) -> None:
        client = DiscoveryClient("https://provider.example.invalid/")
        cyclic: dict[str, object] = {}
        cyclic["self"] = cyclic
        nested: object = {}
        for _ in range(128):
            nested = {"next": nested}

        class JsonLike:
            def __iter__(self) -> object:
                raise AssertionError("the binding must not invoke caller conversion hooks")

        invalid_operations = [
            lambda: client.search_services(cyclic),
            lambda: client.search_services(nested),
            lambda: client.search_services({"serviceKind": JsonLike()}),
            lambda: client.resolve_evidence_types({"requirementId": JsonLike()}),
            lambda: client.search_services({"serviceKind": "secret-filter-canary"}),
            lambda: client.search_services(({"serviceKind": []},)),
            lambda: select_evidence_service([], {"recordId": "record-a"}),
        ]
        for operation in invalid_operations:
            with self.subTest(operation=operation), self.assertRaises(DiscoveryClientError) as caught:
                operation()
            self.assertEqual(caught.exception.kind, "query")
            self.assertEqual(str(caught.exception), "the Discovery query is invalid")
            self.assertNotIn("secret-filter-canary", str(caught.exception))


if __name__ == "__main__":
    unittest.main()

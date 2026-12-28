#!/usr/bin/env python3
"""Focused generator proofs. The full generator additionally checks the real runtime."""
from __future__ import annotations
import copy
import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT=Path(__file__).with_name("generate_openapi.py")
SPEC=importlib.util.spec_from_file_location("casework_openapi",SCRIPT)
GEN=importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name]=GEN
SPEC.loader.exec_module(GEN)


def contract():
    entries=[{"code":"request.invalid","uri":"https://id.registrystack.org/problems/registry-casework/request/invalid","title":"Invalid request","description":"The request is invalid.","httpStatuses":[400]}]
    operations=[{"method":endpoint.method,"path":endpoint.path,"successStatuses":[200],"acceptsJson":endpoint.body is not None,"extractsPath":"{" in endpoint.path,"extractsQuery":endpoint.query is not None,"problems":["request.invalid"]} for endpoint in GEN.ENDPOINTS]
    return {"entries":entries,"operations":operations,"frameworkProblems":[],"packageVersion":"1.2.3","reviewWireExamples":{}}


class PackageVersionTests(unittest.TestCase):
    def test_openapi_uses_runtime_package_version(self):
        wire = {"inputRoots": [], "schemas": {}}
        with patch.object(GEN, "ENDPOINTS", []):
            document = GEN.document(contract(), wire)
        self.assertEqual(document["info"]["version"], "1.2.3")


class PublishedReleaseContractTests(unittest.TestCase):
    def test_file_slot_and_read_version_are_explicit(self):
        paths=json.loads(GEN.OUTPUT.read_text())["paths"]
        file=paths["/v1/review-tasks/{taskId}/file"]
        for verb in ["put", "get", "delete"]:
            headers={item["name"] for item in file[verb]["parameters"]}
            self.assertTrue({"Registry-Review-File-Field", "Registry-Review-File-Index"} <= headers)
        for path in ["/v1/review-tasks/{taskId}/file/content", "/v1/review-tasks/{taskId}/context/file",
                     "/v1/review-requests/{requestId}/result/file"]:
            headers={item["name"] for item in paths[path]["get"]["parameters"]}
            self.assertIn("Registry-Review-File-Version", headers)

    def test_formal_return_capability_is_optional_on_the_review_policy(self):
        paths = json.loads(GEN.OUTPUT.read_text())["paths"]
        response = paths["/v1/review-policies/{policyId}"]["get"]["responses"]["200"]
        header = response["headers"]["Registry-Review-Return"]
        self.assertEqual(header["schema"]["const"], "registry.review.return.v1")
        self.assertFalse(header.get("required", False))
        self.assertEqual(response["content"]["application/json"]["schema"],
                         GEN.ref("ReviewPolicyClosure"))

    def test_timed_review_uses_owner_evidence_and_distinguishes_retention_loss(self):
        doc = json.loads(GEN.OUTPUT.read_text())
        paths = doc["paths"]
        policy = paths["/v1/review-policies/{policyId}"]["get"]["responses"]["200"]
        self.assertEqual(policy["headers"]["Registry-Review-Expiry"]["schema"]["const"],
                         "registry.review.expiry.v1")
        create = paths["/v1/review-requests/timed"]["post"]
        for code in ["200", "201"]:
            self.assertTrue(create["responses"][code]["headers"]["Registry-Review-Producer"]["required"])
        receipt = paths["/v1/review-requests/{requestId}/acceptance"]["get"]
        self.assertEqual(receipt["responses"]["200"]["content"]["application/json"]["schema"],
                         GEN.ref("ReviewAcceptance"))
        settle = paths["/v1/review-requests/{requestId}/expire"]["post"]
        self.assertEqual(settle["requestBody"]["content"]["application/json"]["schema"],
                         GEN.ref("TimedReviewRequestAccepted"))
        self.assertEqual(settle["responses"]["200"]["content"]["application/json"]["schema"],
                         GEN.ref("ReviewResult"))
        self.assertTrue(settle["responses"]["410"]["x-registry-empty-answer"])
        self.assertNotIn("content", settle["responses"]["202"])
        self.assertNotIn("Idempotency-Key", {p["name"] for p in settle["parameters"]})

    def test_lost_acceptance_is_a_read_bound_to_two_required_headers(self):
        paths = json.loads(GEN.OUTPUT.read_text())["paths"]
        route = paths["/v1/review-submissions/acceptance"]
        self.assertEqual(set(route), {"get"})
        op = route["get"]
        self.assertNotIn("requestBody", op)
        self.assertEqual({p["name"] for p in op["parameters"] if p.get("required")},
                         {"Idempotency-Key", "Registry-Review-Submission-Digest"})
        self.assertEqual(op["responses"]["200"]["content"]["application/json"]["schema"],
                         GEN.ref("ReviewAcceptance"))
        self.assertTrue(op["responses"]["200"]["headers"]["Registry-Review-Producer"]["required"])
        self.assertNotIn("201", op["responses"])
        self.assertIn("404", op["responses"])
        self.assertIn("410", op["responses"])

    def test_single_redelivery_requires_a_reason_key_and_observed_generation(self):
        doc = json.loads(GEN.OUTPUT.read_text())
        route = "/v1/operator/completion-deliveries/{eventId}/redeliver"
        op = doc["paths"][route]["post"]
        self.assertEqual(op["operationId"], "redeliverCompletion")
        self.assertIn("204", op["responses"])
        self.assertEqual({p["name"] for p in op["parameters"] if p.get("required")},
                         {"eventId", "Idempotency-Key", "If-Match"})
        self.assertEqual(op["requestBody"]["content"]["application/json"]["schema"],
                         GEN.ref("CompletionRedeliveryRequest"))
        schema = doc["components"]["schemas"]["CompletionRedeliveryRequest"]
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(schema["required"], ["reasonCode"])
        delivery = doc["components"]["schemas"]["CompletionDelivery"]
        self.assertNotIn("redeliveryGeneration", delivery["required"])
        generation = delivery["properties"]["redeliveryGeneration"]
        self.assertEqual(generation["type"], "integer")
        self.assertEqual(generation["minimum"], 1)

    def test_operator_reads_have_closed_filters_and_no_source_authority(self):
        paths = json.loads(GEN.OUTPUT.read_text())["paths"]
        for collection, key, state in (
            ("review-requests", "requestId", "OperatorReviewState"),
            ("completion-deliveries", "eventId", "CompletionDeliveryState"),
        ):
            route = "/v1/operator/" + collection
            for suffix in ("", "/{" + key + "}"):
                operations = paths[route + suffix]
                self.assertEqual(list(operations), ["get"])
                params = operations["get"]["parameters"]
                query = {p["name"]:p["schema"] for p in params if p["in"]=="query"}
                expected = {"accessProfile"}
                if not suffix:
                    expected.update(("cursor", "limit", "state", "minAgeSeconds"))
                    if key == "eventId":
                        expected.add("requestId")
                    self.assertEqual(query["state"], GEN.ref(state))
                    self.assertEqual(query["minAgeSeconds"]["minimum"], 0)
                self.assertEqual(set(query), expected)
                self.assertFalse(any("source" in p["name"].lower() for p in params))

    def test_only_supervision_accepts_optional_task_state(self):
        document = json.loads(GEN.OUTPUT.read_text())
        schemas = document["components"]["schemas"]
        state = schemas["SupervisoryReviewTask"]["properties"]["state"]
        self.assertEqual(state, GEN.ref("SupervisoryReviewTaskState"))
        self.assertCountEqual(schemas["SupervisoryReviewTaskState"]["enum"], ["open", "held", "decided"])

        path = "/v1/review-tasks/supervision"
        for route, operations in document["paths"].items():
            for method, operation in operations.items():
                if (route, method) != (path, "get") and not route.startswith("/v1/operator/"):
                    names = [p["name"] for p in operation.get("parameters", []) if p["in"] == "query"]
                    self.assertNotIn("state", names, operation["operationId"])

        for source, parameters in (
            ("generator", GEN.query_parameters("supervision", schemas)),
            ("published", document["paths"][path]["get"]["parameters"]),
        ):
            with self.subTest(source=source):
                queries = {p["name"]: p for p in parameters if p["in"] == "query"}
                self.assertEqual(queries["queue"]["schema"], GEN.bounded_identifier())
                for name in ("requestId", "cursor"):
                    self.assertEqual(queries[name]["schema"], {"type": "string", "format": "uuid"})
                self.assertIn("state", queries)
                self.assertEqual(queries["state"]["schema"], state)
                for name, terms in (
                    ("state", ("before pagination", "open", "held", "decided", "closed", "all states")),
                    ("queue", ("queue ID",)),
                    ("requestId", ("review request ID",)),
                ):
                    with self.subTest(parameter=name):
                        for term in terms:
                            self.assertIn(term, queries[name]["description"])
                for name in ("queue", "requestId", "cursor", "limit", "state"):
                    self.assertFalse(queries[name].get("required", False), name)

    def test_public_path_names_match_required_parameters(self):
        document = json.loads(GEN.OUTPUT.read_text())
        expected_names = {
            "policyId", "requestId", "askId", "followupId", "taskId", "grantId", "eventId",
            "teamId", "absenceId", "holidayId", "holidayRevision",
        }
        actual_names = set()
        for path, operations in document["paths"].items():
            names = re.findall(r"\{([^}]+)\}", path)
            actual_names.update(names)
            for operation in operations.values():
                parameters = [item for item in operation.get("parameters", []) if item["in"] == "path"]
                self.assertEqual([(item["name"], item["required"]) for item in parameters],
                                 [(name, True) for name in names], path)
        self.assertEqual(actual_names, expected_names)
        holiday = document["paths"]["/v1/directory/holidays/{holidayId}/revisions/{holidayRevision}"]["get"]
        self.assertEqual([item["schema"]["type"] for item in holiday["parameters"] if item["in"] == "path"],
                         ["string", "integer"])

    def test_release_refuses_source_headers_without_advertising_source_reads(self):
        document = json.loads(GEN.OUTPUT.read_text())
        release = document["paths"]["/v1/review-tasks/{taskId}/release"]["post"]
        headers = {parameter["name"] for parameter in release["parameters"] if parameter["in"] == "header"}
        self.assertEqual(headers, {"If-Match", "Idempotency-Key", "traceparent"})
        queries = {parameter["name"]: parameter for parameter in release["parameters"] if parameter["in"] == "query"}
        self.assertEqual(set(queries), {GEN.ACCESS_PROFILE_QUERY})
        self.assertFalse(queries[GEN.ACCESS_PROFILE_QUERY].get("required", False))
        self.assertEqual(release["security"], [{"bearerAuth": []}])
        self.assertEqual(release["responses"]["200"]["content"]["application/json"]["schema"], GEN.ref("ReviewTask"))
        codes = {
            code
            for response in release["responses"].values()
            if (problem := response["content"].get("application/problem+json"))
            for code in GEN.schema_problem_codes(document, problem["schema"])
        }
        self.assertEqual(
            {code for code in codes if code.startswith(("source.", "source-"))},
            {"source-profile.not-applicable"},
        )


class ProblemSchemaTests(unittest.TestCase):
    def test_development_failed_check_is_optional_and_ambiguity_is_untagged(self):
        schemas = GEN.problem_schemas(contract()["entries"] + [{
            "code": "access-profile.ambiguous",
            "uri": "https://id.registrystack.org/problems/registry-casework/access-profile/ambiguous",
            "title": "Access profile is ambiguous",
            "description": "More than one access profile applies.",
            "httpStatuses": [400],
        }])
        envelope = schemas["Problem"]
        self.assertEqual("string", envelope["properties"]["failedCheck"]["type"])
        self.assertNotIn("failedCheck", envelope["required"])
        self.assertNotIn("failedCheck", schemas["ProblemAccessProfileAmbiguous"]["properties"])


class GeneratedContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.wire=GEN.load_wire_schemas(GEN.ROOT)
        cls.schemas=GEN.merge_wire_schemas(cls.wire)
        cls.contract=contract()
        cls.document=GEN.document(cls.contract,cls.wire)

    def operation(self,path,method="get"):
        return self.document["paths"][path][method]

    def test_wire_model_has_policy_selection_and_no_dead_or_legacy_contracts(self):
        create=self.schemas["ReviewCreateRequest"]
        self.assertIn("policy",create["required"])
        self.assertNotIn("kind",create["properties"])
        selection=self.schemas["InputPolicySelection"]
        self.assertEqual(selection["required"],["id"])
        self.assertEqual(selection["dependentRequired"],{"version":["digest"],"digest":["version"]})
        for removed in ["WorkItem","ReviewerTask","ReviewKindPolicy","SourceBinding","TaskProposalIdentity","ReviewPageQuery","InboxView","InboxSort"]:
            self.assertNotIn(removed,self.schemas)
        GEN.verify_source(GEN.ROOT,self.document)

    def test_context_modes_and_decisions_come_from_rust_tagged_unions(self):
        context=self.schemas["InputReviewContext"]
        self.assertEqual({variant["properties"]["mode"]["const"] for variant in context["oneOf"]},{"submitted","current-source"})
        decisions=self.schemas["InputDecisionKind"]
        self.assertEqual({variant["properties"]["type"]["const"] for variant in decisions["oneOf"]},{"approve","approve-form","reject","changes-requested","answer"})
        for variant in decisions["oneOf"]:self.assertFalse(variant["additionalProperties"])

    def test_output_presence_and_input_omission_are_separate_contracts(self):
        self.assertIn("deadlineAt",self.schemas["ReviewTask"]["required"])
        self.assertNotIn("queue",self.schemas["ReviewCaseloadMoveRequest"].get("required",[]))
        for field in ["subject","requesterReference","receivedAt","createdAt"]:self.assertIn(field,self.schemas["ReviewTask"]["required"])
        self.assertIn("dependencies",self.schemas["ReviewPolicyClosure"]["required"])

    def test_review_title_is_optional_and_holder_equality_is_required(self):
        create = self.schemas["ReviewCreateRequest"]
        self.assertNotIn("title", create["required"])
        title = create["properties"]["title"]
        self.assertEqual(title["type"], "string")
        self.assertEqual(title["minLength"], 1)
        self.assertEqual(title["x-maximum-utf8-bytes"], 1024)
        for name in ("ReviewTask", "ReviewTaskContext", "OwnReviewDecision"):
            response = self.schemas[name]
            self.assertEqual(response["properties"]["title"]["type"], "string")
            self.assertNotIn("title", response["required"])
        task = self.schemas["ReviewTask"]
        self.assertEqual(task["properties"]["heldByCaller"]["type"], "boolean")
        self.assertIn("heldByCaller", task["required"])

    def test_work_is_optional_and_its_round_starts_at_one(self):
        create = self.schemas["ReviewCreateRequest"]
        self.assertNotIn("work", create["required"])
        self.assertIn("work", create["properties"])
        work = self.schemas["InputReviewWork"]
        self.assertFalse(work["additionalProperties"])
        self.assertEqual(set(work["required"]), {"procedure", "step"})
        for name in ("procedure", "step"):
            self.assertEqual(work["properties"][name]["minLength"], 1)
            self.assertEqual(work["properties"][name]["x-maximum-utf8-bytes"], 128)
        self.assertEqual(work["properties"]["round"]["minimum"], 1)
        for name in ("ReviewRequestView", "ReviewTask", "ReviewTaskContext", "ReviewResult"):
            self.assertNotIn("work", self.schemas[name]["properties"])

    def test_subject_binding_uses_exact_serde_type_name(self):
        binding=self.schemas["InputSubjectBinding"]
        self.assertIn("type",binding["required"])
        self.assertNotIn("subjectType",binding["properties"])
        self.assertEqual(set(binding["required"]),{"source","type","id","version","digest"})

    def test_component_references_resolve_and_digest_shape_is_closed(self):
        GEN.verify_refs(self.document)
        self.assertEqual(self.schemas["ContentDigest"]["pattern"],"^sha256:[0-9a-f]{64}$")
        changed=copy.deepcopy(self.document)
        changed["components"]["schemas"]["ReviewTask"]["properties"]["subject"]={"$ref":"#/components/schemas/Absent"}
        with self.assertRaisesRegex(ValueError,"unresolved"):GEN.verify_refs(changed)

    def test_deleted_paths_and_service_profile_boundaries(self):
        self.assertFalse(any(path.startswith(("/v1/work-items","/events/sources")) for path in self.document["paths"]))
        parameters=self.operation("/v1/task-grants/{grant_id}/assertion","post")["parameters"]
        self.assertFalse(any(parameter["name"] in (GEN.ACCESS_PROFILE_QUERY,GEN.SOURCE_PROFILE) for parameter in parameters))
        parameters=self.operation("/v1/review-requests","post")["parameters"]
        self.assertFalse(any(parameter["name"]==GEN.SOURCE_PROFILE for parameter in parameters))
        self.assertTrue(any(parameter["name"]==GEN.ACCESS_PROFILE_QUERY and parameter["in"]=="query" and not parameter["required"] for parameter in parameters))
        self.assertFalse(any(parameter["name"] in ("registry-casework-profile","registry-review-profile") for parameter in parameters))

    def test_review_accountability_rejects_source_headers_in_openapi(self):
        parameters=self.operation("/v1/review-accountability/{event_id}")["parameters"]
        header_names={parameter["name"] for parameter in parameters if parameter["in"]=="header"}
        self.assertNotIn(GEN.SOURCE_PROFILE,header_names)
        self.assertNotIn("registry-source-authorization",header_names)

    def test_mutation_revision_and_idempotency_fences_are_explicit(self):
        parameters=self.operation("/v1/review-tasks/{task_id}/decisions","post")["parameters"]
        self.assertEqual({parameter["name"] for parameter in parameters if parameter["required"] and parameter["in"]=="header"},{"If-Match","Idempotency-Key"})
        self.assertTrue(any(parameter["name"]==GEN.ACCESS_PROFILE_QUERY and parameter["in"]=="query" and not parameter["required"] for parameter in parameters))
        body=self.operation("/v1/review-tasks/{task_id}/decisions","post")["requestBody"]
        self.assertEqual(body["content"]["application/json"]["schema"],GEN.ref("ReviewTaskDecisionRequest"))
        preview=self.operation("/v1/directory/caseload/preview","post")
        self.assertEqual(preview["requestBody"]["content"]["application/json"]["schema"],GEN.ref("ReviewCaseloadMoveRequest"))
        apply=self.operation("/v1/directory/caseload/apply","post")
        self.assertEqual(apply["requestBody"]["content"]["application/json"]["schema"],GEN.ref("ReviewCaseloadApplyRequest"))

    def test_creation_and_recovery_document_bounded_explicit_producer_metadata(self):
        source=copy.deepcopy(self.contract)
        for operation in source["operations"]:
            if operation["method"]=="POST" and operation["path"]=="/v1/review-requests":
                operation["successStatuses"]=[200,201]
        responses=GEN.document(source,self.wire)["paths"]["/v1/review-requests"]["post"]["responses"]
        for status in ("200","201"):
            schema=responses[status]["headers"]["Registry-Review-Producer"]["schema"]
            self.assertEqual(schema["minLength"],1)
            self.assertEqual(schema["maxLength"],128)
            self.assertEqual(responses[status]["content"]["application/json"]["schema"],GEN.ref("ReviewRequestAccepted"))
        self.assertNotIn("Registry-Review-Producer",responses["400"]["headers"])

    def test_traceparent_is_optional_on_requests_and_required_on_responses(self):
        header = self.document["components"]["headers"]["TraceparentHeader"]
        self.assertIs(header.get("required"), True)
        for endpoint in GEN.ENDPOINTS:
            operation = self.operation(endpoint.path, endpoint.method.lower())
            request = next(p for p in operation["parameters"] if p["name"] == "traceparent")
            self.assertFalse(request["required"], endpoint.path)
            for response in operation["responses"].values():
                self.assertEqual(response["headers"]["traceparent"],
                                 {"$ref": "#/components/headers/TraceparentHeader"}, endpoint.path)

    def test_paired_validation_headers_use_closed_rust_reason_enum(self):
        headers=self.operation("/v1/review-requests","post")["responses"]["400"]["headers"]
        self.assertIn("Registry-Review-Validation-Path",headers)
        self.assertEqual(headers["Registry-Review-Validation-Reason"]["schema"],GEN.ref("ReviewValidationReason"))
        self.assertNotIn("Registry-Casework-Validation-Path",headers)
        staff=self.operation("/v1/review-tasks/{task_id}/decisions","post")["responses"]["400"]["headers"]
        self.assertIn("Registry-Casework-Validation-Path",staff)
        self.assertNotIn("Registry-Casework-Validation-Allowed",headers)
        allowed=staff["Registry-Casework-Validation-Allowed"]["schema"]["pattern"]
        self.assertRegex("approved,approved-with-note",allowed)
        self.assertNotRegex("approved, rejected",allowed)
        self.assertIn("public-reason-required",self.schemas["ReviewValidationReason"]["enum"])
        self.assertIn("policy-not-allowed",self.schemas["ReviewValidationReason"]["enum"])
        self.assertNotIn("kind-not-allowed",self.schemas["ReviewValidationReason"]["enum"])

    def test_review_file_routes_carry_raw_bytes_and_their_digest(self):
        upload=self.document["paths"]["/v1/review-tasks/{task_id}/file"]["put"]
        file_bytes={"*/*":{"schema":{"type":"string","contentMediaType":"application/octet-stream"}}}
        self.assertEqual(upload["requestBody"]["content"],file_bytes)
        headers={item["name"]:item["required"] for item in upload["parameters"] if item["in"]=="header"}
        self.assertTrue(headers["Registry-Content-Digest"])
        self.assertNotIn("Content-Length", headers, "a browser sets it, and a page cannot")
        self.assertNotIn("Idempotency-Key",headers)
        for path in ("/v1/review-tasks/{task_id}/file/content","/v1/review-requests/{request_id}/result/file"):
            answer=self.document["paths"][path]["get"]["responses"]["200"]
            self.assertEqual(answer["content"],file_bytes)
            self.assertEqual(answer["headers"]["Content-Disposition"]["schema"],{"const":"attachment"})
        producer={item["name"] for item in self.document["paths"]["/v1/review-requests/{request_id}/result/file"]["get"]["parameters"]}
        self.assertNotIn(GEN.SOURCE_PROFILE,producer)

    def test_supplement_and_successor_headers_and_envelopes(self):
        base="/v1/review-requests/{request_id}"
        upload=self.operation(base+"/follow-ups/{followup_id}/file", "put")
        headers={item["name"]:item["required"] for item in upload["parameters"] if item["in"]=="header"}
        self.assertTrue(headers["Registry-Content-Digest"])
        self.assertNotIn("Registry-Review-File-Field", headers)
        read=self.operation("/v1/review-tasks/{task_id}/follow-ups/{followup_id}/file", "get")
        headers={item["name"]:item["required"] for item in read["parameters"] if item["in"]=="header"}
        self.assertTrue(headers["Registry-Review-File-Version"])
        correct=json.loads(GEN.OUTPUT.read_text())["paths"]["/v1/review-requests/{requestId}/successors"]["post"]
        self.assertEqual(correct["requestBody"]["content"]["application/json"]["schema"], GEN.ref("ReviewCorrection"))
        for status in ("200","201"):
            response=correct["responses"][status]
            self.assertTrue(response["headers"]["Registry-Review-Producer"]["required"])
            self.assertEqual(response["content"]["application/json"]["schema"],GEN.ref("ReviewSuccessor"))
        self.assertEqual(set(self.schemas["ReviewCorrection"]["required"]),{"previous","request"})
        self.assertIn("x-registry-office",self.schemas["ReviewPolicyClosure"]["properties"]["displaySchema"].get("properties",{}))
        # The closure stores a raw authored schema, including its omissions.
        self.assertEqual(set(self.schemas["OfficeControls"]["required"]),{"procedure","step"})
        self.assertNotIn("optional",self.schemas["FollowUpRule"]["required"])

    def test_all_routes_preserve_casework_native_problem_uris(self):
        for endpoint in GEN.ENDPOINTS:
            operation=self.operation(endpoint.path,endpoint.method.lower())
            schema=operation["responses"]["400"]["content"]["application/problem+json"]["schema"]
            component=self.document["components"]["schemas"][schema["$ref"].rsplit("/",1)[1]]
            uri=component["allOf"][1]["properties"]["type"]["const"]
            expected="https://id.registrystack.org/problems/registry-casework/"
            self.assertEqual(uri,expected+"request/invalid",endpoint.path)

    def test_result_lookup_keeps_pending_concealed_and_expired_bodyless(self):
        changed=contract()
        for op in changed["operations"]:
            if op["path"]=="/v1/review-requests/{request_id}/result":op["successStatuses"]=[200,202,404,410]
        responses=GEN.document(changed,self.wire)["paths"]["/v1/review-requests/{request_id}/result"]["get"]["responses"]
        for status in ["202","404","410"]:self.assertNotIn("content",responses[status])
        self.assertEqual(responses["202"]["description"],"The review result is pending.")
        self.assertEqual(responses["404"]["description"],"The review request is concealed or unknown.")
        self.assertEqual(responses["410"]["description"],"The result is no longer retained. This cannot establish the outcome.")
        self.assertIs(responses["404"]["x-registry-empty-answer"], True)
        self.assertIs(responses["410"]["x-registry-empty-answer"], True)
        self.assertNotIn("x-registry-empty-answer", responses["202"])
        self.assertEqual(responses["200"]["content"]["application/json"]["schema"],GEN.ref("ReviewResult"))

    def test_runtime_inventory_extraction_and_problem_drift_are_refused(self):
        changed=contract();changed["operations"].pop()
        with self.assertRaisesRegex(ValueError,"inventory"):GEN.document(changed,self.wire)
        changed=contract();changed["operations"][0]["acceptsJson"]=True
        with self.assertRaisesRegex(ValueError,"extraction"):GEN.document(changed,self.wire)
        changed=copy.deepcopy(self.document)
        changed["paths"]["/v1/review-tasks"]["get"]["responses"].pop("400")
        with self.assertRaisesRegex(ValueError,"response status drifted"):GEN.verify_operation_responses(changed,self.contract)

    def test_problem_table_uses_runtime_statuses_and_preserves_other_tables(self):
        source="- id: introduction\n  rows: []\n- id: problem-codes\n  rows: []\n- id: unchanged\n  title: Keep this\n"
        result=GEN.problem_table(source,self.contract)
        self.assertTrue(result.startswith("- id: introduction\n  rows: []\n"))
        self.assertTrue(result.endswith("- id: unchanged\n  title: Keep this\n"))
        self.assertIn("['`request.invalid`', '400', 'The request is invalid.']",result)
        self.assertEqual(result,GEN.problem_table(result,self.contract))
        with self.assertRaisesRegex(ValueError,"absent"):GEN.problem_table("- id: another\n",self.contract)

    def test_rust_jsonschema_validation_checks_wire_examples(self):
        sample={"policy":{"id":"notice-review","version":"1","digest":"sha256:"+"a"*64},"subject":{"source":"notice","type":"notice","id":"1","version":"1","digest":"sha256:"+"b"*64},"requesterReference":"notice-1","context":{"mode":"submitted","snapshot":{"title":"Notice"}}}
        GEN.validate_wire_examples(GEN.ROOT,self.document,{"ReviewCreateRequest":[sample]})
        sample["kind"]="retired-kind"
        with self.assertRaises(__import__("subprocess").CalledProcessError) as failure:
            GEN.validate_wire_examples(GEN.ROOT,self.document,{"ReviewCreateRequest":[sample]},capture_output=True)
        self.assertIn("Rust wire example disagrees with generated schema",failure.exception.stderr)

if __name__=="__main__":unittest.main()

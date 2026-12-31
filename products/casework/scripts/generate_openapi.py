#!/usr/bin/env python3
"""Generate Casework HTTP contracts from serde schemas and runtime operations."""
from __future__ import annotations
import argparse
import copy
import json
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUTPUT = ROOT / "products/casework/generated/registry-casework.openapi.json"
ACCESS_PROFILE_QUERY = "accessProfile"
SOURCE_PROFILE = "registry-source-profile"
DELEGATED_READER = "registry-casework-delegated-reader"
RELEASE_TASK = "/v1/review-tasks/{task_id}/release"
SOURCE_READ_PROBLEMS = {
    "source-authorization.required",
    "source-profile.required",
    "source.bad-gateway",
    "source.unavailable",
    "source.version-mismatch",
    "source.version-unavailable",
}

@dataclass(frozen=True)
class Endpoint:
    method: str
    path: str
    operation_id: str
    response: str | None = None
    body: str | None = None
    query: str | None = None
    source: bool = False
    revision: str | None = None
    idempotency: bool = False
    public: bool = False
    service: bool = False
    review: bool = False
    delegated: bool = False
    upload: bool = False
    download: bool = False

# Transport metadata only. DTO shapes and all statuses/problems come from Rust.
ENDPOINTS = [
    Endpoint("GET","/health","health","HealthStatus",public=True),
    Endpoint("GET","/ready","readiness","ReadyStatus",public=True),
    Endpoint("GET","/.well-known/jwks.json","getTaskAuthorityKeys","TaskAuthorityJwks",public=True),
    Endpoint("GET","/v1/casework","describeCasework","Description"),
    Endpoint("GET","/v1/operator/review-requests","listOperatorReviewRequests","OperatorReviewRequestPage",query="operator-requests"),
    Endpoint("GET","/v1/operator/review-requests/{request_id}","getOperatorReviewRequest","OperatorReviewRequest"),
    Endpoint("GET","/v1/operator/completion-deliveries","listCompletionDeliveries","CompletionDeliveryPage",query="operator-deliveries"),
    Endpoint("GET","/v1/operator/completion-deliveries/{event_id}","getCompletionDelivery","CompletionDelivery"),
    Endpoint("POST","/v1/operator/completion-deliveries/{event_id}/redeliver","redeliverCompletion",body="CompletionRedeliveryRequest",revision="positive",idempotency=True),
    Endpoint("GET","/v1/review-policies","listReviewPolicies","ReviewPolicyClosureList"),
    Endpoint("GET","/v1/review-policies/{policy_id}","getReviewPolicy","ReviewPolicyClosure"),
    Endpoint("POST","/v1/review-requests/{request_id}/successors","createOrRecoverReviewSuccessor","ReviewSuccessor","ReviewCorrection",idempotency=True,review=True),
    Endpoint("POST","/v1/review-requests/timed","createOrRecoverTimedReviewRequest","TimedReviewRequestAccepted","TimedReviewCreateRequest",idempotency=True,review=True),
    Endpoint("POST","/v1/review-requests/{request_id}/expire","settleReviewExpiry","ReviewResult","TimedReviewRequestAccepted",review=True),
    Endpoint("POST","/v1/review-requests","createOrRecoverReviewRequest","ReviewRequestAccepted","ReviewCreateRequest",idempotency=True,review=True),
    Endpoint("GET","/v1/review-requests/{request_id}","getReviewRequest","ReviewRequestView",query="ReviewRequestQuery",review=True),
    Endpoint("GET","/v1/review-submissions/acceptance","lookupReviewAcceptance","ReviewAcceptance",idempotency=True,review=True),
    Endpoint("POST","/v1/review-submissions/work","createOrRecoverReviewWork","ReviewAcceptance","ReviewWorkSubmission",idempotency=True,review=True),
    Endpoint("POST","/v1/review-submissions/close","closeReviewSubmission","ReviewSubmissionClosure","ReviewCloseRequest",idempotency=True,review=True),
    Endpoint("GET","/v1/review-requests/{request_id}/acceptance","getReviewAcceptance","ReviewAcceptance",review=True),
    Endpoint("GET","/v1/review-requests/{request_id}/result","getReviewResult","ReviewResult",review=True),
    Endpoint("GET","/v1/review-requests/{request_id}/result/file","openReviewResultFile",download=True),
    Endpoint("POST","/v1/review-requests/{request_id}/cancel","cancelReviewRequest","ReviewCancelResponse","ReviewCancelRequest",idempotency=True,review=True),
    Endpoint("GET","/v1/review-requests/{request_id}/history","getReviewHistory","ReviewHistoryPage",query="page",source=True),
    Endpoint("GET","/v1/review-requests/{request_id}/clocks","getReviewClocks","ReviewClockOccurrenceList",source=True),
    Endpoint("POST","/v1/review-requests/{request_id}/notes","addReviewNote","ReviewHistoryEntry","ReviewNoteRequest",source=True,idempotency=True),
    Endpoint("GET","/v1/review-results","listReviewResults","ReviewResultFeedPage",query="page",review=True),
    Endpoint("GET","/v1/review-asks","listReviewAsks","ReviewAskFeedPage",query="page",review=True),
    Endpoint("GET","/v1/review-requests/{request_id}/asks/{ask_id}","getReviewAsk","ReviewAsk",review=True),
    Endpoint("POST","/v1/review-requests/{request_id}/asks/{ask_id}/answer","answerReviewAsk","ReviewAsk","ReviewAskAnswer",idempotency=True,review=True),
    Endpoint("GET","/v1/review-tasks","listReviewTasks","ReviewTaskPage",query="ReviewStaffingQuery",source=True),
    Endpoint("GET","/v1/delegated-staff/review-tasks","listDelegatedStaffReviewTasks","ReviewTaskPage",query="page",source=True,delegated=True),
    Endpoint("GET","/v1/delegated-staff/review-tasks/{task_id}/context","getDelegatedStaffReviewTaskContext","ReviewTaskContext",source=True,delegated=True),
    Endpoint("GET","/v1/review-tasks/next","getNextReviewTask","OptionalReviewTask",query="ReviewStaffingQuery",source=True),
    Endpoint("GET","/v1/review-tasks/holdings","getReviewTaskHoldings","ReviewTaskPage",query="ReviewStaffingQuery",source=True),
    Endpoint("GET","/v1/review-tasks/supervision","listSupervisoryReviewTasks","SupervisoryReviewTaskPage",query="supervision",source=True),
    Endpoint("GET","/v1/review-tasks/own-decisions","listOwnReviewDecisions","OwnReviewDecisionPage",query="own-decisions",source=True),
    Endpoint("GET","/v1/review-tasks/{task_id}","getReviewTask","ReviewTask",source=True),
    Endpoint("GET","/v1/review-tasks/{task_id}/context","getReviewTaskContext","ReviewTaskContext",source=True),
    Endpoint("POST","/v1/review-tasks/{task_id}/claim","claimReviewTask","ReviewTask",source=True,revision="positive",idempotency=True),
    Endpoint("POST","/v1/review-tasks/{task_id}/assign","assignReviewTask","ReviewTask","AssignmentRequest",source=True,revision="positive",idempotency=True),
    Endpoint("POST","/v1/review-tasks/{task_id}/delegate","delegateReviewTask","ReviewTask","DelegateRequest",source=True,revision="positive",idempotency=True),
    Endpoint("POST",RELEASE_TASK,"releaseReviewTask","ReviewTask",revision="positive",idempotency=True),
    Endpoint("GET","/v1/review-tasks/{task_id}/draft","getReviewDecisionDraft","ReviewTaskDraft",source=True),
    Endpoint("PUT","/v1/review-tasks/{task_id}/draft","saveReviewDecisionDraft","ReviewTaskDraft","ReviewTaskDraftInput",source=True,revision="positive",idempotency=True),
    Endpoint("DELETE","/v1/review-tasks/{task_id}/draft","deleteReviewDecisionDraft",source=True,revision="positive",idempotency=True),
    Endpoint("GET","/v1/review-tasks/{task_id}/file","getReviewTaskFile","ReviewTaskFile",source=True),
    Endpoint("PUT","/v1/review-tasks/{task_id}/file","attachReviewTaskFile","ReviewTaskFile",source=True,upload=True),
    Endpoint("DELETE","/v1/review-tasks/{task_id}/file","removeReviewTaskFile",source=True),
    Endpoint("GET","/v1/review-tasks/{task_id}/file/content","openReviewTaskFile",source=True,download=True),
    Endpoint("GET","/v1/review-tasks/{task_id}/context/file","openReviewTaskContextFile",source=True,download=True),
    Endpoint("GET","/v1/review-tasks/{task_id}/follow-ups","taskFollowUps","ReviewFollowUps"),
    Endpoint("POST","/v1/review-tasks/{task_id}/follow-ups","requestFollowUp","ReviewFollowUp","FollowUpRequest",revision="positive",idempotency=True),
    Endpoint("GET","/v1/review-requests/{request_id}/follow-ups","applicantFollowUps","ReviewFollowUps"),
    Endpoint("POST","/v1/review-requests/{request_id}/follow-ups/{followup_id}/reply","replyFollowUp","ReviewFollowUp","InputFollowUpReply",idempotency=True),
    Endpoint("GET","/v1/review-tasks/{task_id}/follow-ups/{followup_id}/file","openSupplement",download=True),
    Endpoint("PUT","/v1/review-requests/{request_id}/follow-ups/{followup_id}/file","attachSupplement","ReviewTaskFile",upload=True),
    Endpoint("POST","/v1/review-tasks/{task_id}/asks","askApplicant","ReviewTaskAsked","ReviewTaskAskRequest",source=True,revision="positive",idempotency=True),
    Endpoint("POST","/v1/review-tasks/{task_id}/decisions","decideReviewTask",body="ReviewTaskDecisionRequest",source=True,revision="positive",idempotency=True),
    Endpoint("GET","/v1/review-tasks/{task_id}/task-templates","previewReviewTaskTemplates","TaskTemplatePreviews",source=True),
    Endpoint("GET","/v1/review-tasks/{task_id}/task-grants","listReviewTaskGrants","TaskGrantList",source=True),
    Endpoint("POST","/v1/review-tasks/{task_id}/task-grants","approveReviewTaskGrant","TaskGrantView","TaskApprovalRequest",source=True,revision="positive",idempotency=True),
    Endpoint("POST","/v1/review-tasks/{task_id}/task-grants/{grant_id}/revoke","revokeReviewTaskGrant","TaskGrantRevocation"),
    Endpoint("POST","/v1/task-grants/{grant_id}/assertion","getTaskAssertion","TaskAssertionResponse",service=True),
    Endpoint("GET","/v1/task-grants/{grant_id}/status","getTaskGrantStatus","TaskGrantStatus",service=True),
    Endpoint("GET","/v1/review-accountability/{event_id}","getReviewAccountability","ReviewAccountabilityRecord"),
    Endpoint("GET","/v1/directory","getDirectory","DirectoryResponse"),
    Endpoint("GET","/v1/directory/targets","listDirectoryTargets","DirectoryTargetPage",query="DirectoryTargetsQuery"),
    Endpoint("PUT","/v1/directory/teams/{team_id}","updateDirectoryTeam","DirectoryResponse","DirectoryTeamUpdateRequest",revision="nonnegative",idempotency=True),
    Endpoint("POST","/v1/directory/bootstrap","bootstrapDirectory","DirectoryResponse","BootstrapDirectoryRequest",revision="nonnegative",idempotency=True),
    Endpoint("GET","/v1/directory/absences","listAbsences","AbsenceList",query="AbsencesQuery"),
    Endpoint("POST","/v1/directory/absences","createAbsence","AbsenceRecord","AbsenceInput",revision="nonnegative",idempotency=True),
    Endpoint("PUT","/v1/directory/absences/{absence_id}","updateAbsence","AbsenceRecord","AbsenceInput",revision="positive",idempotency=True),
    Endpoint("DELETE","/v1/directory/absences/{absence_id}","deleteAbsence",revision="positive",idempotency=True),
    Endpoint("POST","/v1/directory/caseload/preview","previewReviewCaseload","ReviewCaseloadPreview","ReviewCaseloadMoveRequest",source=True),
    Endpoint("POST","/v1/directory/caseload/apply","applyReviewCaseload","ReviewCaseloadResult","ReviewCaseloadApplyRequest",source=True),
    Endpoint("POST","/v1/directory/clocks/recompute/preview","previewReviewClockRecompute","ReviewClockRecomputePreview","ReviewClockRecomputeRequest",source=True),
    Endpoint("POST","/v1/directory/clocks/recompute/apply","applyReviewClockRecompute","ReviewClockRecomputeResult","ReviewClockRecomputeApplyRequest",source=True),
    Endpoint("POST","/v1/directory/holidays","createHolidayRevision","HolidaySetDocument","HolidaySetRevisionInput",idempotency=True),
    Endpoint("GET","/v1/directory/holidays/{id}/revisions/{revision}","getHolidayRevision","HolidaySetDocument"),
]
ROUTES = {endpoint.path for endpoint in ENDPOINTS}
FILE_BYTES = {"type": "string", "contentMediaType": "application/octet-stream"}
EMPTY_RESPONSE_DESCRIPTIONS = {
    "settleReviewExpiry": {
        "202": "The review is open and its deadline has not arrived.",
        "404": "The exact timed binding is concealed or unknown.",
        "410": "The result is no longer retained. This cannot establish the outcome.",
    },
    "getReviewResult": {
        "202": "The review result is pending.",
        "404": "The review request is concealed or unknown.",
        "410": "The result is no longer retained. This cannot establish the outcome.",
    },
    "getReviewAsk": {"404": "The review request or ask is concealed or unknown."},
    "answerReviewAsk": {"404": "The review request or ask is concealed or unknown."},
    "getReviewDecisionDraft": {"404": "No decision draft has been saved for the review task."},
}

def ref(name: str) -> dict:
    return {"$ref": f"#/components/schemas/{name}"}

def object_schema(properties: dict, required: list[str]) -> dict:
    return {"type":"object","additionalProperties":False,"properties":properties,"required":required}

def merge_wire_schemas(wire: dict) -> dict:
    """Keep input omission rules separate from output presence rules."""
    result = {}
    inputs = set(wire["inputRoots"])
    def put(name, value):
        if name in result and result[name] != value:
            raise ValueError(f"conflicting Rust schema definition: {name}")
        result[name] = value
    for root_name, raw_schema in wire["schemas"].items():
        schema = copy.deepcopy(raw_schema)
        definitions = schema.pop("$defs", {})
        schema.pop("$schema", None)
        schema.pop("title", None)
        def component(name):
            return name if root_name not in inputs or name in inputs else "Input" + name
        def rewrite(value):
            if isinstance(value, dict):
                return {key: (f"#/components/schemas/{component(item.removeprefix('#/$defs/'))}" if key == "$ref" and item.startswith("#/$defs/") else f"#/components/schemas/{root_name}" if key=="$ref" and item=="#" else rewrite(item)) for key,item in value.items()}
            if isinstance(value, list): return [rewrite(item) for item in value]
            return value
        for name, definition in definitions.items():
            definition.pop("title", None)
            put(component(name), rewrite(definition))
        put(root_name, rewrite(schema))
    result["TaskAuthorityJwks"] = {"type":"object","description":"JSON Web Key Set of the configured task authority's public verification keys.","required":["keys"],"properties":{"keys":{"type":"array","items":{"type":"object"}}}}
    for name,word in (("HealthStatus","ok"),("ReadyStatus","ready")):
        result[name]={"type":"object","description":"Probe answer. Members beside status may be added.","required":["status"],"properties":{"status":{"type":"string","enum":[word]}}}
    ready = result["ReadyStatus"]
    ready["required"].extend(["posture", "developmentSettings"])
    ready["properties"].update({
        "posture":{"type":"string","enum":["development","production"]},
        "developmentSettings":{
            "type":"array",
            "items":{
                "type":"object",
                "required":["code"],
                "properties":{"code":{"type":"string"},"pointer":{"type":"string"}},
            },
        },
    })
    return result

def parameter(name: str, where: str, schema: dict, required: bool = False, description: str = "") -> dict:
    return {"name":name,"in":where,"required":required,"description":description,"schema":schema}

def bounded_identifier(maximum=128):
    return {"type":"string","minLength":1,"maxLength":maximum,"x-maximum-utf8-bytes":maximum,"pattern":"^[A-Za-z0-9._:-]+$"}

def query_parameters(kind: str, schemas: dict) -> list[dict]:
    if kind in schemas:
        schema=schemas[kind]
        return [parameter(name,"query",value,name in schema.get("required",[])) for name,value in schema["properties"].items()]
    properties={"cursor":{"type":"string","format":"uuid"},"limit":{"type":"integer","minimum":1,"maximum":100}}
    descriptions = {}
    if kind in ("operator-requests", "operator-deliveries"):
        delivery = kind == "operator-deliveries"
        properties["state"] = ref("CompletionDeliveryState" if delivery else "OperatorReviewState")
        properties["minAgeSeconds"] = {"type":"integer","minimum":0,"maximum":4294967295}
        descriptions = {
            "state": "Filter by current state before pagination.",
            "minAgeSeconds": "Minimum elapsed seconds since " + ("completion." if delivery else "request creation."),
            "cursor": "Exclusive last " + ("eventId" if delivery else "requestId") + " from the previous page in ascending UUID order.",
            "limit": "Page size. Defaults to inbox.defaultPageSize.",
        }
        if delivery:
            properties["requestId"] = {"type":"string","format":"uuid"}
            descriptions["requestId"] = "Filter by exact review request ID before pagination."
    if kind in ("supervision","own-decisions"): properties["queue"]=bounded_identifier()
    if kind=="supervision":
        properties["requestId"]={"type":"string","format":"uuid"}
        properties["state"]=ref("SupervisoryReviewTaskState")
        descriptions = {
            "queue": "Filter by the exact queue ID. Omit to include all queues you supervise.",
            "requestId": "Filter by the exact review request ID before pagination.",
            "state": (
                "Filter by current task state before pagination. Use open for unclaimed tasks "
                "and held for claimed tasks. The decided filter also includes tasks closed "
                "without a decision. Omit state to include all states."
            ),
        }
    return [
        parameter(name, "query", schema, description=descriptions.get(name, ""))
        for name, schema in properties.items()
    ]

def response(schema_name: str | None = None, description="Success") -> dict:
    value={"description":description,"headers":{"traceparent":{"$ref":"#/components/headers/TraceparentHeader"}}}
    if schema_name: value["content"]={"application/json":{"schema":ref(schema_name)}}
    return value

def problem_component_name(code: str) -> str:
    return "Problem" + "".join(part.title() for part in re.split(r"[.-]",code))

def problem_schemas(entries: list[dict]) -> dict:
    text={"type":"string"}
    base=object_schema({
        "type":text,"title":text,"status":{"type":"integer"},"detail":text,"code":text,"traceId":text,
        "failedCheck":{"type":"string","description":"The check that refused the request, included only in development."},
    },["type","title","status","detail","code","traceId"])
    result={"Problem":base}
    for entry in entries:
        uri=entry["uri"]
        if entry["code"]=="access-profile.ambiguous":
            result[problem_component_name(entry["code"])]=object_schema({
                "type":{"type":"string","const":uri},
                "title":{"type":"string","const":entry["title"]},
                "status":{"type":"integer","const":entry["httpStatuses"][0]},
                "detail":{"type":"string","const":entry["description"]},
                "code":{"type":"string","const":entry["code"]},
                "traceId":text,
                "accessProfiles":{"type":"array","items":bounded_identifier()},
            },["type","title","status","detail","code","traceId","accessProfiles"])
        else:
            result[problem_component_name(entry["code"])]={"allOf":[ref("Problem"),{"properties":{"type":{"const":uri},"title":{"const":entry["title"]},"status":{"const":entry["httpStatuses"][0]},"detail":{"const":entry["description"]},"code":{"const":entry["code"]}}}]}
    return result

def problem_responses(codes: set[str], catalog: dict, endpoint: Endpoint) -> dict:
    by_status={}
    for code in sorted(codes):
        entry=catalog[code];by_status.setdefault(entry["httpStatuses"][0],[]).append(entry)
    result={}
    for status,entries in sorted(by_status.items()):
        variants=[
            ref("ProblemTaskGrantRequestInvalid")
            if endpoint.body == "TaskApprovalRequest" and entry["code"] == "request.invalid"
            else ref(problem_component_name(entry["code"]))
            for entry in entries
        ]
        value=response(description="Problem: "+", ".join(entry["code"] for entry in entries))
        value["content"]={"application/problem+json":{"schema":variants[0] if len(variants)==1 else {"oneOf":variants}}}
        if status==401:value["headers"]["WWW-Authenticate"]={"schema":{"const":"Bearer"}}
        if status==503:value["headers"]["Retry-After"]={"schema":{"type":"integer","minimum":0}}
        result[str(status)]=value
    return result

def problem_properties(component: dict) -> dict:
    return component["allOf"][1]["properties"] if "allOf" in component else component["properties"]

def schema_problem_codes(openapi: dict, schema: dict) -> set[str]:
    return {problem_properties(openapi["components"]["schemas"][variant["$ref"].rsplit("/",1)[1]])["code"]["const"] for variant in schema.get("oneOf",[schema])}

def operation_problem_codes(operation: dict, framework_problems: list[str]) -> set[str]:
    codes = set(operation["problems"]) | set(framework_problems)
    if (operation["method"], operation["path"]) == ("POST", RELEASE_TASK):
        # The runtime catalog uses the shared mutation problem set for release.
        # Release refuses source headers and performs no source read.
        codes -= SOURCE_READ_PROBLEMS
    return codes


def verify_operation_responses(openapi: dict, contract: dict) -> None:
    catalog={entry["code"]:entry for entry in contract["entries"]}
    actual={(method.upper(),path) for path,item in openapi["paths"].items() for method in item}
    expected={(op["method"],op["path"]) for op in contract["operations"]}
    if actual!=expected:raise ValueError("Rust/OpenAPI operation inventory drifted")
    for op in contract["operations"]:
        responses=openapi["paths"][op["path"]][op["method"].lower()]["responses"]
        for status in op["successStatuses"]:
            if str(status) not in responses:raise ValueError("Rust/OpenAPI success status drifted")
        expected_empty={str(status) for status in op["successStatuses"] if status in (404,410)}
        actual_empty={status for status,value in responses.items() if value.get("x-registry-empty-answer") is True}
        if actual_empty!=expected_empty:raise ValueError(f"Rust/OpenAPI empty refusal drifted for {op['method']} {op['path']}")
        codes=operation_problem_codes(op, contract["frameworkProblems"])
        expected_by_status={}
        for code in codes:
            status=catalog[code]["httpStatuses"][0]
            expected_by_status.setdefault(status,set()).add(code)
        if {int(status) for status in responses} != set(op["successStatuses"]) | expected_by_status.keys():
            raise ValueError(f"Rust/OpenAPI response status drifted for {op['method']} {op['path']}")
        actual_by_status={int(status):schema_problem_codes(openapi,value["content"]["application/problem+json"]["schema"]) for status,value in responses.items() if "application/problem+json" in value.get("content",{})}
        if actual_by_status!=expected_by_status:raise ValueError(f"Rust/OpenAPI problem response drifted for {op['method']} {op['path']}")

def document(contract: dict, wire: dict) -> dict:
    schemas=merge_wire_schemas(wire)
    schemas.update(problem_schemas(contract["entries"]))
    catalog={entry["code"]:entry for entry in contract["entries"]}
    approval_invalid = copy.deepcopy(schemas["ProblemRequestInvalid"])
    problem_properties(approval_invalid)["detail"] = {"enum": [
        catalog["request.invalid"]["description"],
        "The task grant assertion exceeds the 32768-byte exchange limit. Choose a template with fewer permissions, scopes or subject fields.",
    ]}
    schemas["ProblemTaskGrantRequestInvalid"] = approval_invalid
    rust={(op["method"],op["path"]):op for op in contract["operations"]}
    endpoints={(endpoint.method,endpoint.path):endpoint for endpoint in ENDPOINTS}
    if endpoints.keys()!=rust.keys():raise ValueError(f"Rust/OpenAPI operation inventory drifted: {sorted(endpoints.keys() ^ rust.keys())}")
    paths={}
    for key,endpoint in endpoints.items():
        op=rust[key]
        if bool(endpoint.body)!=op["acceptsJson"] or bool(endpoint.query)!=op["extractsQuery"] or bool(re.search(r"\{",endpoint.path))!=op["extractsPath"]:raise ValueError(f"Rust/OpenAPI extraction drifted for {key}")
        parameters=[parameter("traceparent","header",{"type":"string"})]
        if not endpoint.public and not endpoint.service:
            if endpoint.delegated:
                parameters.append(parameter(DELEGATED_READER,"header",bounded_identifier(),True,"The exact operator-configured delegated staff reader policy."))
            else:
                parameters.append(parameter(ACCESS_PROFILE_QUERY,"query",bounded_identifier(),False,"Optional governed access profile selector. When omitted, Casework selects the sole admitting profile for this route, or the route's default profile when several admit."))
        if endpoint.source:
            source_description = (
                "The source profile admitted by the selected delegated reader policy. The source provider acquires separate per-call downstream authority."
                if endpoint.delegated
                else "In pair mode, current-source lists, open work, source context, task mutations and new notes use the human caller's source-valid profile and credential. In session mode Casework uses the provider's configured source profile. Retained terminal task and history reads use Casework authority. Submitted context requires no provider."
            )
            parameters.append(parameter(SOURCE_PROFILE,"header",bounded_identifier(),False,source_description))
            if not endpoint.delegated:
                parameters.append(parameter("registry-source-authorization","header",{"type":"string","minLength":1,"maxLength":131079,"writeOnly":True},False,"Required in pair mode for a human read of a current source, alongside Registry-Source-Profile. Both credentials must independently verify as the same direct human for their own scalar audience. Casework refuses this header in session mode."))
        for name in re.findall(r"\{([^}]+)\}",endpoint.path):
            schema={"type":"string","format":"uuid"}
            if name in ("policy_id","team_id","id"):schema=bounded_identifier()
            if name=="revision":schema={"type":"integer","minimum":1}
            parameters.append(parameter(name,"path",schema,True))
        if endpoint.query:parameters+=query_parameters(endpoint.query,schemas)
        if endpoint.revision:parameters.append(parameter("If-Match","header",{"type":"string","pattern":'^"[1-9][0-9]*"$' if endpoint.revision=="positive" else '^"(?:0|[1-9][0-9]*)"$'},True,"Quoted current revision."))
        if endpoint.idempotency:parameters.append(parameter("Idempotency-Key","header",{"type":"string","minLength":1,"maxLength":256,"pattern":"^[!-~]+$"},True,"Retain this exact key and request bytes for explicit recovery."))
        if endpoint.operation_id in ("lookupReviewAcceptance", "createOrRecoverReviewWork", "closeReviewSubmission"):
            parameters.append(parameter("Registry-Review-Submission-Digest","header",{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},True,"Exact digest of the original submission, including the elapsed deadline if one was supplied."))
        if endpoint.path == "/v1/review-tasks/{task_id}/file":
            parameters.append(parameter("Registry-Review-File-Field", "header",
                {"type":"string","pattern":"^[!-+.-~\\-]{1,128}$"}, False,
                "The declared file field. Send it together with the item index for every named slot."))
            parameters.append(parameter("Registry-Review-File-Index", "header",
                {"type":"integer","minimum":0,"maximum":15}, False,
                "Zero-based item index. A non-list field uses zero."))
        if endpoint.download:
            parameters.append(parameter("Registry-Review-File-Version", "header",
                {"type":"string","format":"uuid"}, endpoint.operation_id=="openSupplement",
                "The exact version ID supplied by Casework. Required for named slots."))
        if endpoint.upload:
            parameters.append(parameter("Registry-Content-Digest","header",{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},True,"SHA-256 of the file. Casework refuses bytes that do not match it."))
        responses={str(status):response(endpoint.response if status in (200,201) else None) for status in op["successStatuses"]}
        if endpoint.download:
            responses["200"]["description"]="The exact bytes of the file, under the media type its reference names."
            responses["200"]["content"]={"*/*":{"schema":FILE_BYTES}}
            responses["200"]["headers"]["Content-Disposition"]={"description":"Always a download, without a file name.","schema":{"const":"attachment"}}
        for status, description in EMPTY_RESPONSE_DESCRIPTIONS.get(endpoint.operation_id, {}).items():
            if status in responses:
                responses[status]["description"] = description
        for status in op["successStatuses"]:
            if status in (404,410):
                responses[str(status)]["x-registry-empty-answer"] = True
        if endpoint.operation_id == "getReviewPolicy":
            responses["200"]["headers"]["Registry-Review-Group"] = {
                "description":"Present for a grouped decision or one of its answer policies when the owner has a membership reader for that decision.",
                "schema":{"const":"registry.review.group.v1"},
            }
            responses["200"]["headers"]["Registry-Review-Return"] = {
                "description":"Present when the policy enables formal returns and its filing reader matches the configured procedure and step.",
                "schema":{"const":"registry.review.return.v1"},
            }
            responses["200"]["headers"]["Registry-Review-Work"] = {
                "description":"Present for independent initial work with a pinned policy, an opaque work ID and an optional elapsed deadline. Includes approvals with requiredAnswers. Absent for policies with office corrections.",
                "schema":{"const":"registry.review.work.v1"},
            }
            responses["200"]["headers"]["Registry-Review-Close"] = {
                "description":"The provider serialises withdrawal with creation under the original submission key.",
                "required":True, "schema":{"const":"registry.review.close.v1"},
            }
            responses["200"]["headers"]["Registry-Review-Expiry"] = {
                "description":"The provider accepts immutable elapsed deadlines on this policy.",
                "required":True, "schema":{"const":"registry.review.expiry.v1"},
            }
        if endpoint.body in ("ReviewCreateRequest","TimedReviewCreateRequest","ReviewWorkSubmission","ReviewCorrection") or endpoint.operation_id in ("lookupReviewAcceptance", "closeReviewSubmission"):
            for status in ("200", "201"):
                if status in responses:
                    responses[status]["headers"]["Registry-Review-Producer"] = {"description":"Authenticated trusted producer identity for this acceptance or exact recovery. Optional for compatibility with older providers; never a substitute for the submission digest.","schema":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9_.:-]+$"}}
                    if endpoint.body in ("TimedReviewCreateRequest","ReviewWorkSubmission","ReviewCorrection") or endpoint.operation_id in ("lookupReviewAcceptance", "closeReviewSubmission"):
                        header = responses[status]["headers"]["Registry-Review-Producer"]
                        header["required"] = True
                        header["description"] = "Authenticated producer identity used to verify the submission digest."
        codes=operation_problem_codes(op, contract["frameworkProblems"])
        for status,value in problem_responses(codes,catalog,endpoint).items():
            if status not in responses:responses[status]=value
            elif int(status) in (404,410):
                responses[status]["description"] += " The response may also carry a problem document."
                responses[status]["content"] = value["content"]
        operation={"operationId":endpoint.operation_id,"summary":re.sub(r"([a-z])([A-Z])",r"\1 \2",endpoint.operation_id).capitalize(),"security":[] if endpoint.public else [{"bearerAuth":[]}],"parameters":parameters,"responses":responses}
        if endpoint.body:
            if endpoint.body not in schemas:raise ValueError(f"missing Rust body DTO {endpoint.body}")
            operation["requestBody"]={"required":True,"content":{"application/json":{"schema":ref(endpoint.body)}}}
        if endpoint.upload:
            operation["requestBody"]={"required":True,"description":"The bytes of the file. Content-Type is one media type the review policy accepts for its file. Content-Length states its exact size, 64 MiB at most, and a chunked upload is refused.","content":{"*/*":{"schema":FILE_BYTES}}}
            operation["description"]="Repeating the same file is safe and continues an upload whose reply was lost. Another file replaces only the selected slot."
        if endpoint.response and endpoint.response not in schemas:raise ValueError(f"missing Rust success DTO {endpoint.response}")
        if endpoint.idempotency:operation["description"]="Recovery repeats the exact request and caller-supplied idempotency key. Clients do not retry mutations implicitly."
        if endpoint.operation_id == "createOrRecoverReviewWork":
            operation["description"] = (
                "Use a fresh non-nil UUID and the actual filing subject. Pin the policy and supply the procedure, "
                "step and round 1 without a comparison or correction. "
                "For requiredAnswers, submit a ReviewAnswerSubmission in request.context.snapshot. "
                "Name one current independent answer per role for this producer and filing. "
                "Casework rechecks the answers at each approval. "
                "For a grouped policy, submit a ReviewGroupSnapshot in request.context.snapshot. "
                "An authorized revisit supplies the exact previous answer and uses a fresh work ID. "
                "The submission digest binds the complete envelope. Keep the original creation key for recovery."
            )
        if endpoint.operation_id == "closeReviewSubmission":
            operation["description"] = (
                "Withdraw using the original producer, policy, source, key and digest. "
                "Permanently block creation on that key or return the exact admission and terminal result. "
                "Repeat the same close after a lost reply. A 410 supplies no terminal evidence."
            )
        if endpoint.operation_id == "lookupReviewAcceptance":
            operation["description"] = (
                "Read a retained acceptance with the original producer, key and submission digest. "
                "Missing evidence leaves the submission unresolved. This read cannot create or settle work."
            )
        if endpoint.operation_id == "redeliverCompletion":
            operation["description"] = (
                "Use a separate human recovery profile and the quoted redeliveryGeneration from the exact delivery read. "
                "A 204 confirms that Casework accepted the request to queue the original wake. "
                "It does not confirm delivery or producer action. " + operation["description"]
            )
        if endpoint.operation_id == "settleReviewExpiry":
            operation["description"] = (
                "Submit the entire original acceptance. Casework checks its clock under the request lock "
                "and returns the retained winner on every repeat. Only a 200 result with status expired "
                "proves timeout. The producer supplies no current time or status."
            )
        if endpoint.body in ("ReviewCreateRequest","TimedReviewCreateRequest","ReviewWorkSubmission","ReviewCorrection","ReviewTaskDecisionRequest","TaskApprovalRequest"):
            headers=responses.get("400",{}).get("headers",{})
            prefix="Registry-Review" if endpoint.review else "Registry-Casework"
            headers[prefix+"-Validation-Path"]={"description":"Bounded value-free JSON path; present together with the validation reason.","schema":{"type":"string","maxLength":256}}
            headers[prefix+"-Validation-Reason"]={"description":"Closed value-free validation category; present together with the validation path.","schema":ref("ReviewValidationReason")}
            if endpoint.body=="ReviewTaskDecisionRequest":headers["Registry-Casework-Validation-Allowed"]={"description":"Comma-separated outcome identifiers available at the current stage, or the single outcome chosen by an earlier approval in that stage. Present when outcome-not-declared or approval-outcome-differs can name an allowed choice.","schema":{"type":"string","maxLength":1039,"pattern":"^[a-z][a-z0-9_-]{0,63}(,[a-z][a-z0-9_-]{0,63}){0,15}$"}}
        if endpoint.body and "422" in responses:
            prefix="Registry-Review" if endpoint.review else "Registry-Casework"
            headers=responses["422"].setdefault("headers",{})
            headers[prefix+"-Validation-Path"]={"description":"Bounded value-free JSON path of the member the request type refused; present together with the validation reason.","schema":{"type":"string","maxLength":256}}
            headers[prefix+"-Validation-Reason"]={"description":"Closed value-free validation category, always schema-mismatch for a request shape refusal; present together with the validation path.","schema":ref("ReviewValidationReason")}
        paths.setdefault(endpoint.path,{})[endpoint.method.lower()]=operation
    result={"openapi":"3.1.0","info":{"title":"Registry Casework API","version":contract["packageVersion"],"description":"Source-neutral review policies, requests, human decisions, and immutable results. Context providers and downstream grant authority remain independent trust boundaries.","license":{"name":"Apache-2.0","identifier":"Apache-2.0"}},"paths":paths,"components":{"schemas":schemas,"headers":{"TraceparentHeader":{"description":"W3C trace context.","required":True,"schema":{"type":"string"}}},"securitySchemes":{"bearerAuth":{"type":"http","scheme":"bearer","bearerFormat":"JWT","description":"Exact trusted-issuer identity and governed scopes. A producer token grants no human review authority."}}},"x-registry-casework-framework-problems":contract["frameworkProblems"]}
    verify_operation_responses(result,contract)
    verify_refs(result)
    return result

def verify_refs(document: dict) -> None:
    def walk(value):
        if isinstance(value,dict):
            for key,item in value.items():
                if key=="$ref" and item.startswith("#/"):
                    current=document
                    for part in item[2:].split("/"):
                        part=part.replace("~1","/").replace("~0","~")
                        if not isinstance(current,dict) or part not in current:raise ValueError(f"unresolved generated schema reference: {item}")
                        current=current[part]
                else:walk(item)
        elif isinstance(value,list):
            for item in value:walk(item)
    walk(document)

def verify_source(repository_root: Path, openapi: dict) -> None:
    runtime=repository_root/"crates/registry-casework/src"
    source="".join((runtime/name).read_text().split("#[cfg(test)]",1)[0] for name in ("http.rs","http/files.rs"))
    probe_paths={"HEALTH_PATH":"/health","READY_PATH":"/ready"}
    routes={literal or probe_paths[name] for literal,name in re.findall(r'\.route\(\s*(?:"([^"]+)"|([A-Z_]+_PATH))',source)}
    if routes!=set(openapi["paths"]):raise ValueError(f"runtime route inventory drifted: {sorted(routes ^ set(openapi['paths']))}")
    if "SourceBinding" in openapi["components"]["schemas"]:raise ValueError("retired SourceBinding remains")
    rendered=json.dumps(openapi)
    for retired in ("/v1/work-items","/events/sources","ReviewerTask","ReviewKindPolicy","TaskProposalIdentity"):
        if retired in rendered:raise ValueError(f"retired Casework contract remains: {retired}")

def cargo_example(repository_root: Path, package: str, example: str, output: Path, features: str | None = None, extra: list[str] | None = None, capture_output: bool = False) -> None:
    command=["cargo","run","--locked","--offline","-q","-p",package]
    if features:command += ["--features",features]
    command += ["--example",example,"--",*(extra or ["--output",str(output)])]
    subprocess.run(command,cwd=repository_root,check=True,capture_output=capture_output,text=capture_output)

def load_wire_schemas(repository_root: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="casework-wire-") as directory:
        output=Path(directory)/"wire.json";cargo_example(repository_root,"registry-casework-core","wire-schemas",output,"schema")
        return json.loads(output.read_text())

def load_rust_contract(repository_root: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix="casework-contract-") as directory:
        output=Path(directory)/"contract.json";cargo_example(repository_root,"registry-casework","problem-catalog",output)
        contract=json.loads(output.read_text())
    if set(contract)!={"entries","frameworkProblems","operations","packageVersion","reviewWireExamples"}:raise ValueError("runtime contract envelope drifted")
    codes=[entry["code"] for entry in contract["entries"]]
    if codes!=sorted(set(codes)):raise ValueError("runtime problem codes must be sorted and unique")
    return contract

def validate_wire_examples(repository_root: Path, openapi: dict, examples: dict, capture_output: bool = False) -> None:
    with tempfile.TemporaryDirectory(prefix="casework-wire-validation-") as directory:
        document_path=Path(directory)/"openapi.json";examples_path=Path(directory)/"examples.json"
        document_path.write_text(json.dumps(openapi));examples_path.write_text(json.dumps(examples))
        cargo_example(repository_root,"registry-casework-core","wire-schemas",document_path,"schema",["--validate-openapi",str(document_path),"--examples",str(examples_path)],capture_output)

def problem_table(existing: str, contract: dict) -> str:
    """Replace only the published problem-code table from its runtime owner."""
    table=re.search(r"(?ms)^- id: problem-codes\n.*?(?=^- id: |\Z)",existing)
    if table is None:raise ValueError("published Casework problem-code table is absent")
    def scalar(value):return "'"+str(value).replace("'","''")+"'"
    lines=["- id: problem-codes","  title: Problem codes","  columns: [Code, Status, When]","  rows:"]
    for entry in contract["entries"]:
        statuses=", ".join(str(status) for status in entry["httpStatuses"])
        lines.append("    - ["+", ".join(map(scalar,["`"+entry["code"]+"`",statuses,entry["description"]]))+"]")
    return existing[:table.start()]+"\n".join(lines)+"\n"+existing[table.end():]

def publish_path_parameters(openapi: dict) -> None:
    # Source verification keys routes by their literal Rust templates. Expose
    # the public parameter names once the runtime and example checks pass.
    names = {
        "policy_id": "policyId",
        "request_id": "requestId",
        "ask_id": "askId",
        "followup_id": "followupId",
        "task_id": "taskId",
        "grant_id": "grantId",
        "event_id": "eventId",
        "team_id": "teamId",
        "absence_id": "absenceId",
    }
    paths = {}
    for path, operations in openapi["paths"].items():
        path_names = names
        if path == "/v1/directory/holidays/{id}/revisions/{revision}":
            path_names = {"id": "holidayId", "revision": "holidayRevision"}
        for authored, published in path_names.items():
            path = path.replace("{" + authored + "}", "{" + published + "}")
        for operation in operations.values():
            for parameter in operation.get("parameters", []):
                if parameter["in"] == "path":
                    name = parameter["name"]
                    parameter["name"] = path_names.get(name, name)
        paths[path] = operations
    openapi["paths"] = paths


def main() -> int:
    parser=argparse.ArgumentParser();parser.add_argument("--check",action="store_true");args=parser.parse_args()
    try:
        wire=load_wire_schemas(ROOT);contract=load_rust_contract(ROOT);openapi=document(contract,wire)
        verify_source(ROOT,openapi);validate_wire_examples(ROOT,openapi,contract["reviewWireExamples"])
        publish_path_parameters(openapi)
        files={OUTPUT:json.dumps(openapi,indent=2,sort_keys=True)+"\n"}
        for name,content in wire["projectDocuments"].items():files[ROOT/"products/casework/generated/project"/name]=content
        for name,content in wire["offlineDocuments"].items():files[ROOT/"products/casework/generated"/name]=content
        retired=[ROOT/"products/casework/generated/simulation/simulation.schema.json"]
        published=ROOT/"docs/site/src/data/casework-api.yaml"
        files[published]=problem_table(published.read_text(),contract)
        stale=[]
        for path in retired:
            if path.exists():
                if args.check:stale.append(path)
                else:path.unlink()

        for path,content in files.items():
            if args.check:
                if not path.is_file() or path.read_text()!=content:stale.append(path)
            else:path.parent.mkdir(parents=True,exist_ok=True);path.write_text(content)
        for path in stale:print(f"stale Casework contract: {path.relative_to(ROOT)}",file=sys.stderr)
        return 1 if stale else 0
    except (OSError,ValueError,subprocess.CalledProcessError) as error:
        print(f"Casework contract generation failed: {error}",file=sys.stderr);return 1

if __name__=="__main__":raise SystemExit(main())

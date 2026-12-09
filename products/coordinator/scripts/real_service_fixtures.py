# SPDX-License-Identifier: Apache-2.0
"""Synthetic authored inputs for the native CLI composition test.

The public product CLIs compile these projects and generate all runtime state,
credentials, source descriptions, and dev sessions. JSON documents are written
as YAML, which the maintained authoring loaders accept, using only the stdlib.
"""

import json
from pathlib import Path
from urllib.parse import urlsplit

SOURCE = "coordinator-source"
AUTHORITY = "https://casework.local.example"
BREG_RESOURCE = "urn:example:coordinator:breg"
CASEWORK_RESOURCE = "urn:example:casework"
MESSAGING_RESOURCE = "urn:example:messaging"
SCHEDULING_RESOURCE = "urn:example:scheduling"
COORDINATOR_RESOURCE = "urn:example:coordinator"
TENANT_CLAIMS = {"tenant_claim": "tenant-a", "registry_purpose": "review"}
CASEWORK_PRINCIPALS = {
    "staff": "synthetic-casework-staff",
    "supervisor": "synthetic-casework-supervisor",
    "administrator": "synthetic-casework-administrator",
    "producer": "synthetic-casework-producer",
    "review-producer": "synthetic-coordinator-review-producer",
}
APPLICATION_FIELDS = [
    "tenant",
    "applicant-name",
    "benefit-program",
    "requested-amount",
    "email",
    "notice-allowed",
    "appointment-allowed",
]
BOUNDARY = [{"field": "tenant", "claim": "tenant_claim", "operator": "equals"}]


def _write(path, document):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as output:
        output.write(json.dumps(document, indent=2) + "\n")


def _permission(entity, operations, fields, *, writable=False):
    result = {
        "recordType": entity,
        "operations": operations,
        "readableFields": fields,
        "rowBoundaries": BOUNDARY,
    }
    if writable:
        result["writableFields"] = fields
    return result


def _profile(name, kind, client, permissions, *, purpose=True):
    profile = {
        "id": name,
        "principalClaim": "sub",
        "actorKind": kind,
        "requesterClients": [client],
        "requiredScopes": ["records:get"],
        "permissions": {"records": permissions},
    }
    if purpose:
        profile["requiredPurposes"] = ["review"]
    return profile


def _owner_client(name, scopes, profiles=(), claims=None, *, human=False):
    result = {
        "id": name,
        "accessProfiles": list(profiles),
        "scopes": scopes,
        "claims": {} if claims is None else claims,
    }
    if human:
        result["allowHumanFixture"] = True
    return result


def _jwks_port(urls):
    port = urlsplit(urls["jwks"]).port
    if port is None or port == 0:
        raise ValueError("jwks must name the reserved public JWKS listener port")
    return port


def write_breg(root, urls, review_policy=None, *, borrower=False):
    """Write registry.yaml and test-only issuer registration; return root."""
    root = Path(root)
    applications = {
        "id": "application",
        "primaryDataset": "synthetic-applications",
        "route": "applications",
        "mutationMode": "mutable",
        "classification": "internal",
        "mutationPolicy": {"patch": "proposal-required"},
        "fields": [
            {"id": "tenant", "type": "string", "minimumLength": 1, "maximumLength": 64,
             "required": True, "classification": "internal"},
            {"id": "applicant-name", "type": "string", "minimumLength": 1, "maximumLength": 200,
             "required": True, "classification": "internal"},
            {"id": "benefit-program", "type": "string", "minimumLength": 1, "maximumLength": 64,
             "required": True, "classification": "internal"},
            {"id": "requested-amount", "type": "int64", "required": True,
             "classification": "internal"},
            {"id": "email", "type": "string", "minimumLength": 1, "maximumLength": 254,
             "required": True, "classification": "internal"},
            {"id": "notice-allowed", "type": "boolean", "required": True,
             "classification": "internal"},
            {"id": "appointment-allowed", "type": "boolean", "required": True,
             "classification": "internal"},
        ],
    }
    def proposal_action(identifier, value_field, value_type, target_field):
        value = {"id": value_field, "type": value_type, "required": True,
                 "classification": "internal"}
        if value_type == "string":
            value.update(minimumLength=1, maximumLength=254)
        return {
            "id": identifier,
            "execution": {"mode": "proposal", "proposal": {
                "review": {"type": "none"}, "retention": {"mode": "operator-erase"}}},
            "inputs": [
                {"id": "application", "apiName": "applicationId", "type": "reference",
                 "target": "application", "required": True, "classification": "internal"},
                value,
                {"id": "reason", "type": "string", "required": True,
                 "maximumLength": 1000, "classification": "internal"},
            ],
            "commitGuards": {"targets": [{"input": "application", "revision": "unchanged"}]},
            "plan": {"type": "fixed", "effects": [{"id": "application",
                "target": {"fromInput": "application"}, "operation": "patch",
                "set": {target_field: {"fromInput": value_field}}}]},
        }
    actions = [
        proposal_action("correct-email", "proposed-email", "string", "email"),
        proposal_action("correct-amount", "proposed-amount", "int64", "requested-amount"),
        proposal_action("correct-notice-permission", "proposed-notice-allowed", "boolean", "notice-allowed"),
    ]
    actions[0]["execution"]["proposal"]["reviewContext"] = {
        "id": "application-email-context", "fields": {
            "tenant": {"type": "record", "input": "application", "field": "tenant"},
            "applicationId": {"type": "input", "input": "application"},
            "currentEmail": {"type": "record", "input": "application", "field": "email"},
            "proposedEmail": {"type": "input", "input": "proposed-email"},
            "reason": {"type": "input", "input": "reason"},
        },
    }
    if review_policy is not None:
        # This is an exact binding exported by the owning Casework compiler.
        actions[0]["execution"]["proposal"]["review"] = {
            "type": "required", "authority": "casework", "source": SOURCE,
            "policy": review_policy,
        }
    profiles = [
        _profile("seeder", "service", "seed-client", [
            _permission("application", ["create", "get", "list"], APPLICATION_FIELDS, writable=True),
        ]),
        _profile("follow-up-reader", "service", "application-reader", [
            _permission("application", ["get"], APPLICATION_FIELDS),
        ]),
        _profile("reviewer", "human", "staff", [
            _permission("application", ["get"], ["tenant", "email"]),
        ]),
        _profile("reader", "service", "source-reader", []),
        _profile("approved-reader", "agent", "task-agent", [
            _permission("application", ["get"], APPLICATION_FIELDS),
        ]),
    ]
    targets = [{"recordType": "application", "rowBoundaries": BOUNDARY}]
    profiles[0]["default"] = True
    profiles[0]["permissions"]["actions"] = [
        {"action": action["id"], "operations": ["start"], "targets": targets}
        for action in actions
    ]
    profiles[0]["permissions"]["proposals"] = [
        {"action": action["id"], "operations": ["get", "submit", "cancel"],
         "party": "owner", "targets": targets}
        for action in actions
    ]
    profiles[2]["permissions"]["proposals"] = [{"action": "correct-email",
        "operations": ["get", "get-review-context"], "targets": targets,
        "readableContextFields": ["tenant", "applicationId", "currentEmail", "proposedEmail", "reason"]}]
    profiles[3]["permissions"]["proposals"] = [{"action": "correct-email",
        "operations": ["get-review-status"], **({"reviewAuthority": "casework"}
            if review_policy is not None else {"targets": targets})}]
    profiles[-1]["taskGrant"] = {"sourceIssuer": AUTHORITY}
    _write(root / "registry.yaml", {
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {"id": SOURCE, "version": "1", "defaultLanguage": "en",
                     "canonicalBaseIri": "https://synthetic.example.invalid/coordinator"},
        "package": {"sourceRevision": "coordinator-synthetic-1"},
        "datasets": {"synthetic-applications": {}},
        **({"reviewAuthorities": {"casework": {
            "protocol": "id.registrystack.org/protocols/review/v1"}}} if review_policy is not None else {}),
        "recordTypes": {"application": {key: value for key, value in applications.items() if key != "id"}}, "actions": {action["id"]: {key: value for key, value in action.items() if key != "id"}
                    for action in actions},
        "accessProfiles": {profile["id"]: {key: value for key, value in profile.items() if key != "id"}
                           for profile in profiles},
    })
    clients = [
        _owner_client("seed-client", ["records:get"], ["seeder"], TENANT_CLAIMS),
        _owner_client("application-reader", ["records:get"], ["follow-up-reader"], TENANT_CLAIMS),
        _owner_client("source-reader", ["records:get"], ["reader"],
                      {"registry_actor_kind": "service", **TENANT_CLAIMS}),
        _owner_client("task-agent", ["casework:grants:assert"], ["approved-reader"],
                      {"registry_actor_kind": "agent"}),
        _owner_client("status-client", ["casework:grants:status"],
                      claims={"registry_actor_kind": "service"}),
        _owner_client("scheduling-status", ["casework:grants:status"],
                      claims={"registry_actor_kind": "service"}),
        _owner_client("producer", ["casework:reviews:request"],
                      claims={"casework_principal": CASEWORK_PRINCIPALS["producer"]}),
        _owner_client("review-producer", ["casework:review"],
                      claims={"casework_principal": CASEWORK_PRINCIPALS["review-producer"]}),
        _owner_client("staff", ["casework:staff"], ["reviewer"],
                      {"registry_actor_kind": "human", **TENANT_CLAIMS,
                       "casework_principal": CASEWORK_PRINCIPALS["staff"]}, human=True),
        _owner_client("supervisor", ["casework:supervisor"],
                      claims={"registry_actor_kind": "human",
                              "casework_principal": CASEWORK_PRINCIPALS["supervisor"]}, human=True),
        _owner_client("administrator", ["casework:admin"],
                      claims={"registry_actor_kind": "human",
                              "casework_principal": CASEWORK_PRINCIPALS["administrator"]}, human=True),
        _owner_client("case-system", ["messaging:send"]),
        _owner_client("scheduling-reader", ["scheduling:read"]),
        _owner_client("coordinator-producer", ["coordinator:start"]),
        _owner_client("coordinator-operator", ["coordinator:operate"]),
    ]
    # Human staff gets separate single-audience tokens for Casework and BReg.
    next(client for client in clients if client["id"] == "staff")["grants"] = [
        {"audience": BREG_RESOURCE, "scopes": ["records:get"]}
    ]
    # Ordinary observation remains owned by the booking agent, independently
    # of its single Casework bootstrap scope and deferred commitment grant.
    next(client for client in clients if client["id"] == "task-agent")["grants"] = [
        {"audience": SCHEDULING_RESOURCE, "scopes": ["scheduling:read"]}
    ]
    registration = {
        "clients": clients,
        "issuer": {
            "resources": [
                {"audience": CASEWORK_RESOURCE, "scopes": [
                    "casework:staff", "casework:supervisor", "casework:admin",
                    "casework:reviews:request", "casework:review",
                    "casework:grants:assert", "casework:grants:status"]},
                {"audience": MESSAGING_RESOURCE, "scopes": ["messaging:send"]},
                {"audience": SCHEDULING_RESOURCE, "scopes": ["scheduling:read", "scheduling:commit"]},
                {"audience": COORDINATOR_RESOURCE, "scopes": ["coordinator:start", "coordinator:operate"]},
            ],
            "clientResources": {"staff": CASEWORK_RESOURCE,
                                "supervisor": CASEWORK_RESOURCE,
                                "administrator": CASEWORK_RESOURCE,
                                "producer": CASEWORK_RESOURCE,
                                "review-producer": CASEWORK_RESOURCE,
                                "task-agent": CASEWORK_RESOURCE,
                                "status-client": CASEWORK_RESOURCE,
                                "scheduling-status": CASEWORK_RESOURCE,
                                "case-system": MESSAGING_RESOURCE,
                                "scheduling-reader": SCHEDULING_RESOURCE,
                                "coordinator-producer": COORDINATOR_RESOURCE,
                                "coordinator-operator": COORDINATOR_RESOURCE},
            "exchangeClients": ["task-agent"],
            "exchangeIssuers": [{
                "id": "casework", "issuer": AUTHORITY,
                "jwksEndpoint": f"http://host.docker.internal:{_jwks_port(urls)}/oauth2/jwks",
                "mapping": "institutional-grant", "clients": ["task-agent"],
            }],
        },
        **({"reviewAuthorities": {"casework": {"endpoint": urls["casework"], "profile": "producer",
            "producerId": "breg", "recoveryDays": 7, "client": "producer"}}} if review_policy is not None else {}),
        "taskGrantStatus": {"casework": {
            "sourceIssuer": AUTHORITY, "baseUrl": urls["casework"], "client": "status-client",
        }},
    }
    if borrower:
        registration.pop("issuer")
        breg_clients = {"seed-client", "application-reader", "source-reader",
                        "task-agent", "status-client", "producer", "staff"}
        registration["clients"] = [client for client in clients if client["id"] in breg_clients]
        for client in registration["clients"]:
            other_grants = client.pop("grants", [])
            for grant in other_grants:
                if grant["audience"] == BREG_RESOURCE:
                    client["scopes"] = grant["scopes"]
    _write(root / "fixture/issuer-registration.json", registration)
    # Native dev startup runs the maintained adopter journey gate before it
    # serves the package. Claims match the explicitly registered seed client.
    # bregctl resolves this explicit native marker from its captured session
    # owner and selected client before building the candidate fixture package.
    claims = {"principal": "$localClientSubject", "scopes": ["records:get"],
              "purpose": "review", "actorKind": "service", "requesterClient": "seed-client",
              "directClaims": {"tenant_claim": "tenant-a"}}
    data = {"tenant": "tenant-a", "applicant-name": "Amina Example",
            "benefit-program": "housing-support", "requested-amount": 1200,
            "email": "journey@example.invalid", "notice-allowed": True,
            "appointment-allowed": True}
    _write(root / "tests/journeys.yaml", {
        "apiVersion": "id.registrystack.org/formats/breg/journeys/v1",
        "kind": "BRegJourneys",
        "journeys": [{"id": "synthetic-application", "steps": [
            {"id": "create", "recordType": "application", "accessProfile": "seeder", "claims": claims,
             "request": {"type": "create", "data": data},
             "expect": {"outcome": "success", "status": 201}, "capture": "application"},
            {"id": "read", "recordType": "application", "accessProfile": "seeder", "claims": claims,
             "request": {"type": "get", "recordCapture": "application"},
             "expect": {"outcome": "success", "status": 200, "fields": data}},
        ]}],
    })
    return root


def write_casework(root, urls, resource, agent_subject, context_schema):
    """Compile a policy over the exact BReg-exported context schema and native authority."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    (root / "schemas").mkdir(exist_ok=True)
    with (root / "schemas/application-email.schema.json").open("xb") as output:
        output.write(context_schema["bytes"])
    template = {
        "version": "1", "label": "Read approved synthetic application",
        "eligibleTeams": ["team"], "eligibleProfiles": ["staff"],
        "source": SOURCE, "reviewPolicies": ["external-review"],
        "agent": {"issuer": urls["issuer"], "subject": agent_subject},
        "client": "task-agent", "resource": resource, "scopes": ["records:get"],
        "purpose": "review", "bounds": {"type": "breg", "permissions": [{
            "collection": "applications", "operations": ["get"],
        }]},
        "subjects": {"tenant_claim": "tenant"},
    }
    booking_template = {
        **template, "label": "Deferred synthetic appointment",
        "authorizationMode": "deferred", "lifetimeSeconds": 3600, "resource": SCHEDULING_RESOURCE,
        # Exact Scheduling bounds need no source field projection. The held
        # review still rechecks BReg's purpose-specific service status.
        "subjects": {},
        "scopes": ["scheduling:read", "scheduling:commit"],
        "bounds": {"type": "scheduling", "permissions": [{
            "service": "application-review", "location": "fixture-desk",
            "actions": ["appointment.create"],
        }]},
    }
    _write(root / "casework.yaml", {
        "apiVersion": "id.registrystack.org/formats/casework/project/v1",
        "kind": "CaseworkProject", "project": {"id": "coordinator-casework", "version": "1"},
        "accessProfiles": {
            "staff": {"principalClaim": "casework_principal", "requiredScopes": ["casework:staff"], "actsAs":"staff"},
            "supervisor": {"principalClaim": "casework_principal", "requiredScopes": ["casework:supervisor"], "actsAs":"supervisor"},
            "administrator": {"principalClaim": "casework_principal", "requiredScopes": ["casework:admin"], "actsAs":"administrator"},
            "producer": {"principalClaim": "casework_principal", "requiredScopes": ["casework:reviews:request"], "actsAs":"requester"},
        },
        "queues": {"review": {"label": "Synthetic application review"}},
        "teams": {"team": {"label": "Application reviewers", "serves": ["review"],
                           "memberProfiles": ["staff"], "supervisorProfiles": ["supervisor"]}},
        "contextProviders": {"applications": {"deploymentRef": "applications", "sourceNamespace": SOURCE,
            "capabilities": ["human-display", "service-status"], "serviceProfiles": {"service-status": "reader"}}},
        "reviewPolicies": {"external-review": {
            "version": "1", "purpose": "approval",
            "context": {"mode": "current-source", "provider": "applications", "contract": context_schema["contract"]}, "stages": [{
                "id": "review", "queue": "review", "decidingProfiles": ["staff"], "requiredApprovals": 1,
            }],
            "retention": {"terminalRetentionDays": 30, "accountabilityRetentionDays": 90},
            "displaySchema": {"$ref": "schemas/application-email.schema.json"},
            "outcomes": {"approved": {"label": "Correction authorized",
                                      "settlement": "approved", "reasonRequired": False, "publicReason": "none"},
                         "not-authorized": {"label": "Correction not authorized",
                                            "settlement": "rejected", "reasonRequired": False, "publicReason": "optional"}},
        }},
        "trustedProducers": {"breg": {
            "profile": "producer", "issuer": urls["issuer"],
            "subject": CASEWORK_PRINCIPALS["producer"], "sourceNamespaces": [SOURCE],
            "reviewPolicies": ["external-review"], "retention": {"receiptRetentionDays": 7},
        }},
        "taskTemplates": {
            "book-appointment": booking_template,
            "book-appointment-expiry-control": {
                **booking_template, "label": "Synthetic expired approval control", "lifetimeSeconds": 5},
        },
    })
    _write(root / "dev-clients.yaml", {
        "apiVersion": "id.registrystack.org/formats/casework/dev-clients/v1alpha1",
        "kind": "CaseworkDevClients",
        "clients": [
            {"id": "staff", "accessProfile": "staff", "scopes": ["casework:staff", "records:get"],
             "claims": {"registry_actor_kind": "human", **TENANT_CLAIMS,
                        "casework_principal": CASEWORK_PRINCIPALS["staff"]}},
            {"id": "supervisor", "accessProfile": "supervisor", "scopes": ["casework:supervisor"],
             "claims": {"registry_actor_kind": "human",
                        "casework_principal": CASEWORK_PRINCIPALS["supervisor"]}},
            {"id": "administrator", "accessProfile": "administrator", "scopes": ["casework:admin"],
             "claims": {"registry_actor_kind": "human",
                        "casework_principal": CASEWORK_PRINCIPALS["administrator"]}},
            {"id": "producer", "accessProfile": "producer", "scopes": ["casework:reviews:request"],
             "claims": {"casework_principal": CASEWORK_PRINCIPALS["producer"]}},
        ],
        "directory": [{"team": "team", "queue": "review", "staff": ["staff"], "supervisors": ["supervisor"]}],
        "integrations": {
            "resource": CASEWORK_RESOURCE,
            "contextProviders": {"applications": {
                "baseUrl": urls["breg"], "statusProfile": "reader",
                "tokenEndpoint": urls["issuer"].rstrip("/") + "/oauth2/token",
                "clientAssertionAudience": urls["issuer"], "resource": resource, "scopes": ["records:get"],
                "clientIdRef": "secret:file/service-source-reader-id",
                "clientAssertionKeyRef": "secret:file/service-source-reader-key",
                "humanSourceAuthentication": {"audience": resource},
            }},
            "secretFiles": {},
            "serviceClients": [
                {"id": "source-reader", "scopes": ["records:get"], "claims": TENANT_CLAIMS},
                {"id": "task-agent", "scopes": ["casework:grants:assert"], "taskExchange": True},
                {"id": "status-client", "scopes": ["casework:grants:status"]},
                {"id": "scheduling-status", "scopes": ["casework:grants:status"]},
            ],
            "taskAuthority": {"issuer": AUTHORITY, "jwksPort": _jwks_port(urls),
                              "statusClients": {"status-client": resource, "scheduling-status": SCHEDULING_RESOURCE}},
        },
    })
    return root


def write_messaging(root):
    """Write the synthetic email package used by the real Messaging fixture."""
    root = Path(root)
    _write(root / "messaging.yaml", {
        "apiVersion": "id.registrystack.org/formats/messaging/project/v1alpha1",
        "kind": "MessagingProject", "project": {"id": "coordinator-messaging", "version": "1"},
        "providers": {"mail-relay": {"type": "smtp"}},
        "senderProfiles": {"transactional": {"channel": "email", "provider": "mail-relay",
                                             "sender": "notices@example.invalid"}},
        "templates": [{"id": "application-follow-up", "version": "1"},
                      {"id": "appointment-confirmed", "version": "1"},
                      {"id": "application-approved", "version": "1"}],
        "accessProfiles": {"case-notices": {
            "principalClaim": "sub", "requiredScopes": ["messaging:send"],
            "requesterClients": ["case-system"], "actorKind": "service", "actsAs": "sender",
            "senderProfiles": ["transactional"],
            "templates": ["application-follow-up", "appointment-confirmed", "application-approved"],
            "requestsPerMinute": 600, "burst": 100,
        }},
    })
    template = root / "templates/application-follow-up/1"
    _write(template / "template.yaml", {"apiVersion": "id.registrystack.org/formats/messaging/template/v1alpha1", "kind": "MessagingTemplate",
        "channel": "email", "locales": ["en"], "parts": ["subject", "text"]})
    _write(template / "schema.json", {
        "type": "object", "additionalProperties": False, "required": ["applicationReference"],
        "properties": {"applicationReference": {"type": "string"}},
    })
    _write(template / "sample.json", {"applicationReference": "00000000-0000-4000-8000-000000000001"})
    (template / "en").mkdir()
    for part, content in {
        "subject": "Application follow-up",
        "text": "Application {{ applicationReference }}",
    }.items():
        with (template / "en" / f"{part}.j2").open("x", encoding="utf-8") as output:
            output.write(content + "\n")
    confirmation = root / "templates/appointment-confirmed/1"
    _write(confirmation / "template.yaml", {"apiVersion": "id.registrystack.org/formats/messaging/template/v1alpha1", "kind": "MessagingTemplate",
        "channel": "email", "locales": ["en"], "parts": ["subject", "text"]})
    fields = ["applicationReference", "appointmentReference", "appointmentStart"]
    _write(confirmation / "schema.json", {"type": "object", "additionalProperties": False,
        "required": fields, "properties": {field: {"type": "string"} for field in fields}})
    _write(confirmation / "sample.json", {"applicationReference": "application-one",
        "appointmentReference": "appointment-one", "appointmentStart": "2026-10-10T10:00:00Z"})
    (confirmation / "en").mkdir()
    (confirmation / "en/subject.j2").write_text("Appointment confirmed\n")
    (confirmation / "en/text.j2").write_text("Appointment {{ appointmentReference }} at {{ appointmentStart }}\n")
    # The approval notice cites the review result by id and repeats none of
    # the review's content.
    approved = root / "templates/application-approved/1"
    _write(approved / "template.yaml", {"apiVersion": "id.registrystack.org/formats/messaging/template/v1alpha1", "kind": "MessagingTemplate",
        "channel": "email", "locales": ["en"], "parts": ["subject", "text"]})
    fields = ["applicationReference", "reviewResult"]
    _write(approved / "schema.json", {"type": "object", "additionalProperties": False,
        "required": fields, "properties": {field: {"type": "string"} for field in fields}})
    _write(approved / "sample.json", {"applicationReference": "00000000-0000-4000-8000-000000000001",
        "reviewResult": "00000000-0000-4000-8000-000000000002"})
    (approved / "en").mkdir()
    (approved / "en/subject.j2").write_text("Application approved\n")
    (approved / "en/text.j2").write_text("Application {{ applicationReference }} was approved in review {{ reviewResult }}\n")
    return root


def write_review_casework(root, urls):
    """Write a Casework policy where the Coordinator is a review producer.

    The review policy takes submitted context, so this Casework needs no source
    adapter, and its producer names the completion destination the runtime
    configuration points at the Coordinator's receiver.
    """
    root = Path(root)
    _write(root / "casework.yaml", {
        "apiVersion": "id.registrystack.org/formats/casework/project/v1",
        "kind": "CaseworkProject", "project": {"id": "coordinator-review", "version": "1"},
        "accessProfiles": {
            "staff": {"principalClaim": "casework_principal", "requiredScopes": ["casework:staff"], "actsAs":"staff"},
            "supervisor": {"principalClaim": "casework_principal", "requiredScopes": ["casework:supervisor"], "actsAs":"supervisor"},
            "administrator": {"principalClaim": "casework_principal", "requiredScopes": ["casework:admin"], "actsAs":"administrator"},
            "coordinator-producer": {"principalClaim": "casework_principal", "requiredScopes": ["casework:review"], "actsAs":"requester"},
        },
        "queues": {"applications": {"label": "Synthetic applications awaiting review"}},
        "teams": {"reviewers": {"label": "Application reviewers", "serves": ["applications"],
                                "memberProfiles": ["staff"], "supervisorProfiles": ["supervisor"]}},
        "reviewPolicies": {"application-review": {
            "version": "1", "purpose": "approval",
            "context": {"mode": "submitted"}, "stages": [{
                "id": "review", "queue": "applications", "decidingProfiles": ["staff"], "requiredApprovals": 1,
            }],
            "outcomes": {"approved": {"label": "Approve",
                                      "settlement": "approved", "reasonRequired": False, "publicReason": "none"},
                         "missing-evidence": {"label": "Missing evidence",
                                              "settlement": "rejected", "reasonRequired": False, "publicReason": "optional"}},
            "retention": {"terminalRetentionDays": 30, "accountabilityRetentionDays": 90},
            "displaySchema": {"type": "object", "additionalProperties": False,
                              "required": ["applicantName", "benefitProgram", "requestedAmount"],
                              "properties": {
                                  "applicantName": {"type": "string", "minLength": 1, "maxLength": 200},
                                  "benefitProgram": {"type": "string", "minLength": 1, "maxLength": 64},
                                  "requestedAmount": {"type": "integer", "minimum": 0, "maximum": 1000000},
                              }},
        }},
        "trustedProducers": {"coordinator": {
            "profile": "coordinator-producer", "issuer": urls["issuer"],
            "subject": CASEWORK_PRINCIPALS["review-producer"], "sourceNamespaces": ["applications"],
            "reviewPolicies": ["application-review"], "retention": {"receiptRetentionDays": 7},
            "completion": {"destinationId": "coordinator", "recipientBinding": "coordinator-v1"},
        }},
    })
    return root


def write_scheduling(root, day):
    """Synthetic exact-time supply, compiled by Scheduling's own authoring CLI."""
    root = Path(root)
    _write(root / "scheduling.yaml", {
        "apiVersion": "id.registrystack.org/formats/scheduling/project/v1alpha1",
        "kind": "SchedulingProject", "project": {"id": "coordinator-scheduling", "version": "1"},
        "services": {"application-review": {"label": "Synthetic application review"}},
        "offerings": {"application-review": {"service": "application-review",
            "label": "Synthetic appointment", "mode": "exact-time", "location": "fixture-desk",
            "because": "Synthetic fixture capacity.",
            "exactTime": {"durationMinutes": 30, "bufferBeforeMinutes": 0, "bufferAfterMinutes": 0,
                "leadTimeMinutes": 1, "horizonDays": 7, "pool": "fixture-resources",
                "startIncrementMinutes": 30, "maximumRecipients": 1},
            "cancellationCutoffMinutes": 1, "duplicateActiveKey": "subject"}},
        "holidaySets": {"fixture-holidays": {"revision": 1, "label": "Synthetic fixture with no holidays."}},
        "openings": {"fixture-opening": {"location": "fixture-desk", "holidaySet": "fixture-holidays", "weekdays": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
            "startTime": "09:00", "endTime": "17:00", "effectiveFrom": day, "effectiveUntil": day,
            "because": "One finite synthetic supply day."}},
        "channels": ["public", "assisted"],
        "holdPolicy": {"ttlMinutes": 5, "maximumPerCaller": 1, "because": "Synthetic fixture bound."},
    })
    _write(root / "records.yaml", {
        "apiVersion": "id.registrystack.org/formats/scheduling/records/v1alpha1",
        "kind": "SchedulingRecords",
        "locations": {"fixture-desk": {"timezone": "UTC"}},
        "pools": {"fixture-resources": {"members": {"fixture-one": {"available": True}}}},
    })
    return root

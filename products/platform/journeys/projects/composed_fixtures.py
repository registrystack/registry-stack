"""Pure-data fixture writer for the live BReg + Casework + Scheduling composition.

Writes only JSON/YAML configuration documents; starts no process or container.
"""

import argparse
import hashlib
import json
import os
import shutil
import stat
from pathlib import Path
from urllib.parse import urlsplit

SOURCE = "journey-source"
AUTHORITY = "https://casework.journey.example"
BREG_RESOURCE = "urn:example:journey:breg"
CASEWORK_RESOURCE = "urn:example:journey:casework"
SCHEDULING_RESOURCE = "urn:example:journey:scheduling"

TENANT_CLAIMS = {"tenant_claim": "tenant-a", "registry_purpose": "review"}
CASEWORK_PRINCIPALS = {
    "staff": "synthetic-journey-staff",
    "supervisor": "synthetic-journey-supervisor",
    "administrator": "synthetic-journey-administrator",
    "producer": "synthetic-journey-producer",
}
APPLICATION_FIELDS = ["tenant", "applicant-name", "email"]
BOUNDARY = [{"field": "tenant", "claim": "tenant_claim", "operator": "equals"}]


def write_json(path: Path, document, *, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(document, indent=2) + "\n"
    if mode is None:
        path.write_text(text, encoding="utf-8")
        return
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, mode)


def cmd_issuer_registration(args: argparse.Namespace) -> None:
    clients = [
        {
            "id": "seed-client",
            "scopes": ["records:get"],
            "claims": {"registry_actor_kind": "service", **TENANT_CLAIMS},
        },
        {
            "id": "source-reader",
            "scopes": ["records:get"],
            "claims": {"registry_actor_kind": "service", **TENANT_CLAIMS},
        },
        {
            "id": "producer",
            "scopes": ["casework:reviews:request"],
            "claims": {
                "registry_actor_kind": "service",
                "casework_principal": CASEWORK_PRINCIPALS["producer"],
            },
        },
        {
            "id": "staff",
            "scopes": ["casework:staff"],
            "allowHumanFixture": True,
            "claims": {
                "registry_actor_kind": "human",
                **TENANT_CLAIMS,
                "casework_principal": CASEWORK_PRINCIPALS["staff"],
            },
            "grants": [{"audience": BREG_RESOURCE, "scopes": ["records:get"]}],
        },
        {
            "id": "supervisor",
            "scopes": ["casework:supervisor"],
            "allowHumanFixture": True,
            "claims": {
                "registry_actor_kind": "human",
                "casework_principal": CASEWORK_PRINCIPALS["supervisor"],
            },
        },
        {
            "id": "administrator",
            "scopes": ["casework:admin"],
            "allowHumanFixture": True,
            "claims": {
                "registry_actor_kind": "human",
                "casework_principal": CASEWORK_PRINCIPALS["administrator"],
            },
        },
        {
            "id": "task-agent",
            "scopes": ["casework:grants:assert"],
            "claims": {"registry_actor_kind": "agent"},
            "grants": [{"audience": SCHEDULING_RESOURCE, "scopes": ["scheduling:read"]}],
        },
        {
            "id": "other-agent",
            "scopes": ["casework:grants:assert"],
            "claims": {"registry_actor_kind": "agent"},
        },
        {
            "id": "breg-status",
            "scopes": ["casework:grants:status"],
            "claims": {"registry_actor_kind": "service"},
        },
        {
            "id": "scheduling-status",
            "scopes": ["casework:grants:status"],
            "claims": {"registry_actor_kind": "service"},
        },
    ]
    registration = {
        "clients": clients,
        "issuer": {
            "resources": [
                {
                    "audience": CASEWORK_RESOURCE,
                    "scopes": [
                        "casework:staff",
                        "casework:supervisor",
                        "casework:admin",
                        "casework:reviews:request",
                        "casework:grants:assert",
                        "casework:grants:status",
                    ],
                },
                {
                    "audience": SCHEDULING_RESOURCE,
                    "scopes": ["scheduling:read", "scheduling:commit"],
                },
            ],
            "clientResources": {
                "producer": CASEWORK_RESOURCE,
                "staff": CASEWORK_RESOURCE,
                "supervisor": CASEWORK_RESOURCE,
                "administrator": CASEWORK_RESOURCE,
                "task-agent": CASEWORK_RESOURCE,
                "other-agent": CASEWORK_RESOURCE,
                "breg-status": CASEWORK_RESOURCE,
                "scheduling-status": CASEWORK_RESOURCE,
            },
            "exchangeClients": ["task-agent", "other-agent"],
            "exchangeIssuers": [
                {
                    "id": "casework",
                    "issuer": AUTHORITY,
                    "jwksEndpoint": f"http://host.docker.internal:{args.casework_port}/.well-known/jwks.json",
                    "mapping": "institutional-grant",
                }
            ],
        },
    }
    write_json(Path(args.output), registration, mode=0o600)


def cmd_breg_project(args: argparse.Namespace) -> None:
    root = Path(args.directory)
    review_policy = None
    if args.policy_binding:
        checked = json.loads(Path(args.policy_binding).read_text(encoding="utf-8"))
        review_policy = next(
            item for item in checked["policyBindings"] if item["id"] == "external-review"
        )

    def permission(operations, fields, *, writable=False):
        entry = {
            "recordType": "application",
            "operations": operations,
            "readableFields": fields,
            "rowBoundaries": BOUNDARY,
        }
        if writable:
            entry["writableFields"] = fields
        return entry

    targets = [{"recordType": "application", "rowBoundaries": BOUNDARY}]
    action = {
        "execution": {
            "mode": "proposal",
            "proposal": {
                "review": (
                    {
                        "type": "required",
                        "authority": "casework",
                        "source": SOURCE,
                        "policy": review_policy,
                    }
                    if review_policy is not None
                    else {"type": "none"}
                ),
                "retention": {"mode": "operator-erase"},
                "reviewContext": {
                    "id": "application-email-context",
                    "fields": {
                        "tenant": {"type": "record", "input": "application", "field": "tenant"},
                        "applicationId": {"type": "input", "input": "application"},
                        "currentEmail": {"type": "record", "input": "application", "field": "email"},
                        "proposedEmail": {"type": "input", "input": "proposed-email"},
                        "reason": {"type": "input", "input": "reason"},
                    },
                },
            },
        },
        "inputs": [
            {
                "id": "application",
                "apiName": "applicationId",
                "type": "reference",
                "target": "application",
                "required": True,
                "classification": "internal",
            },
            {
                "id": "proposed-email",
                "type": "string",
                "required": True,
                "minimumLength": 1,
                "maximumLength": 254,
                "classification": "internal",
            },
            {
                "id": "reason",
                "type": "string",
                "required": True,
                "maximumLength": 1000,
                "classification": "internal",
            },
        ],
        "commitGuards": {"targets": [{"input": "application", "revision": "unchanged"}]},
        "plan": {
            "type": "fixed",
            "effects": [
                {
                    "id": "application",
                    "target": {"fromInput": "application"},
                    "operation": "patch",
                    "set": {"email": {"fromInput": "proposed-email"}},
                }
            ],
        },
    }
    project = {
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": SOURCE,
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://synthetic.example.invalid/journey",
        },
        "package": {"sourceRevision": "journey-composed-1"},
        "datasets": {"synthetic-applications": {}},
        **(
            {"reviewAuthorities": {"casework": {"protocol": "id.registrystack.org/protocols/review/v1"}}}
            if review_policy is not None
            else {}
        ),
        "recordTypes": {
            "application": {
                "primaryDataset": "synthetic-applications",
                "route": "applications",
                "mutationMode": "mutable",
                "classification": "internal",
                "mutationPolicy": {"patch": "proposal-required"},
                "fields": [
                    {
                        "id": "tenant",
                        "type": "string",
                        "minimumLength": 1,
                        "maximumLength": 64,
                        "required": True,
                        "classification": "internal",
                    },
                    {
                        "id": "applicant-name",
                        "type": "string",
                        "minimumLength": 1,
                        "maximumLength": 200,
                        "required": True,
                        "classification": "internal",
                    },
                    {
                        "id": "email",
                        "type": "string",
                        "minimumLength": 1,
                        "maximumLength": 254,
                        "required": True,
                        "classification": "internal",
                    },
                ],
            }
        },
        "actions": {"correct-email": action},
        "accessProfiles": {
            "seeder": {
                "default": True,
                "principalClaim": "sub",
                "actorKind": "service",
                "requesterClients": ["seed-client"],
                "requiredScopes": ["records:get"],
                "requiredPurposes": ["review"],
                "permissions": {
                    "records": [permission(["create", "get", "list"], APPLICATION_FIELDS, writable=True)],
                    "actions": [{"action": "correct-email", "operations": ["start"], "targets": targets}],
                    "proposals": [
                        {
                            "action": "correct-email",
                            "operations": ["get", "submit", "cancel"],
                            "party": "owner",
                            "targets": targets,
                        }
                    ],
                },
            },
            "reviewer": {
                "principalClaim": "sub",
                "actorKind": "human",
                "requesterClients": ["staff"],
                "requiredScopes": ["records:get"],
                "requiredPurposes": ["review"],
                "permissions": {
                    "records": [permission(["get"], ["tenant", "email"])],
                    "proposals": [
                        {
                            "action": "correct-email",
                            "operations": ["get", "get-review-context"],
                            "targets": targets,
                            "readableContextFields": [
                                "tenant",
                                "applicationId",
                                "currentEmail",
                                "proposedEmail",
                                "reason",
                            ],
                        }
                    ],
                },
            },
            "reader": {
                "principalClaim": "sub",
                "actorKind": "service",
                "requesterClients": ["source-reader"],
                "requiredScopes": ["records:get"],
                "requiredPurposes": ["review"],
                "permissions": {
                    "records": [],
                    "proposals": [
                        {
                            "action": "correct-email",
                            "operations": ["get-review-status"],
                            **(
                                {"reviewAuthority": "casework"}
                                if review_policy is not None
                                else {"targets": targets}
                            ),
                        }
                    ],
                },
            },
        },
    }
    write_json(root / "registry.yaml", project)
    claims = {
        "principal": args.seed_subject,
        "scopes": ["records:get"],
        "purpose": "review",
        "actorKind": "service",
        "requesterClient": "seed-client",
        "directClaims": {"tenant_claim": "tenant-a"},
    }
    data = {
        "tenant": "tenant-a",
        "applicant-name": "Amina Example",
        "email": "journey@example.invalid",
    }
    write_json(
        root / "tests/journeys.yaml",
        {
            "apiVersion": "id.registrystack.org/formats/breg/journeys/v1",
            "kind": "BRegJourneys",
            "journeys": [
                {
                    "id": "synthetic-application",
                    "steps": [
                        {
                            "id": "create",
                            "recordType": "application",
                            "accessProfile": "seeder",
                            "claims": claims,
                            "request": {"type": "create", "data": data},
                            "expect": {"outcome": "success", "status": 201},
                            "capture": "application",
                        },
                        {
                            "id": "read",
                            "recordType": "application",
                            "accessProfile": "seeder",
                            "claims": claims,
                            "request": {"type": "get", "recordCapture": "application"},
                            "expect": {"outcome": "success", "status": 200, "fields": data},
                        },
                    ],
                }
            ],
        },
    )


def cmd_breg_runtime(args: argparse.Namespace) -> None:
    runtime = {
        "apiVersion": "id.registrystack.org/formats/breg/runtime/v1",
        "kind": "BRegRuntimeConfig",
        "logLevel": "info",
        "listener": {"bind": f"127.0.0.1:{args.port}", "tlsTermination": "loopback-plaintext"},
        "identity": {
            "environment": "journey",
            "instanceId": "journey-composed-breg",
            "databaseId": "journey-composed-breg-db",
        },
        "secretProviders": {"file": {"root": args.secrets}},
        "database": {
            "transport": "loopback-plaintext",
            "runtimeUrlRef": "secret:file/comp-breg-runtime-url",
            "migrationUrlRef": "secret:file/comp-breg-migration-url",
            "pool": {"maximumConnections": 4},
            "roles": {"migration": "breg_comp_migration", "runtime": "breg_comp_runtime"},
        },
        "package": {"root": args.package},
        "authentication": {
            "oidc": {
                "issuers": {
                    "primary": {
                        "issuer": args.issuer,
                        "audience": BREG_RESOURCE,
                        "allowedAlgorithm": "RS256",
                        "accessTokenType": "at+jwt",
                        "scopeClaim": "scope",
                        "scopeSeparator": " ",
                        "allowedClients": ["seed-client", "source-reader", "staff"],
                        "maximumTokenLifetimeSeconds": 3600,
                        "leewayMilliseconds": 60000,
                        "jwksSource": {"type": "discovery"},
                    }
                }
            },
            "authorityClaims": {"principal": "sub", "purpose": "registry_purpose"},
        },
        "audit": {"hashKeyRef": "secret:file/comp-breg-audit-key", "path": args.audit, "retentionDays": 90},
        "cursor": {"secretRef": "secret:file/comp-breg-cursor-key"},
    }
    if args.with_review:
        runtime["reviewAuthorities"] = {
            "casework": {
                "endpoint": f"http://127.0.0.1:{args.casework_port}",
                "profile": "producer",
                "producerId": "breg",
                "recoveryDays": 7,
                "privateKeyJwt": {
                    "tokenEndpoint": f"{args.issuer}/oauth2/token",
                    "clientIdRef": "secret:file/comp-producer-id",
                    "clientAssertionKeyRef": "secret:file/comp-producer-key",
                    "assertionAudience": args.issuer,
                    "resource": CASEWORK_RESOURCE,
                    "scopes": ["casework:reviews:request"],
                },
            }
        }
    write_json(Path(args.output), runtime)


def cmd_casework_project(args: argparse.Namespace) -> None:
    root = Path(args.directory)
    artifacts = Path(args.schema_dir).resolve()
    index = json.loads(
        (artifacts / "generated/review-context-schemas/index.json").read_text(encoding="utf-8")
    )
    entry = index["correct-email"]
    schema_path = (artifacts / entry["path"]).resolve()
    if not schema_path.is_relative_to(artifacts):
        raise ValueError("exported review-context schema escaped export root")
    raw = schema_path.read_bytes()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    if digest != entry["digest"]:
        raise ValueError("exported review-context schema digest mismatch")
    contract = {"id": entry["id"], "revision": entry["revision"], "schemaDigest": digest}

    (root / "schemas").mkdir(parents=True, exist_ok=True)
    (root / "schemas/application-email.schema.json").write_bytes(raw)
    project = {
        "apiVersion": "id.registrystack.org/formats/casework/project/v1",
        "kind": "CaseworkProject",
        "project": {"id": "journey-composed-casework", "version": "1"},
        "accessProfiles": {
            "staff": {
                "principalClaim": "casework_principal",
                "requiredScopes": ["casework:staff"],
                "actsAs": "staff",
            },
            "supervisor": {
                "principalClaim": "casework_principal",
                "requiredScopes": ["casework:supervisor"],
                "actsAs": "supervisor",
            },
            "administrator": {
                "principalClaim": "casework_principal",
                "requiredScopes": ["casework:admin"],
                "actsAs": "administrator",
            },
            "producer": {
                "principalClaim": "casework_principal",
                "requiredScopes": ["casework:reviews:request"],
                "actsAs": "requester",
            },
        },
        "queues": {"review": {"label": "Synthetic application review"}},
        "teams": {
            "team": {
                "label": "Application reviewers",
                "serves": ["review"],
                "memberProfiles": ["staff"],
                "supervisorProfiles": ["supervisor"],
            }
        },
        "contextProviders": {
            "applications": {
                "deploymentRef": "applications",
                "sourceNamespace": SOURCE,
                "capabilities": ["human-display", "service-status"],
                "serviceProfiles": {"service-status": "reader"},
            }
        },
        "reviewPolicies": {
            "external-review": {
                "version": "1",
                "purpose": "approval",
                "context": {"mode": "current-source", "provider": "applications", "contract": contract},
                "stages": [
                    {
                        "id": "review",
                        "queue": "review",
                        "decidingProfiles": ["staff"],
                        "requiredApprovals": 1,
                    }
                ],
                "retention": {"terminalRetentionDays": 30, "accountabilityRetentionDays": 90},
                "displaySchema": {"$ref": "schemas/application-email.schema.json"},
                "outcomes": {
                    "approved": {
                        "label": "Correction authorized",
                        "settlement": "approved",
                        "reasonRequired": False,
                        "publicReason": "none",
                    },
                    "not-authorized": {
                        "label": "Correction not authorized",
                        "settlement": "rejected",
                        "reasonRequired": False,
                        "publicReason": "optional",
                    },
                },
            }
        },
        "trustedProducers": {
            "breg": {
                "profile": "producer",
                "issuer": args.issuer,
                "subject": CASEWORK_PRINCIPALS["producer"],
                "sourceNamespaces": [SOURCE],
                "reviewPolicies": ["external-review"],
                "retention": {"receiptRetentionDays": 7},
            }
        },
        "taskTemplates": {
            "book-appointment": {
                "version": "1",
                "label": "Synthetic appointment booking",
                "eligibleTeams": ["team"],
                "eligibleProfiles": ["staff"],
                "source": SOURCE,
                "reviewPolicies": ["external-review"],
                "agent": {"issuer": args.issuer, "subject": args.agent_subject},
                "client": "task-agent",
                "resource": SCHEDULING_RESOURCE,
                "scopes": ["scheduling:read", "scheduling:commit"],
                "purpose": "review",
                "authorizationMode": "deferred",
                "lifetimeSeconds": 3600,
                "subjects": {},
                "bounds": {
                    "type": "scheduling",
                    "permissions": [
                        {
                            "service": "application-review",
                            "location": "fixture-desk",
                            "actions": ["hold.create", "appointment.create"],
                        }
                    ],
                },
            }
        },
    }
    write_json(root / "casework.yaml", project)


def cmd_casework_runtime(args: argparse.Namespace) -> None:
    runtime = {
        "apiVersion": "id.registrystack.org/formats/casework/runtime/v1",
        "kind": "CaseworkRuntimeConfig",
        "identity": {"databaseId": "journey-composed-casework"},
        "package": {"root": args.package},
        "listener": {
            "bind": f"0.0.0.0:{args.port}",
            "tlsTermination": "operator-controlled-upstream",
            "networkExposure": "container-private",
        },
        "secretProviders": {"file": {"root": args.secrets}},
        "database": {
            "transport": "loopback-plaintext",
            "runtimeUrlRef": "secret:file/comp-casework-runtime-url",
            "migrationUrlRef": "secret:file/comp-casework-migration-url",
        },
        "authentication": {
            "oidc": {
                "issuers": {
                    "main": {
                        "issuer": args.issuer,
                        "audience": CASEWORK_RESOURCE,
                        "accessTokenType": "at+jwt",
                        "scopeClaim": "scope",
                        "allowedClients": [
                            "staff",
                            "supervisor",
                            "administrator",
                            "producer",
                            "task-agent",
                            "other-agent",
                            "breg-status",
                            "scheduling-status",
                        ],
                        "jwksSource": {"type": "discovery"},
                    }
                }
            }
        },
        "audit": {"path": args.audit, "hashKeyRef": "secret:file/comp-casework-audit-key", "retentionDays": 90},
        "contextProviders": {
            "applications": {
                "baseUrl": f"http://127.0.0.1:{args.breg_port}",
                "statusProfile": "reader",
                "tokenEndpoint": f"{args.issuer}/oauth2/token",
                "clientAssertionAudience": args.issuer,
                "resource": BREG_RESOURCE,
                "scopes": ["records:get"],
                "clientIdRef": "secret:file/comp-source-reader-id",
                "clientAssertionKeyRef": "secret:file/comp-source-reader-key",
                "humanSourceAuthentication": {"audience": BREG_RESOURCE},
            }
        },
        "taskAuthority": {
            "issuer": AUTHORITY,
            "exchangeAudience": args.issuer,
            "signingKeyRef": "secret:file/comp-task-authority-key",
            "statusClients": {
                "breg-status": BREG_RESOURCE,
                "scheduling-status": SCHEDULING_RESOURCE,
            },
        },
    }
    write_json(Path(args.output), runtime)


def cmd_scheduling_project(args: argparse.Namespace) -> None:
    root = Path(args.directory)
    write_json(
        root / "scheduling.yaml",
        {
            "apiVersion": "id.registrystack.org/formats/scheduling/project/v1alpha1",
            "kind": "SchedulingProject",
            "project": {"id": "journey-composed-scheduling", "version": "1"},
            "services": {"application-review": {"label": "Synthetic application review"}},
            "offerings": {
                "application-review": {
                    "service": "application-review",
                    "label": "Synthetic appointment",
                    "mode": "exact-time",
                    "location": "fixture-desk",
                    "because": "Synthetic fixture capacity.",
                    "exactTime": {
                        "durationMinutes": 30,
                        "bufferBeforeMinutes": 0,
                        "bufferAfterMinutes": 0,
                        "leadTimeMinutes": 1,
                        "horizonDays": 7,
                        "pool": "fixture-resources",
                        "startIncrementMinutes": 30,
                        "maximumRecipients": 1,
                    },
                    "cancellationCutoffMinutes": 1,
                    "duplicateActiveKey": "subject",
                }
            },
            "holidaySets": {
                "fixture-holidays": {"revision": 1, "label": "Synthetic fixture with no holidays."}
            },
            "openings": {
                "fixture-opening": {
                    "location": "fixture-desk",
                    "holidaySet": "fixture-holidays",
                    "weekdays": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
                    "startTime": "09:00",
                    "endTime": "17:00",
                    "effectiveFrom": args.day,
                    "effectiveUntil": args.day,
                    "because": "One finite synthetic supply day.",
                }
            },
            "channels": ["public", "assisted"],
            "holdPolicy": {"ttlMinutes": 5, "maximumPerCaller": 1, "because": "Synthetic fixture bound."},
            "hooks": {
                "appointment-observer": {
                    "phase": "after",
                    "trigger": "appointment.confirmed",
                    "projection": ["appointmentId", "state"],
                    "handler": {"type": "url", "destinationId": "appointment-events"},
                }
            },
        },
    )
    write_json(
        root / "records.yaml",
        {
            "apiVersion": "id.registrystack.org/formats/scheduling/records/v1alpha1",
            "kind": "SchedulingRecords",
            "locations": {"fixture-desk": {"timezone": "UTC"}},
            "pools": {"fixture-resources": {"members": {"fixture-one": {"available": True}}}},
        },
    )


def cmd_scheduling_managed_plan(args: argparse.Namespace) -> None:
    root = Path(args.directory)
    issuer = urlsplit(args.issuer)
    jwks = urlsplit(args.jwks)
    if (issuer.scheme != "http" or issuer.hostname != "127.0.0.1" or not issuer.port
        or issuer.path or issuer.query or issuer.fragment or issuer.username
        or (jwks.scheme, jwks.netloc) != (issuer.scheme, issuer.netloc)
        or not jwks.path or jwks.query or jwks.fragment):
        raise SystemExit("managed Scheduling requires the exact numeric loopback issuer and its same-origin JWKS")

    example = root / "runtime.example.yaml"
    example_source = example.read_text(encoding="utf-8")
    empty_destinations = "\ndestinations: {}\n"
    if example_source.count(empty_destinations) != 1:
        raise SystemExit("managed Scheduling needs the starter's empty runtime destinations")

    fixture = root / "fixture"
    key_name = "scheduling-status.jwk"
    with os.fdopen(os.open(args.status_key, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
            raise SystemExit("managed Scheduling needs an owner-only fixture status key")
        fixture.mkdir(mode=0o700)
        fd = os.open(fixture / key_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as destination:
            shutil.copyfileobj(source, destination)

    example.write_text(example_source.replace(empty_destinations, """
destinations:
  hooks:
    appointment-events:
      url: http://127.0.0.1:1/events
      hmacSha256KeyRef: secret:file/unused-example-hook-key
      attemptTimeoutMilliseconds: 2000
      maximumAttempts: 5
"""), encoding="utf-8")
    write_json(root / "dev-journeys.yaml", {
        "apiVersion": "id.registrystack.org/formats/rstack/journeys/v1alpha1",
        "kind": "RStackJourneys", "journeys": [],
    })
    write_json(root / "service.yaml", {
        "apiVersion": "id.registrystack.org/formats/rstack/service/v1alpha1",
        "kind": "RStackService",
        "roles": {"reader": {"actorKind": "service", "accessProfiles": {"scheduling": ["reads"]}}},
    })
    write_json(root / "dev.yaml", {
        "apiVersion": "id.registrystack.org/formats/rstack/dev/v1alpha1",
        "kind": "RStackDev",
        "issuer": args.issuer,
        "externalJwksUri": args.jwks,
        "products": {"scheduling": {"path": "."}},
        "audiences": {"scheduling": SCHEDULING_RESOURCE},
        "people": {"task-agent": {
            "subject": args.agent_subject, "client": "task-agent", "roles": ["reader"],
        }},
        "journeyFile": "dev-journeys.yaml",
        "externalScheduling": {"taskGrant": {
            "sourceIssuer": AUTHORITY,
            "assertionClient": "task-agent",
            "statusUrl": f"http://127.0.0.1:{args.casework_port}",
            "tokenEndpoint": f"{args.issuer}/oauth2/token",
            "statusClient": "scheduling-status",
            "statusKeyRef": f"secret:file/{key_name}",
            "statusResource": CASEWORK_RESOURCE,
        }},
    })


def cmd_scheduling_runtime(args: argparse.Namespace) -> None:
    runtime = {
        "apiVersion": "id.registrystack.org/formats/scheduling/runtime/v1alpha1",
        "kind": "SchedulingRuntimeConfig",
        "identity": {"databaseId": "journey-composed-scheduling"},
        "package": {"root": args.package},
        "listener": {
            "bind": f"127.0.0.1:{args.port}",
            "tlsTermination": "loopback-plaintext",
            "networkExposure": "private-address",
        },
        "metricsListener": {"bind": f"127.0.0.1:{args.metrics_port}"},
        "secretProviders": {"file": {"root": args.secrets}},
        "database": {
            "transport": "loopback-plaintext",
            "runtimeUrlRef": "secret:file/comp-sched-runtime-url",
            "migrationUrlRef": "secret:file/comp-sched-migration-url",
        },
        "authentication": {
            "oidc": {
                "readsScope": "scheduling:read",
                "issuers": {
                    "main": {
                        "issuer": args.issuer,
                        "audience": SCHEDULING_RESOURCE,
                        "accessTokenType": "at+jwt",
                        "scopeClaim": "scope",
                        "allowedClients": ["task-agent", "other-agent"],
                        "assertionIssuers": {
                            "task-agent": [AUTHORITY],
                            "other-agent": [AUTHORITY],
                        },
                        "jwksSource": {"type": "discovery"},
                    }
                },
            }
        },
        "taskGrantStatus": [
            {
                "sourceIssuer": AUTHORITY,
                "baseUrl": f"http://127.0.0.1:{args.casework_port}",
                "tokenEndpoint": f"{args.issuer}/oauth2/token",
                "clientAssertionAudience": args.issuer,
                "clientId": "scheduling-status",
                "privateKeyRef": "secret:file/comp-sched-status-key",
                "statusResource": CASEWORK_RESOURCE,
            }
        ],
        "audit": {
            "destination": "file",
            "path": args.audit,
            "hashKeyRef": "secret:file/comp-sched-audit-key", "retentionDays": 90},
        "destinations": {
            "hooks": {
                "appointment-events": {
                    "url": f"http://127.0.0.1:{args.hook_port}/scheduling-events",
                    "hmacSha256KeyRef": "secret:file/comp-sched-hook-hmac",
                    "attemptTimeoutMilliseconds": 5000,
                    "maximumAttempts": 4,
                }
            }
        },
        "retention": {
            "receiptRetentionDays": 7,
            "claimOwnerRetentionDays": 7,
            "hookPayloadRetentionDays": 7,
        },
    }
    write_json(Path(args.output), runtime)


def cmd_task_connection(args: argparse.Namespace) -> None:
    document = {
        "apiVersion": "id.registrystack.org/formats/platform/task-connection/v1alpha1",
        "kind": "PlatformTaskConnection",
        "caseworkUrl": f"http://127.0.0.1:{args.casework_port}",
        "tokenEndpoint": f"{args.issuer}/oauth2/token",
        "clientAssertionAudience": args.issuer,
        "bootstrapResource": CASEWORK_RESOURCE,
        "secretProviders": {"file": {"root": args.secrets}},
        "clients": {
            "task-agent": {
                "assertionKeyRef": "secret:file/comp-task-agent-key",
                "resource": SCHEDULING_RESOURCE,
                "scopes": ["scheduling:read", "scheduling:commit"],
            },
            "other-agent": {
                "assertionKeyRef": "secret:file/comp-other-agent-key",
                "resource": SCHEDULING_RESOURCE,
                "scopes": ["scheduling:read", "scheduling:commit"],
            },
        },
    }
    write_json(Path(args.output), document, mode=0o600)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("issuer-registration")
    p.add_argument("output")
    p.add_argument("--casework-port", type=int, required=True)
    p.set_defaults(func=cmd_issuer_registration)

    p = sub.add_parser("breg-project")
    p.add_argument("directory")
    p.add_argument("--seed-subject", required=True)
    p.add_argument("--policy-binding")
    p.set_defaults(func=cmd_breg_project)

    p = sub.add_parser("breg-runtime")
    p.add_argument("output")
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--secrets", required=True)
    p.add_argument("--package", required=True)
    p.add_argument("--audit", required=True)
    p.add_argument("--issuer", required=True)
    p.add_argument("--casework-port", type=int, required=True)
    p.add_argument("--with-review", action="store_true")
    p.set_defaults(func=cmd_breg_runtime)

    p = sub.add_parser("casework-project")
    p.add_argument("directory")
    p.add_argument("--schema-dir", required=True)
    p.add_argument("--issuer", required=True)
    p.add_argument("--agent-subject", required=True)
    p.set_defaults(func=cmd_casework_project)

    p = sub.add_parser("casework-runtime")
    p.add_argument("output")
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--secrets", required=True)
    p.add_argument("--package", required=True)
    p.add_argument("--audit", required=True)
    p.add_argument("--issuer", required=True)
    p.add_argument("--breg-port", type=int, required=True)
    p.set_defaults(func=cmd_casework_runtime)

    p = sub.add_parser("scheduling-project")
    p.add_argument("directory")
    p.add_argument("--day", required=True)
    p.set_defaults(func=cmd_scheduling_project)

    p = sub.add_parser("scheduling-managed-plan")
    p.add_argument("directory")
    p.add_argument("--issuer", required=True)
    p.add_argument("--jwks", required=True)
    p.add_argument("--casework-port", type=int, required=True)
    p.add_argument("--agent-subject", required=True)
    p.add_argument("--status-key", required=True)
    p.set_defaults(func=cmd_scheduling_managed_plan)

    p = sub.add_parser("scheduling-runtime")
    p.add_argument("output")
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--metrics-port", type=int, required=True)
    p.add_argument("--secrets", required=True)
    p.add_argument("--package", required=True)
    p.add_argument("--audit", required=True)
    p.add_argument("--issuer", required=True)
    p.add_argument("--casework-port", type=int, required=True)
    p.add_argument("--hook-port", type=int, required=True)
    p.set_defaults(func=cmd_scheduling_runtime)

    p = sub.add_parser("task-connection")
    p.add_argument("output")
    p.add_argument("--casework-port", type=int, required=True)
    p.add_argument("--issuer", required=True)
    p.add_argument("--secrets", required=True)
    p.set_defaults(func=cmd_task_connection)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

// SPDX-License-Identifier: Apache-2.0
//! Genuine end-to-end authoring harness for a reviewed BReg disposition
//! workflow: BReg read (`breg.read-record/v1`) -> Casework approval decision
//! (`ask-for-decision`) -> guarded BReg immediate write (`breg.invoke-action/v1`
//! with `ifUnchanged`).
//!
//! Reuses shared `NativeCasework`, `NativeCoordinator`, `CaseworkProxy`, and
//! `LostResponse` helpers; starts from an empty Coordinator project containing
//! only installed reusable capabilities (wired to the event contract from
//! `bregctl generate schemas`, real `bregctl generate
//! actions` output and real `caseworkctl check` policy identity), authors,
//! reopens, checks, tests, and packages that exact project for live execution.
//! Each run starts from the event that BReg itself signs and delivers.

pub mod breg_fixture;

use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
};

use registry_casework_client::PolicyBinding;
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};

use crate::office_answer::{
    casework::{CaseworkOfficeProfile, NativeCasework},
    coordinator::CoordinatorSpec,
    coordinatorctl_command, EphemeralRoot, LocalDistrictIssuer, CASEWORK_AUDIENCE,
    CASEWORK_PRODUCER_CLIENT, CASEWORK_PRODUCER_SUBJECT, DISTRICT_ISSUER,
};

use self::breg_fixture::{
    RegisterEvent, ReviewTuple, BREG_APPROVER_PROFILE, BREG_APPROVER_SCOPE, BREG_AUDIENCE,
    BREG_EVENT_SOURCE, COPY_APPROVAL_ACTION_ID, COPY_REQUEST_COLLECTION, COPY_REQUEST_EVENT_ID,
    COPY_REQUEST_RECORD_TYPE,
};

pub const COPIES_SOURCE_NAMESPACE: &str = "copies";

pub const CENTRAL_OFFICE_QUEUE: &str = "central";
const CENTRAL_OFFICE_TEAM: &str = "central-records-officers";
const CENTRAL_STAFF_SUBJECT: &str = "officer-records-central-1";
const CENTRAL_POLICY_ID: &str = "central-copy-decision";
const CENTRAL_POLICY_VERSION: &str = "1";

const EXAMPLE_RECORD_ID: &str = "00000000-0000-4000-8000-000000000021";
const EXAMPLE_DOCUMENT_ID: &str = "00000000-0000-4000-8000-000000000101";
const EXAMPLE_VERSION_ID: &str = "00000000-0000-4000-8000-000000000201";
const EXAMPLE_COPY_DIGEST: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const EXAMPLE_GRANTEE_SUBJECT: &str = "citizen-recipient-42";
const EXAMPLE_GRANTEE_KIND: &str = "human";

const EXPECTED_UNAPPROVED_REFUSAL_CODE: &str = "coordinator.procedure.draft";

const CENTRAL_OFFICE_PROFILE: CaseworkOfficeProfile = CaseworkOfficeProfile {
    queue: CENTRAL_OFFICE_QUEUE,
    team: CENTRAL_OFFICE_TEAM,
    staff_subject: CENTRAL_STAFF_SUBJECT,
    policy_id: CENTRAL_POLICY_ID,
    policy_version: CENTRAL_POLICY_VERSION,
};

fn casework_project_yaml(issuer: &str) -> String {
    format!(
        r#"apiVersion: id.registrystack.org/formats/casework/project/v1
kind: CaseworkProject
project:
  id: copy-decisions
  version: "1"
accessProfiles:
  staff:
    principalClaim: sub
    requiredScopes: [casework:staff]
    actsAs: staff
  supervisor:
    principalClaim: sub
    requiredScopes: [casework:supervisor]
    actsAs: supervisor
  administrator:
    principalClaim: sub
    requiredScopes: [casework:admin]
    actsAs: administrator
  requester:
    principalClaim: sub
    requiredScopes: [casework:request]
    actsAs: requester
queues:
  {CENTRAL_OFFICE_QUEUE}:
    label: Central records office
reviewPolicies:
  {CENTRAL_POLICY_ID}:
    version: "{CENTRAL_POLICY_VERSION}"
    purpose: approval
    context:
      mode: submitted
    stages:
      - id: decide
        queue: {CENTRAL_OFFICE_QUEUE}
        decidingProfiles: [staff]
        excludeInitiator: false
        requiredApprovals: 1
    retention:
      terminalRetentionDays: 90
      accountabilityRetentionDays: 365
    displaySchema:
      type: object
      additionalProperties: false
      required: [proposedCopy, documentId, versionId, contentDigest, granteeSubject, granteeKind]
      properties:
        proposedCopy: {{type: string, minLength: 1, maxLength: 256}}
        documentId: {{type: string, minLength: 1, maxLength: 64}}
        versionId: {{type: string, minLength: 1, maxLength: 64}}
        contentDigest: {{type: string, pattern: "^sha256:[0-9a-f]{{64}}$"}}
        granteeSubject: {{type: string, minLength: 1, maxLength: 256}}
        granteeKind: {{type: string, minLength: 1, maxLength: 32}}
    outcomes:
      approve:
        label: Approve proposed copy
        settlement: approved
        reasonRequired: false
        publicReason: none
      refuse:
        label: Refuse proposed copy
        settlement: rejected
        reasonRequired: true
        publicReason: optional
      amend:
        label: Request corrections
        settlement: changes-requested
        reasonRequired: true
        publicReason: optional
trustedProducers:
  coordinator:
    profile: requester
    issuer: {issuer}
    subject: {CASEWORK_PRODUCER_SUBJECT}
    sourceNamespaces: [{COPIES_SOURCE_NAMESPACE}]
    reviewPolicies: [{CENTRAL_POLICY_ID}]
    retention:
      receiptRetentionDays: 30
"#
    )
}

/// Start the shared `NativeCasework` executable with the reviewed-disposition
/// policy, extracting its real policy identity directly from `caseworkctl check`.
pub async fn start_casework(issuer: &LocalDistrictIssuer) -> NativeCasework {
    let yaml = casework_project_yaml(issuer.issuer());
    NativeCasework::start_custom(issuer, yaml.as_bytes(), &[CENTRAL_OFFICE_PROFILE]).await
}

pub async fn start_district_issuer() -> LocalDistrictIssuer {
    LocalDistrictIssuer::start_for_issuer(DISTRICT_ISSUER).await
}

fn run_coordinatorctl_json(args: &[&OsStr]) -> (bool, Value) {
    let output = coordinatorctl_command()
        .args(["--format", "json"])
        .args(args)
        .output()
        .expect("execute coordinatorctl");
    let report = serde_json::from_slice::<Value>(&output.stdout)
        .unwrap_or_else(|_| json!({ "status": "non-json-output", "diagnostics": [] }));
    (output.status.success(), report)
}

/// Bounded diagnostic summary containing only status and diagnostic codes
/// (never raw values, paths, keys, or stderr dumps).
fn ctl_failure_summary(report: &Value) -> String {
    let status = report["status"].as_str().unwrap_or("<unknown>");
    let codes: Vec<&str> = report["diagnostics"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|diag| diag["code"].as_str())
        .collect();
    format!("status={status} codes={codes:?}")
}

/// The refusal names the disposition that lacks the approval.
fn assert_unapproved_disposition_refusal(label: &str, step: &str, ok: bool, report: &Value) {
    assert!(
        !ok,
        "{label}: coordinatorctl author --plan unexpectedly succeeded"
    );
    assert_eq!(
        report["ok"],
        json!(false),
        "{label}: expected ok=false ({})",
        ctl_failure_summary(report)
    );
    assert_eq!(
        report["status"],
        json!("domain-refusal"),
        "{label}: expected domain-refusal ({})",
        ctl_failure_summary(report)
    );
    let diagnostics = report["diagnostics"]
        .as_array()
        .expect("refusal report must carry diagnostics array");
    assert_eq!(
        diagnostics.len(),
        1,
        "{label}: expected exactly 1 diagnostic ({})",
        ctl_failure_summary(report)
    );
    assert_eq!(
        diagnostics[0]["code"].as_str(),
        Some(EXPECTED_UNAPPROVED_REFUSAL_CODE),
        "{label}: unexpected diagnostic code ({})",
        ctl_failure_summary(report)
    );
    assert_eq!(
        diagnostics[0]["severity"].as_str(),
        Some("error"),
        "{label}: unexpected diagnostic severity"
    );
    assert_eq!(
        diagnostics[0]["message"].as_str(),
        Some(
            r#""Record approved disposition" needs the result "Copy approved" of the activity "Decide on the proposed copy request" on the record read at "Read the proposed copy request"."#
        ),
        "{label}: unexpected diagnostic message for {}",
        EXPECTED_UNAPPROVED_REFUSAL_CODE
    );
    // The titles stand for these identifiers.
    let related = diagnostics[0]["related"].as_array().unwrap();
    let related: Vec<_> = related.iter().map(|place| &place["message"]).collect();
    assert_eq!(
        related,
        [step, "approved", "copies.decision", "work-1"],
        "{label}"
    );
}

fn service_document(policy: &PolicyBinding, event: &RegisterEvent) -> Value {
    let reference = json!({"title": "Copy request reference", "type": "string", "format": "uuid"});
    let digest_schema =
        json!({"title": "Content digest", "type": "string", "pattern": "^sha256:[0-9a-f]{64}$"});
    let line =
        |title: &str| json!({"title": title, "type": "string", "minLength": 1, "maxLength": 256});
    json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/service/v1",
        "kind": "CoordinatorService",
        "contracts": {
            "copies": {
                "type": "breg",
                "member": "actions.contract.json"
            },
            "submission": {
                "type": "breg",
                "member": "submitted.schema.json"
            }
        },
        "types": {
            "copy-request-reference": {
                "title": "Copy request reference",
                "type": "object",
                "additionalProperties": false,
                "required": ["requestId"],
                "properties": { "requestId": reference }
            },
            "copy-request": {
                "title": "Proposed copy request",
                "type": "object",
                "additionalProperties": false,
                "required": [
                    "requestId",
                    "version",
                    "reviewFingerprint",
                    "proposedCopy",
                    "documentId",
                    "versionId",
                    "contentDigest",
                    "granteeSubject",
                    "granteeKind",
                    "internalNote"
                ],
                "properties": {
                    "requestId": reference,
                    "version": {"title": "Revision", "type": "string", "pattern": "^[1-9][0-9]*$"},
                    "reviewFingerprint": digest_schema,
                    "proposedCopy": line("Proposed copy"),
                    "documentId": {"title": "Document identifier", "type": "string", "minLength": 1, "maxLength": 64},
                    "versionId": {"title": "Document version identifier", "type": "string", "minLength": 1, "maxLength": 64},
                    "contentDigest": digest_schema,
                    "granteeSubject": line("Recipient subject"),
                    "granteeKind": {"title": "Recipient kind", "type": "string", "minLength": 1, "maxLength": 32},
                    "internalNote": line("Internal note")
                }
            }
        },
        "starts": {
            "submitted": {
                "label": "Copy request submitted",
                "source": COPIES_SOURCE_NAMESPACE,
                "eventType": COPY_REQUEST_EVENT_ID,
                "dataSchema": event.data_schema,
                "event": {
                    "type": "object",
                    "required": ["data"],
                    "properties": {
                        "data": {
                            "type": "object",
                            "required": ["recordId"],
                            "properties": { "recordId": reference }
                        }
                    }
                },
                "input": {
                    "type": "fields",
                    "fields": {
                        "requestId": { "type": "input", "path": "/data/recordId" }
                    }
                },
                "produces": "copy-request-reference"
            }
        },
        "operations": {
            "read-copy-request": {
                "uses": "breg.read-record/v1",
                "connection": "copies"
            },
            "decide-copy-request": {
                "uses": "casework.submit-review-request/v1",
                "connection": "review"
            },
            "record-copy-approval": {
                "uses": "breg.invoke-action/v1",
                "connection": "copies",
                "action": {
                    "contract": "copies",
                    "id": COPY_APPROVAL_ACTION_ID
                }
            }
        },
        "offers": {
            "read-request": {
                "label": "Read the proposed copy request",
                "kind": "action",
                "operation": "read-copy-request",
                "inputs": { "reference": "copy-request-reference" },
                "record": {
                    "collection": COPY_REQUEST_COLLECTION,
                    "recordType": COPY_REQUEST_RECORD_TYPE,
                    "idFrom": { "slot": "reference", "field": "requestId" },
                    "facts": {
                        "requestId": "/data/recordId",
                        "version": "/data/revisionId",
                        "reviewFingerprint": "/data/domainData/fingerprint",
                        "proposedCopy": "/data/domainData/proposedCopy",
                        "documentId": "/data/domainData/documentId",
                        "versionId": "/data/domainData/versionId",
                        "contentDigest": "/data/domainData/contentDigest",
                        "granteeSubject": "/data/domainData/granteeSubject",
                        "granteeKind": "/data/domainData/granteeKind",
                        "internalNote": "/data/domainData/internalNote"
                    },
                    "produces": "copy-request"
                }
            },
            "decision": {
                "label": "Decide on the proposed copy request",
                "kind": "ask-for-decision",
                "operation": "decide-copy-request",
                "inputs": { "request": "copy-request" },
                "review": {
                    "text": "Decide whether to approve this proposed copy version for the named recipient.",
                    "show": {
                        "proposedCopy": { "slot": "request", "field": "proposedCopy" },
                        "documentId": { "slot": "request", "field": "documentId" },
                        "versionId": { "slot": "request", "field": "versionId" },
                        "contentDigest": { "slot": "request", "field": "contentDigest" },
                        "granteeSubject": { "slot": "request", "field": "granteeSubject" },
                        "granteeKind": { "slot": "request", "field": "granteeKind" }
                    },
                    "reference": { "slot": "request", "field": "requestId" },
                    "subject": {
                        "source": COPIES_SOURCE_NAMESPACE,
                        "type": COPY_REQUEST_RECORD_TYPE,
                        "idFrom": { "slot": "request", "field": "requestId" },
                        "versionFrom": { "slot": "request", "field": "version" },
                        "digestFrom": { "slot": "request", "field": "reviewFingerprint" }
                    },
                    "decisions": {
                        "approved": { "label": "Copy approved" },
                        "rejected": { "label": "Copy refused" },
                        "changes-requested": { "label": "Corrections requested" }
                    },
                    "offices": {
                        (CENTRAL_OFFICE_QUEUE): {
                            "policy": {
                                "id": policy.id,
                                "version": policy.version,
                                "digest": policy.digest
                            }
                        }
                    }
                }
            },
            "record-approval": {
                "label": "Record approved disposition",
                "kind": "action",
                "operation": "record-copy-approval",
                "inputs": { "request": "copy-request" },
                "disposition": {
                    "record": "request",
                    "idField": "requestId",
                    "decision": "decision",
                    "onDecision": "approved"
                }
            }
        }
    })
}

fn write_installed_pack(
    dir: &Path,
    service: &Value,
    action_contracts_bytes: &[u8],
    event: &RegisterEvent,
) {
    let pack_dir = dir.join("packs/copies");
    fs::create_dir_all(&pack_dir).expect("create packs/copies directory");
    let service_bytes = serde_json::to_vec_pretty(service).expect("serialize service.yaml");
    let pack = json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/pack/v1",
        "kind": "CoordinatorPack",
        "releaseKind": "service",
        "publisher": "records",
        "id": "copies",
        "version": "1.0.0",
        "entry": "service.yaml",
        "members": {
            "service.yaml": sha256_uri(&service_bytes),
            "actions.contract.json": sha256_uri(action_contracts_bytes),
            "submitted.schema.json": sha256_uri(&event.schema_bytes)
        }
    });
    let pack_bytes = serde_json::to_vec_pretty(&pack).expect("serialize pack.yaml");
    let deps = json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/dependencies/v1",
        "kind": "CoordinatorDependencies",
        "releases": {
            "copies": {
                "publisher": "records",
                "id": "copies",
                "version": "1.0.0",
                "digest": sha256_uri(&pack_bytes)
            }
        },
        "workLists": {
            (CENTRAL_OFFICE_QUEUE): { "label": "Central records office" },
            "intake": { "label": "Records intake desk" }
        }
    });
    fs::write(pack_dir.join("service.yaml"), &service_bytes).expect("write service.yaml");
    fs::write(
        pack_dir.join("actions.contract.json"),
        action_contracts_bytes,
    )
    .expect("write actions.contract.json");
    fs::write(pack_dir.join("submitted.schema.json"), &event.schema_bytes)
        .expect("write submitted.schema.json");
    fs::write(pack_dir.join("pack.yaml"), &pack_bytes).expect("write pack.yaml");
    fs::write(
        dir.join("dependencies.yaml"),
        serde_json::to_vec_pretty(&deps).expect("serialize dependencies.yaml"),
    )
    .expect("write dependencies.yaml");
}

fn ending(id: &str, from: &str, exit: &str, label: &str) -> Value {
    let meaning = match exit {
        "next" => "granted",
        "rejected" => "refused",
        "changes-requested" => "other",
        _ => "closed-without-decision",
    };
    json!({
        "meaning": meaning,
        "id": id,
        "from": from,
        "exit": exit,
        "label": label,
        "followUp": { "office": "intake", "work": "Follow up the copy request." }
    })
}

fn authored_choices() -> Value {
    json!({
        "start": "copies.submitted",
        "limitSeconds": 2_592_000,
        "deadlineFollowUp": {
            "office": "intake",
            "work": "Review the unfinished copy request."
        },
        "placements": [
            { "id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next" },
            {
                "id": "work-2",
                "offer": "copies.decision",
                "from": "work-1",
                "exit": "next",
                "office": CENTRAL_OFFICE_QUEUE,
                "waitSeconds": 1_209_600
            },
            { "id": "work-3", "offer": "copies.record-approval", "from": "work-2", "exit": "approved" }
        ],
        "endings": [
            ending("end-1", "work-3", "next", "Approval recorded"),
            ending("end-2", "work-2", "rejected", "Copy refused"),
            ending("end-3", "work-2", "changes-requested", "Corrections requested"),
            ending("end-4", "work-2", "cancelled", "Request cancelled"),
            ending("end-5", "work-2", "superseded", "Newer version submitted"),
            ending("end-6", "work-2", "pending-at-limit", "No decision in time")
        ]
    })
}

fn authored_examples() -> Vec<Value> {
    let example_tuple = ReviewTuple {
        proposed_copy: "Certified extract v1",
        document_id: EXAMPLE_DOCUMENT_ID,
        version_id: EXAMPLE_VERSION_ID,
        content_digest: EXAMPLE_COPY_DIGEST,
        grantee_subject: EXAMPLE_GRANTEE_SUBJECT,
        grantee_kind: EXAMPLE_GRANTEE_KIND,
    };
    let example_fingerprint = breg_fixture::review_content_digest(&example_tuple);
    let make = |id: &str, decision: &str, end: &str| {
        let mut reads = vec![
            json!({
                "id": "work-1",
                "query": { "recordId": EXAMPLE_RECORD_ID },
                "result": "next",
                "output": {
                    "requestId": EXAMPLE_RECORD_ID,
                    "version": "1",
                    "reviewFingerprint": example_fingerprint,
                    "proposedCopy": example_tuple.proposed_copy,
                    "documentId": example_tuple.document_id,
                    "versionId": example_tuple.version_id,
                    "contentDigest": example_tuple.content_digest,
                    "granteeSubject": example_tuple.grantee_subject,
                    "granteeKind": example_tuple.grantee_kind,
                    "internalNote": "do-not-disclose"
                }
            }),
            json!({
                "id": "work-2",
                "query": {
                    "proposedCopy": example_tuple.proposed_copy,
                    "documentId": example_tuple.document_id,
                    "versionId": example_tuple.version_id,
                    "contentDigest": example_tuple.content_digest,
                    "granteeSubject": example_tuple.grantee_subject,
                    "granteeKind": example_tuple.grantee_kind
                },
                "result": decision
            }),
        ];
        if decision == "approved" {
            reads.push(json!({
                "id": "work-3",
                "query": {
                    "requestId": EXAMPLE_RECORD_ID
                },
                "result": "next"
            }));
        }
        json!({
            "id": id,
            "start": { "requestId": EXAMPLE_RECORD_ID },
            "events": { "copies.submitted": { "/data/recordId": EXAMPLE_RECORD_ID } },
            "reads": reads,
            "ending": end,
            "office": "intake"
        })
    };
    vec![
        make("approved", "approved", "end-1"),
        make("rejected", "rejected", "end-2"),
        make("changes", "changes-requested", "end-3"),
        make("cancelled", "cancelled", "end-4"),
        make("superseded", "superseded", "end-5"),
        make("undecided", "pending-at-limit", "end-6"),
    ]
}

fn write_file_map(dest: &Path, files: &Value, stage: &str) {
    for (name, body) in files
        .as_object()
        .unwrap_or_else(|| panic!("{stage} must emit files map"))
    {
        let target = dest.join(name);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).expect("create authored file parent directory");
        }
        fs::write(target, body.as_str().expect("emitted authored file text"))
            .expect("write emitted authored file");
    }
}

/// Complete authoring artifact trail built from an empty project containing
/// only installed reusable capabilities (real `bregctl` action contracts +
/// real `caseworkctl` policy binding), producing the exact packaged bundle
/// run by `NativeCoordinator::start_packaged`.
pub struct AuthoredDispositionProject {
    pub project_dir: PathBuf,
    pub package_dir: PathBuf,
    pub package_digest: String,
    pub workflow_id: String,
    pub receipt_proves: String,
    pub explain_mentions_action: bool,
    files: Value,
    _root: EphemeralRoot,
}

impl AuthoredDispositionProject {
    pub fn author_from_empty_project(
        policy: &PolicyBinding,
        action_contracts_bytes: &[u8],
        event: &RegisterEvent,
    ) -> Self {
        let root = EphemeralRoot::new("reviewed-disposition-authored-");
        let install_dir = root.path().join("empty-project");
        fs::create_dir_all(&install_dir).expect("create empty Coordinator project directory");

        let service = service_document(policy, event);
        write_installed_pack(&install_dir, &service, action_contracts_bytes, event);

        assert!(!install_dir.join("workflow.yaml").exists());
        assert!(!install_dir.join("procedure.bpmn").exists());
        assert!(!install_dir.join("fixtures").exists());

        // 1. Discover installed capabilities via `coordinatorctl author --draft`.
        let (draft_ok, offered) = run_coordinatorctl_json(&[
            OsStr::new("author"),
            OsStr::new("--draft"),
            install_dir.as_os_str(),
        ]);
        assert!(
            draft_ok,
            "coordinatorctl author --draft failed ({})",
            ctl_failure_summary(&offered)
        );
        let disp_activity = offered["activities"]
            .as_array()
            .and_then(|items| items.iter().find(|a| a["id"] == "copies.record-approval"))
            .expect("author --draft must expose copies.record-approval");
        let action_revision = disp_activity["disposition"]["actionRevision"]
            .as_str()
            .expect("disposition exposes bregctl actionRevision");
        let receipt_proves = disp_activity["disposition"]["receiptProves"]
            .as_str()
            .expect("disposition exposes receiptProves")
            .to_owned();
        assert_eq!(receipt_proves, "disposition-only");
        assert_eq!(
            disp_activity["disposition"]["action"].as_str(),
            Some(COPY_APPROVAL_ACTION_ID)
        );
        assert_eq!(
            disp_activity["disposition"]["recordType"].as_str(),
            Some(COPY_REQUEST_RECORD_TYPE)
        );

        let exported: Value = serde_json::from_slice(action_contracts_bytes)
            .expect("parse real bregctl action-contracts.json");
        let exported_action = exported["actions"]
            .as_array()
            .and_then(|items| items.iter().find(|a| a["id"] == COPY_APPROVAL_ACTION_ID))
            .expect("real bregctl export carries record-copy-approval");
        assert!(
            exported_action["revision"].as_str() == Some(action_revision),
            "authored disposition actionRevision must match real bregctl export"
        );

        // 2. Test-first expected refusals: prove the exact domain refusal both
        //    when placing disposition directly after read and when placing it
        //    on the decision's rejected exit.
        let unapproved_direct = json!({
            "start": "copies.submitted",
            "limitSeconds": 2_592_000,
            "deadlineFollowUp": {
                "office": "intake",
                "work": "Review the unfinished copy request."
            },
            "placements": [
                { "id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next" },
                { "id": "work-2", "offer": "copies.record-approval", "from": "work-1", "exit": "next" }
            ],
            "endings": [
                ending("end-1", "work-2", "next", "Approval recorded")
            ]
        });
        fs::write(
            install_dir.join("choices.json"),
            serde_json::to_vec_pretty(&unapproved_direct)
                .expect("serialize direct refusal choices"),
        )
        .expect("write direct refusal choices.json");
        let (direct_ok, direct_refusal) = run_coordinatorctl_json(&[
            OsStr::new("author"),
            OsStr::new("--plan"),
            install_dir.as_os_str(),
        ]);
        assert_unapproved_disposition_refusal(
            "direct-after-read",
            "work-2",
            direct_ok,
            &direct_refusal,
        );

        let mut on_rejected = authored_choices();
        on_rejected["placements"][2]["exit"] = json!("rejected");
        on_rejected["endings"][1]["exit"] = json!("approved");
        fs::write(
            install_dir.join("choices.json"),
            serde_json::to_vec_pretty(&on_rejected).expect("serialize rejected-exit choices"),
        )
        .expect("write rejected-exit choices.json");
        let (rejected_ok, rejected_refusal) = run_coordinatorctl_json(&[
            OsStr::new("author"),
            OsStr::new("--plan"),
            install_dir.as_os_str(),
        ]);
        assert_unapproved_disposition_refusal(
            "disposition-on-rejected-exit",
            "work-3",
            rejected_ok,
            &rejected_refusal,
        );

        // 3. Plan the genuine read -> approval decision -> guarded disposition workflow.
        fs::write(
            install_dir.join("choices.json"),
            serde_json::to_vec_pretty(&authored_choices()).expect("serialize authored choices"),
        )
        .expect("write authored choices.json");
        let (plan_ok, planned) = run_coordinatorctl_json(&[
            OsStr::new("author"),
            OsStr::new("--plan"),
            install_dir.as_os_str(),
        ]);
        assert!(
            plan_ok,
            "coordinatorctl author --plan failed ({})",
            ctl_failure_summary(&planned)
        );
        assert!(
            planned.get("rehearsalBlocker").is_none(),
            "planned disposition must have no rehearsalBlocker"
        );

        let saved_draft = install_dir.join("draft");
        fs::create_dir_all(&saved_draft).expect("create draft directory");
        write_file_map(&saved_draft, &planned["files"], "author --plan");

        let (reopen_draft_ok, reopened_draft) = run_coordinatorctl_json(&[
            OsStr::new("author"),
            OsStr::new("--draft"),
            install_dir.as_os_str(),
        ]);
        assert!(
            reopen_draft_ok,
            "reopening saved draft failed ({})",
            ctl_failure_summary(&reopened_draft)
        );
        assert!(
            reopened_draft["files"] == planned["files"],
            "reopened draft files must match planned files"
        );
        assert!(
            reopened_draft["choices"] == planned["choices"],
            "reopened draft choices must match planned choices"
        );

        // 4. Rehearse every branch through `coordinatorctl author --example`.
        let examples = authored_examples();
        for example in &examples {
            let example_id = example["id"].as_str().unwrap_or("<unnamed>");
            fs::write(
                install_dir.join("example.json"),
                serde_json::to_vec_pretty(example).expect("serialize example.json"),
            )
            .expect("write example.json");
            let (try_ok, tried) = run_coordinatorctl_json(&[
                OsStr::new("author"),
                OsStr::new("--example"),
                install_dir.as_os_str(),
            ]);
            assert!(
                try_ok,
                "coordinatorctl author --example failed on {example_id} ({})",
                ctl_failure_summary(&tried)
            );
            assert_eq!(
                tried["case"]["outcome"], example["ending"],
                "unexpected rehearsal outcome for {example_id}"
            );
        }

        // 5. Promote via `coordinatorctl author --promote --deny-warnings`.
        fs::write(
            install_dir.join("examples.json"),
            serde_json::to_vec_pretty(&json!({
                "project": {
                    "id": "copy-approval-disposition",
                    "label": "Approve and record copy disposition"
                },
                "examples": examples
            }))
            .expect("serialize examples.json"),
        )
        .expect("write examples.json");
        let (promote_ok, promoted) = run_coordinatorctl_json(&[
            OsStr::new("author"),
            OsStr::new("--promote"),
            OsStr::new("--deny-warnings"),
            install_dir.as_os_str(),
        ]);
        assert!(
            promote_ok,
            "coordinatorctl author --promote failed ({})",
            ctl_failure_summary(&promoted)
        );

        // 6. Write promoted files into standalone checked directory (no manual edits).
        let project_dir = root.path().join("checked");
        fs::create_dir_all(&project_dir).expect("create checked project directory");
        write_file_map(&project_dir, &promoted["files"], "author --promote");

        // 7. Reopen promoted project alongside the installed pack and verify parity.
        let reopen_dir = root.path().join("reopened");
        fs::create_dir_all(&reopen_dir).expect("create reopen directory");
        write_installed_pack(&reopen_dir, &service, action_contracts_bytes, event);
        write_file_map(&reopen_dir, &promoted["files"], "reopen promoted files");
        let (reopen_ok, reopened_checked) = run_coordinatorctl_json(&[
            OsStr::new("author"),
            OsStr::new("--draft"),
            reopen_dir.as_os_str(),
        ]);
        assert!(
            reopen_ok,
            "reopening promoted project failed ({})",
            ctl_failure_summary(&reopened_checked)
        );
        assert!(
            reopened_checked["files"]["procedure.bpmn"] == planned["files"]["procedure.bpmn"],
            "reopened promoted project must preserve procedure.bpmn identically"
        );

        // 8. Check, test, and package the exact standalone project once; this
        //    exact package directory and digest are what Coordinator runs live.
        let (check_ok, explain_report) = run_coordinatorctl_json(&[
            OsStr::new("check"),
            OsStr::new("--deny-warnings"),
            OsStr::new("--explain"),
            project_dir.as_os_str(),
        ]);
        assert!(
            check_ok,
            "coordinatorctl check --deny-warnings --explain failed ({})",
            ctl_failure_summary(&explain_report)
        );
        let explain_mentions_action = explain_report.to_string().contains(COPY_APPROVAL_ACTION_ID);

        let (test_ok, test_report) =
            run_coordinatorctl_json(&[OsStr::new("test"), project_dir.as_os_str()]);
        assert!(
            test_ok,
            "coordinatorctl test failed ({})",
            ctl_failure_summary(&test_report)
        );
        assert_eq!(
            test_report["fixtures"].as_array().map(Vec::len),
            Some(6),
            "expected 6 promoted fixtures"
        );

        let package_dir = root.path().join("packaged");
        let (pkg_ok, pkg_report) = run_coordinatorctl_json(&[
            OsStr::new("package"),
            project_dir.as_os_str(),
            OsStr::new("--output"),
            package_dir.as_os_str(),
        ]);
        assert!(
            pkg_ok,
            "coordinatorctl package failed ({})",
            ctl_failure_summary(&pkg_report)
        );
        let package_digest = pkg_report["packageDigest"]
            .as_str()
            .filter(|digest| digest.starts_with("sha256:"))
            .expect("coordinatorctl package must report a sha256 packageDigest")
            .to_owned();

        Self {
            project_dir,
            package_dir,
            package_digest,
            workflow_id: "copy-approval-disposition".to_owned(),
            receipt_proves,
            explain_mentions_action,
            files: promoted["files"].clone(),
            _root: root,
        }
    }

    /// The same procedure, which takes the request back after `seconds` and
    /// still uses an answer that came first. The planner does not draw this,
    /// so the step is added to the promoted files.
    pub fn withdrawing_after(self, seconds: u32) -> Self {
        self.redrawn(
            "withdrawing",
            |project| {
                project["operations"]["withdraw-copy-request"] =
                    json!({"uses": "casework.cancel-review-request/v1", "connection": "review"});
                project["workflow"]["bindings"]["withdraw-work-2"] = json!({
                    "type": "call",
                    "operation": "withdraw-copy-request",
                    "input": {"type": "fields", "fields": {
                        "request": {"type": "step", "step": "work-2"},
                        "reason": {"type": "literal", "value": "No decision in time."}
                    }},
                    "resultOf": "wait-work-2"
                });
            },
            &[
                (
                    "<timeDuration>P14D</timeDuration>",
                    &format!("<timeDuration>PT{seconds}S</timeDuration>"),
                ),
                (
                    r#"sourceRef="limit-work-2" targetRef="end-6"/>"#,
                    r#"sourceRef="limit-work-2" targetRef="withdraw-work-2"/>
    <serviceTask id="withdraw-work-2" name="Take the request back"/>
    <sequenceFlow id="withdrawn-work-2" sourceRef="withdraw-work-2" targetRef="end-6"/>"#,
                ),
            ],
        )
    }

    /// The same procedure, which also waits for the correction that the office
    /// requests, and then asks the office about the new version.
    pub fn accepting_corrections(self) -> Self {
        self.redrawn(
            "correcting",
            |project| {
                project["workflow"]["bindings"]["revision-work-2"] = json!({
                    "type": "wait-for-revision",
                    "read": "work-1",
                    "request": "work-2",
                    "statusField": "disposition",
                    "submittedAtField": "submittedAt"
                });
            },
            &[
                (
                    "<definitions ",
                    r#"<definitions xmlns:rs="https://id.registrystack.org/formats/coordinator/procedure/v1" "#,
                ),
                (
                    r#"<message id="work-2.result"/>"#,
                    r#"<message id="work-2.result"/>
  <message id="work-1.revision"/>"#,
                ),
                (
                    r#"<sequenceFlow id="to-end-3" sourceRef="result-work-2" targetRef="end-3" name="changes-requested"><conditionExpression>changes-requested</conditionExpression></sequenceFlow>"#,
                    r#"<subProcess id="revision-work-2" name="Wait for a newer submitted record">
      <startEvent id="rev-listen-work-2"/>
      <intermediateCatchEvent id="rev-observe-work-2"><messageEventDefinition messageRef="work-1.revision"/></intermediateCatchEvent>
      <endEvent id="rev-received-work-2"/>
      <sequenceFlow id="rev-catch-work-2" sourceRef="rev-listen-work-2" targetRef="rev-observe-work-2"/>
      <sequenceFlow id="rev-resume-work-2" sourceRef="rev-observe-work-2" targetRef="rev-received-work-2"/>
    </subProcess>
    <boundaryEvent id="correction-limit-work-2" attachedToRef="revision-work-2" cancelActivity="true">
      <timerEventDefinition><timeDuration>P7D</timeDuration></timerEventDefinition>
    </boundaryEvent>
    <sequenceFlow id="to-revision-work-2" sourceRef="result-work-2" targetRef="revision-work-2" name="changes-requested" rs:correction="true"><conditionExpression>changes-requested</conditionExpression></sequenceFlow>
    <sequenceFlow id="return-work-2" sourceRef="revision-work-2" targetRef="work-1"/>
    <sequenceFlow id="to-end-3" sourceRef="correction-limit-work-2" targetRef="end-3"/>"#,
                ),
            ],
        )
    }

    /// The project with other bindings and a changed drawing, checked and
    /// packaged under `name`. Its promoted examples no longer fit and are left
    /// out.
    fn redrawn(
        mut self,
        name: &str,
        bind: impl FnOnce(&mut Value),
        drawn: &[(&str, &str)],
    ) -> Self {
        let mut workflow = registry_platform_yaml::Reader::new("workflow.yaml")
            .scan(self.files["workflow.yaml"].as_str().unwrap().as_bytes())
            .expect("scan promoted workflow.yaml")
            .expect("promoted workflow.yaml is non-empty")
            .to_json_value();
        bind(&mut workflow);
        let mut drawing = self.files["procedure.bpmn"].as_str().unwrap().to_owned();
        for (from, to) in drawn {
            assert_eq!(drawing.matches(from).count(), 1, "{from}");
            drawing = drawing.replace(from, to);
        }
        let files = self.files.as_object_mut().unwrap();
        files.retain(|name, _| !name.starts_with("fixtures/"));
        files.insert("workflow.yaml".into(), json!(workflow.to_string()));
        files.insert("procedure.bpmn".into(), json!(drawing));

        self.project_dir = self._root.path().join(name);
        self.package_dir = self._root.path().join(format!("{name}-packaged"));
        write_file_map(&self.project_dir, &self.files, name);
        for arguments in [
            vec![OsStr::new("check"), self.project_dir.as_os_str()],
            vec![
                OsStr::new("package"),
                self.project_dir.as_os_str(),
                OsStr::new("--output"),
                self.package_dir.as_os_str(),
            ],
        ] {
            let (ok, report) = run_coordinatorctl_json(&arguments);
            assert!(ok, "{}: {}", arguments[0].display(), report["diagnostics"]);
            if let Some(digest) = report["packageDigest"].as_str() {
                self.package_digest = digest.to_owned();
            }
        }
        self
    }

    pub fn coordinator_spec(
        &self,
        breg_origin: &str,
        casework_origin: &str,
        issuer: &LocalDistrictIssuer,
    ) -> CoordinatorSpec {
        let workflow_bytes =
            fs::read(self.project_dir.join("workflow.yaml")).expect("read promoted workflow.yaml");
        let workflow = registry_platform_yaml::Reader::new("workflow.yaml")
            .scan(&workflow_bytes)
            .expect("scan promoted workflow.yaml")
            .expect("promoted workflow.yaml is non-empty")
            .to_json_value();
        let triggers = workflow
            .pointer("/workflow/eventTriggers")
            .and_then(Value::as_object)
            .expect("promoted workflow.yaml declares workflow.eventTriggers");
        assert_eq!(
            triggers.len(),
            1,
            "expected exactly one event trigger in promoted workflow.yaml"
        );
        let (trigger_id, trigger) = triggers.iter().next().expect("single event trigger");
        let event_type = trigger["eventType"]
            .as_str()
            .expect("promoted event trigger declares eventType")
            .to_owned();
        let data_schema = trigger["dataSchema"]
            .as_str()
            .expect("promoted event trigger declares dataSchema")
            .to_owned();

        CoordinatorSpec {
            workflow_id: self.workflow_id.clone(),
            event_source_key: COPIES_SOURCE_NAMESPACE.to_owned(),
            event_source: BREG_EVENT_SOURCE.to_owned(),
            trigger_id: trigger_id.clone(),
            event_type,
            data_schema,
            project_dir: self.project_dir.clone(),
            connections: json!({
                "copies": {
                    "type": "breg",
                    "baseUrl": breg_origin,
                    "profile": BREG_APPROVER_PROFILE,
                    "authorization": {
                        "tokenEndpoint": issuer.token_endpoint(),
                        "clientId": CASEWORK_PRODUCER_CLIENT,
                        "clientAssertionAudience": issuer.issuer(),
                        "signingKeyRef": "secret:file/client-key",
                        "resource": BREG_AUDIENCE,
                        "scopes": [BREG_APPROVER_SCOPE]
                    }
                },
                "review": {
                    "type": "casework-review-producer",
                    "baseUrl": casework_origin,
                    "profile": "requester",
                    "producer": "coordinator",
                    "authorization": {
                        "tokenEndpoint": issuer.token_endpoint(),
                        "clientId": CASEWORK_PRODUCER_CLIENT,
                        "clientAssertionAudience": issuer.issuer(),
                        "signingKeyRef": "secret:file/client-key",
                        "resource": CASEWORK_AUDIENCE,
                        "scopes": ["casework:request"]
                    },
                    "resultCheckSeconds": 60
                }
            }),
        }
    }
}

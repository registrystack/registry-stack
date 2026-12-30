// SPDX-License-Identifier: Apache-2.0

//! Generated documents: the JSON Schemas for the Document Store runtime
//! configuration, the authored project file, and the data of each event
//! family an observer receives, and the OpenAPI description of the HTTP
//! surface.
//!
//! Every one is derived, never written by hand. The schemas come from the
//! strict reader types; the OpenAPI document comes from the same route and
//! problem vocabulary the router serves. Regenerate the committed documents
//! with:
//!
//! ```bash
//! cargo run -p registry-documents --features schema --example runtime-schema -- \
//!   --output products/documents/generated/runtime
//! cargo run -p registry-documents --features schema --example project-schema -- \
//!   --output products/documents/generated/project
//! cargo run -p registry-documents --features schema --example event-schemas -- \
//!   --output products/documents/generated/events
//! cargo run -p registry-documents --features schema --example openapi -- \
//!   --output products/documents/generated
//! ```

use std::collections::{BTreeMap, BTreeSet};

use registry_documents_core::{
    type_uri, DocumentsProject, HookTrigger, ProblemCode, DOCUMENTS_PROJECT_API_VERSION,
    DOCUMENTS_PROJECT_KIND, DOCUMENTS_PROJECT_SCHEMA_ID, DOCUMENTS_RUNTIME_API_VERSION,
    DOCUMENTS_RUNTIME_KIND, DOCUMENTS_RUNTIME_SCHEMA_ID, HEALTH_PATH, PROJECT_SCHEMA_FILE,
    READY_PATH, RUNTIME_SCHEMA_FILE,
};
use serde_json::{json, Map, Value};

use crate::config::RuntimeConfig;
use crate::http::{
    DOCUMENTS_PATH, DOCUMENT_CONTENT_PATH, DOCUMENT_ERASURE_PATH, DOCUMENT_GRANTS_PATH,
    DOCUMENT_PATH, GRANTS_PATH, GRANT_PATH, GRANT_RECEIPTS_PATH, GRANT_SETTLEMENTS_PATH,
    MAXIMUM_IDEMPOTENCY_KEY_BYTES, OPERATOR_ERASURE_JOBS_PATH, OPERATOR_ERASURE_JOB_DISCARD_PATH,
    OPERATOR_ERASURE_JOB_PATH, OPERATOR_ERASURE_JOB_REPLAY_PATH, OPERATOR_HOOK_DELIVERIES_PATH,
    OPERATOR_HOOK_DELIVERY_DISCARD_PATH, OPERATOR_HOOK_DELIVERY_PATH,
    OPERATOR_HOOK_DELIVERY_REPLAY_PATH, OPERATOR_VERIFICATION_JOBS_PATH,
    OPERATOR_VERIFICATION_JOB_DISCARD_PATH, OPERATOR_VERIFICATION_JOB_PATH,
    OPERATOR_VERIFICATION_JOB_REPLAY_PATH, POLICIES_PATH, RESERVATION_RECEIPTS_PATH,
    RESERVATION_SETTLEMENTS_PATH, UPLOAD_CONTENT_PATH,
};
use crate::service::MAXIMUM_CURSOR_BYTES;
use registry_documents_core::{WorkState, DEFAULT_PAGE_SIZE, MAXIMUM_PAGE_SIZE};

/// File name of the generated OpenAPI document.
pub const OPENAPI_FILE: &str = "registry-documents.openapi.json";

/// What one side of an operation carries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Payload {
    /// No body.
    Empty,
    /// A JSON document of the named component schema.
    Json(&'static str),
    /// Document content of the reserved media type, as raw bytes.
    Content,
}

/// One operation the public listener serves.
pub struct Operation {
    pub method: &'static str,
    pub path: &'static str,
    pub operation_id: &'static str,
    pub summary: &'static str,
    /// What the summary leaves out that a client needs, if anything.
    pub description: Option<&'static str>,
    /// Whether the caller must present a bearer access token.
    pub authenticated: bool,
    /// Whether the request carries a required `Idempotency-Key` header.
    pub idempotent: bool,
    /// Whether the operation pages by `cursor` and `limit`.
    pub paged: bool,
    /// Whether the operation filters by the work `state` query value.
    pub filtered: bool,
    pub request: Payload,
    pub success: u16,
    pub response: Payload,
    pub problems: &'static [ProblemCode],
}

/// Problems common to all authenticated operations, including the checks
/// on the caller's context and party selection.
const CALLER: [ProblemCode; 6] = [
    ProblemCode::ActingForUnsupported,
    ProblemCode::AuthenticationRefused,
    ProblemCode::CallContextInvalid,
    ProblemCode::ProfileNotAuthorized,
    ProblemCode::RequestMethodNotAllowed,
    ProblemCode::ServiceUnavailable,
];

/// Every problem reading a JSON request body can answer.
const JSON_BODY: [ProblemCode; 4] = [
    ProblemCode::RequestBodyTooLarge,
    ProblemCode::RequestInvalid,
    ProblemCode::RequestUnprocessable,
    ProblemCode::RequestUnsupportedMediaType,
];

const fn join<const A: usize, const B: usize, const C: usize, const N: usize>(
    first: [ProblemCode; A],
    second: [ProblemCode; B],
    third: [ProblemCode; C],
) -> [ProblemCode; N] {
    assert!(A + B + C == N, "the joined length is the sum of the parts");
    let mut joined = [ProblemCode::ServiceUnavailable; N];
    let mut index = 0;
    while index < A {
        joined[index] = first[index];
        index += 1;
    }
    while index < A + B {
        joined[index] = second[index - A];
        index += 1;
    }
    while index < N {
        joined[index] = third[index - A - B];
        index += 1;
    }
    joined
}

const RESERVE_PROBLEMS: [ProblemCode; 18] = join(
    CALLER,
    JSON_BODY,
    [
        ProblemCode::CustodyNotPermitted,
        ProblemCode::CustodyQuotaExceeded,
        ProblemCode::DocumentContentTypeNotAllowed,
        ProblemCode::DocumentPolicyUnknown,
        ProblemCode::DocumentTooLarge,
        ProblemCode::IdempotencyExpired,
        ProblemCode::IdempotencyKeyInvalid,
        ProblemCode::IdempotencyKeyReused,
    ],
);
const LIST_PROBLEMS: [ProblemCode; 7] = join(CALLER, [ProblemCode::RequestInvalid], []);
const READ_PROBLEMS: [ProblemCode; 7] = join(CALLER, [ProblemCode::ResourceNotFound], []);

/// Only document list, read and download check mandates. A refused mandate
/// conceals an individual document behind the usual `resource.not-found`.
const REPRESENTATION_PROBLEMS: [ProblemCode; 2] = [
    ProblemCode::CallContextRequired,
    ProblemCode::MandateUnavailable,
];
const DOCUMENT_LIST_PROBLEMS: [ProblemCode; 10] = join(
    LIST_PROBLEMS,
    REPRESENTATION_PROBLEMS,
    [ProblemCode::MandateRefused],
);
const DOCUMENT_READ_PROBLEMS: [ProblemCode; 9] = join(READ_PROBLEMS, REPRESENTATION_PROBLEMS, []);
const DOWNLOAD_PROBLEMS: [ProblemCode; 10] = join(
    DOCUMENT_READ_PROBLEMS,
    [ProblemCode::DocumentVersionNotReleasable],
    [],
);
const UPLOAD_PROBLEMS: [ProblemCode; 15] = join(
    CALLER,
    [
        ProblemCode::RequestBodyTooLarge,
        ProblemCode::RequestInvalid,
        ProblemCode::ResourceNotFound,
    ],
    [
        ProblemCode::UploadContentTypeMismatch,
        ProblemCode::UploadDigestMismatch,
        ProblemCode::UploadExpired,
        ProblemCode::UploadFinalized,
        ProblemCode::UploadLengthMismatch,
        ProblemCode::CustodyQuotaExceeded,
    ],
);
const ISSUE_GRANT_PROBLEMS: [ProblemCode; 16] = join(
    CALLER,
    JSON_BODY,
    [
        ProblemCode::DocumentGrantExpiryOutOfRange,
        ProblemCode::DocumentVersionNotReleasable,
        ProblemCode::IdempotencyExpired,
        ProblemCode::IdempotencyKeyInvalid,
        ProblemCode::IdempotencyKeyReused,
        ProblemCode::ResourceNotFound,
    ],
);
/// Settling reads no policy and no document.
const SETTLE_PROBLEMS: [ProblemCode; 13] = join(
    CALLER,
    JSON_BODY,
    [
        ProblemCode::IdempotencyExpired,
        ProblemCode::IdempotencyKeyInvalid,
        ProblemCode::IdempotencyKeyReused,
    ],
);
const LIST_GRANTS_PROBLEMS: [ProblemCode; 8] = join(
    CALLER,
    [ProblemCode::RequestInvalid, ProblemCode::ResourceNotFound],
    [],
);
/// An operator list answers a caller that operates no policy as a missing
/// resource, and a malformed query as invalid.
const OPERATOR_LIST_PROBLEMS: [ProblemCode; 8] = LIST_GRANTS_PROBLEMS;

/// Every problem an operator action on a job can answer.
const JOB_ACTION_PROBLEMS: [ProblemCode; 16] = join(
    CALLER,
    JSON_BODY,
    [
        ProblemCode::IdempotencyExpired,
        ProblemCode::IdempotencyKeyInvalid,
        ProblemCode::IdempotencyKeyReused,
        ProblemCode::OperatorGenerationMismatch,
        ProblemCode::OperatorNotDeadLettered,
        ProblemCode::ResourceNotFound,
    ],
);
/// An action that can also find the item no longer recoverable: a
/// verification of content being removed, or a hook delivery whose payload
/// is gone.
const RECOVERABLE_ACTION_PROBLEMS: [ProblemCode; 17] = join(
    JOB_ACTION_PROBLEMS,
    [ProblemCode::OperatorNotRecoverable],
    [],
);
/// An erasure discard is refused once the caller may act on the job.
const ERASURE_DISCARD_PROBLEMS: [ProblemCode; 13] = join(
    CALLER,
    JSON_BODY,
    [
        ProblemCode::IdempotencyKeyInvalid,
        ProblemCode::OperatorErasureDiscardRefused,
        ProblemCode::ResourceNotFound,
    ],
);

const REPRESENTATIVE_ACCESS: &str = "For a selected party, Session supplies `Registry-Acting-For` \
     together with a signed `Txn-Token`. Do not set these headers yourself. The store limits \
     access to documents reserved for that party and register under policies your mandate \
     covers. It never falls back to your own documents or grants. If a mandate check is \
     unavailable, wait five seconds (`Retry-After: 5`) before retrying through Session with \
     the same selection.";

/// What every operator action's description says about whom it answers and
/// how it is checked.
const OPERATOR_ACTION: &str = "Answers only a caller whose access profile the item's document \
     policy lists in `recoveryProfiles`. When the active package no longer declares that policy, \
     every policy it does declare must list the profile there, and the document version must still \
     be held. An operator that may read the item but not recover it \
     is refused with `profile.not-authorized`; any other caller, an item under another policy, \
     and an unknown item answer `resource.not-found`. The body names the generation the operator \
     read; any other answers `operator.generation-mismatch` with the item's `currentGeneration`. \
     The action is journaled before it changes anything and refused with `service.unavailable` \
     when the journal cannot take the entry. A repeat under the same `Idempotency-Key` and body \
     answers the item as it stands and changes nothing. A repeat that answers \
     `operator.generation-mismatch` means the item moved since, by the first attempt or another \
     operator: read it before acting again.";

/// What every operator route's description says about whom it answers.
const OPERATOR_SCOPE: &str = "Answers only a caller whose access profile a document policy lists \
     in `operatorProfiles`, and only the work of those policies, filtered before the page is cut. \
     Work under a policy the active package no longer declares is shown only while the document \
     version is still held, and only to a profile that every policy declared now lists, also when \
     that profile did not operate the missing policy. \
     Any other caller, an item under another policy, and an unknown item all answer \
     `resource.not-found`. The view carries identifiers, states, counts, and times; never \
     content, a label, a custodian, a grant recipient, a digest, a payload, or a URL.";

/// Every operation the public listener serves. Every other route answers
/// `request.not-found`.
pub const OPERATIONS: &[Operation] = &[
    Operation {
        method: "post",
        path: RESERVATION_RECEIPTS_PATH,
        operation_id: "readDocumentReservationReceipt",
        summary: "Look up a reservation without creating a document.",
        description: Some("Submit the original caller's key and body. A found receipt includes the current document view. Absence only describes this instant. Keep the original key on any later attempt."),
        authenticated: true,
        idempotent: true,
        paged: false,
        filtered: false,
        request: Payload::Json("ReserveDocumentRequest"),
        success: 200,
        response: Payload::Json("ReservationReceipt"),
        problems: &RESERVE_PROBLEMS,
    },
    Operation {
        method: "post",
        path: GRANT_RECEIPTS_PATH,
        operation_id: "readDocumentGrantReceipt",
        summary: "Look up a grant without issuing or extending access.",
        description: Some("Submit the original caller's key and body. A found receipt includes the current grant state. Absence only describes this instant. Keep the original key on any later attempt."),
        authenticated: true,
        idempotent: true,
        paged: false,
        filtered: false,
        request: Payload::Json("IssueGrantRequest"),
        success: 200,
        response: Payload::Json("GrantReceipt"),
        problems: &ISSUE_GRANT_PROBLEMS,
    },
    Operation {
        method: "post",
        path: RESERVATION_SETTLEMENTS_PATH,
        operation_id: "settleDocumentReservation",
        summary: "Close the key of a reservation, or read what it reserved.",
        description: Some("Submit the original caller's key and body. `closed` is final: the key reserves nothing, also for a request that arrives later, which answers `idempotency.expired`. `found` is the reservation the key already made, and settling leaves it as it is. Only the key, its caller and the body decide, never the document policy."),
        authenticated: true,
        idempotent: true,
        paged: false,
        filtered: false,
        request: Payload::Json("ReserveDocumentRequest"),
        success: 200,
        response: Payload::Json("ReservationSettlement"),
        problems: &SETTLE_PROBLEMS,
    },
    Operation {
        method: "post",
        path: GRANT_SETTLEMENTS_PATH,
        operation_id: "settleDocumentGrant",
        summary: "Close the key of a grant, or read the grant it issued.",
        description: Some("Submit the original caller's key and body. `closed` is final: the key issues nothing, also for a request that arrives later, which answers `idempotency.expired`. `found` is the grant the key already issued. Settling never revokes it."),
        authenticated: true,
        idempotent: true,
        paged: false,
        filtered: false,
        request: Payload::Json("IssueGrantRequest"),
        success: 200,
        response: Payload::Json("GrantSettlement"),
        problems: &SETTLE_PROBLEMS,
    },
    Operation {
        method: "get",
        path: HEALTH_PATH,
        operation_id: "health",
        summary: "Report that the process is serving.",
        description: None,
        authenticated: false,
        idempotent: false,
        paged: false,
        filtered: false,
        request: Payload::Empty,
        success: 200,
        response: Payload::Empty,
        problems: &[ProblemCode::RequestMethodNotAllowed],
    },
    Operation {
        method: "get",
        path: READY_PATH,
        operation_id: "ready",
        summary: "Report that the process can serve document routes.",
        description: Some(
            "Answers 200 while the database is reachable, the activation ledger names \
             this process's package active, and the audit journal accepts writes; \
             otherwise `service.unavailable`.",
        ),
        authenticated: false,
        idempotent: false,
        paged: false,
        filtered: false,
        request: Payload::Empty,
        success: 200,
        response: Payload::Json("Readiness"),
        problems: &[
            ProblemCode::RequestMethodNotAllowed,
            ProblemCode::ServiceUnavailable,
        ],
    },
    Operation {
        method: "post",
        path: DOCUMENTS_PATH,
        operation_id: "reserveDocument",
        summary: "Reserve a document under a policy and receive its upload path.",
        description: None,
        authenticated: true,
        idempotent: true,
        paged: false,
        filtered: false,
        request: Payload::Json("ReserveDocumentRequest"),
        success: 201,
        response: Payload::Json("ReservationView"),
        problems: &RESERVE_PROBLEMS,
    },
    Operation {
        method: "get",
        path: DOCUMENTS_PATH,
        operation_id: "listDocuments",
        summary: "List documents the caller reserved or holds in custody, or those covered \
                  by a mandate for the selected party.",
        description: Some(REPRESENTATIVE_ACCESS),
        authenticated: true,
        idempotent: false,
        paged: true,
        filtered: false,
        request: Payload::Empty,
        success: 200,
        response: Payload::Json("DocumentPage"),
        problems: &DOCUMENT_LIST_PROBLEMS,
    },
    Operation {
        method: "get",
        path: DOCUMENT_PATH,
        operation_id: "readDocument",
        summary: "Read one document's metadata and the actions the caller may take.",
        description: Some(REPRESENTATIVE_ACCESS),
        authenticated: true,
        idempotent: false,
        paged: false,
        filtered: false,
        request: Payload::Empty,
        success: 200,
        response: Payload::Json("DocumentView"),
        problems: &DOCUMENT_READ_PROBLEMS,
    },
    Operation {
        method: "get",
        path: DOCUMENT_CONTENT_PATH,
        operation_id: "downloadDocumentVersion",
        summary: "Download one releasable version as custodian, grant holder, or representative.",
        description: Some(REPRESENTATIVE_ACCESS),
        authenticated: true,
        idempotent: false,
        paged: false,
        filtered: false,
        request: Payload::Empty,
        success: 200,
        response: Payload::Content,
        problems: &DOWNLOAD_PROBLEMS,
    },
    Operation {
        method: "put",
        path: UPLOAD_CONTENT_PATH,
        operation_id: "uploadDocumentContent",
        summary: "Send the reserved content; a repeat of the same content answers the same view.",
        description: None,
        authenticated: true,
        idempotent: false,
        paged: false,
        filtered: false,
        request: Payload::Content,
        success: 200,
        response: Payload::Json("DocumentView"),
        problems: &UPLOAD_PROBLEMS,
    },
    Operation {
        method: "post",
        path: DOCUMENT_GRANTS_PATH,
        operation_id: "issueDocumentGrant",
        summary: "Grant one named recipient one exact document version until a fixed expiry.",
        description: None,
        authenticated: true,
        idempotent: true,
        paged: false,
        filtered: false,
        request: Payload::Json("IssueGrantRequest"),
        success: 201,
        response: Payload::Json("DocumentGrantView"),
        problems: &ISSUE_GRANT_PROBLEMS,
    },
    Operation {
        method: "get",
        path: DOCUMENT_GRANTS_PATH,
        operation_id: "listDocumentGrants",
        summary: "List every grant on one document, in any state; only the custodian may.",
        description: None,
        authenticated: true,
        idempotent: false,
        paged: true,
        filtered: false,
        request: Payload::Empty,
        success: 200,
        response: Payload::Json("DocumentGrantPage"),
        problems: &LIST_GRANTS_PROBLEMS,
    },
    Operation {
        method: "get",
        path: GRANTS_PATH,
        operation_id: "listReceivedGrants",
        summary: "List the active grants that name the caller.",
        description: None,
        authenticated: true,
        idempotent: false,
        paged: true,
        filtered: false,
        request: Payload::Empty,
        success: 200,
        response: Payload::Json("DocumentGrantPage"),
        problems: &LIST_PROBLEMS,
    },
    Operation {
        method: "delete",
        path: GRANT_PATH,
        operation_id: "revokeDocumentGrant",
        summary: "Revoke one grant; revoking a revoked grant answers the same view.",
        description: None,
        authenticated: true,
        idempotent: false,
        paged: false,
        filtered: false,
        request: Payload::Empty,
        success: 200,
        response: Payload::Json("DocumentGrantView"),
        problems: &READ_PROBLEMS,
    },
    Operation {
        method: "post",
        path: DOCUMENT_ERASURE_PATH,
        operation_id: "requestDocumentErasure",
        summary: "Ask, as the custodian, for a document's erasure; release stops at once.",
        description: Some(
            "Takes no `Idempotency-Key`: the request is repeat-safe by construction. \
             The first request moves the version to erasure; a repeat moves nothing, \
             revokes nothing, keeps the first due time, and answers the document as \
             it stands, so a client that lost the answer may simply send it again.",
        ),
        authenticated: true,
        idempotent: false,
        paged: false,
        filtered: false,
        request: Payload::Empty,
        success: 200,
        response: Payload::Json("DocumentView"),
        problems: &READ_PROBLEMS,
    },
    Operation {
        method: "get",
        path: POLICIES_PATH,
        operation_id: "listDocumentPolicies",
        summary: "List the policies the caller may place documents under, with their bounds.",
        description: None,
        authenticated: true,
        idempotent: false,
        paged: false,
        filtered: false,
        request: Payload::Empty,
        success: 200,
        response: Payload::Json("DocumentPolicyList"),
        problems: &CALLER,
    },
    Operation {
        method: "get",
        path: OPERATOR_VERIFICATION_JOBS_PATH,
        operation_id: "listVerificationJobs",
        summary: "List the content verification jobs of the policies the caller operates.",
        description: Some(OPERATOR_SCOPE),
        authenticated: true,
        idempotent: false,
        paged: true,
        filtered: true,
        request: Payload::Empty,
        success: 200,
        response: Payload::Json("VerificationJobPage"),
        problems: &OPERATOR_LIST_PROBLEMS,
    },
    Operation {
        method: "get",
        path: OPERATOR_VERIFICATION_JOB_PATH,
        operation_id: "readVerificationJob",
        summary: "Read one version's content verification job, under its current verifier binding.",
        description: Some(OPERATOR_SCOPE),
        authenticated: true,
        idempotent: false,
        paged: false,
        filtered: false,
        request: Payload::Empty,
        success: 200,
        response: Payload::Json("VerificationJobView"),
        problems: &READ_PROBLEMS,
    },
    Operation {
        method: "get",
        path: OPERATOR_ERASURE_JOBS_PATH,
        operation_id: "listErasureJobs",
        summary: "List the erasure jobs of the policies the caller operates.",
        description: Some(OPERATOR_SCOPE),
        authenticated: true,
        idempotent: false,
        paged: true,
        filtered: true,
        request: Payload::Empty,
        success: 200,
        response: Payload::Json("ErasureJobPage"),
        problems: &OPERATOR_LIST_PROBLEMS,
    },
    Operation {
        method: "get",
        path: OPERATOR_ERASURE_JOB_PATH,
        operation_id: "readErasureJob",
        summary: "Read one version's erasure job.",
        description: Some(OPERATOR_SCOPE),
        authenticated: true,
        idempotent: false,
        paged: false,
        filtered: false,
        request: Payload::Empty,
        success: 200,
        response: Payload::Json("ErasureJobView"),
        problems: &READ_PROBLEMS,
    },
    Operation {
        method: "get",
        path: OPERATOR_HOOK_DELIVERIES_PATH,
        operation_id: "listHookDeliveries",
        summary: "List the hook deliveries of the policies the caller operates.",
        description: Some(OPERATOR_SCOPE),
        authenticated: true,
        idempotent: false,
        paged: true,
        filtered: true,
        request: Payload::Empty,
        success: 200,
        response: Payload::Json("HookDeliveryPage"),
        problems: &OPERATOR_LIST_PROBLEMS,
    },
    Operation {
        method: "get",
        path: OPERATOR_HOOK_DELIVERY_PATH,
        operation_id: "readHookDelivery",
        summary: "Read one hook delivery.",
        description: Some(OPERATOR_SCOPE),
        authenticated: true,
        idempotent: false,
        paged: false,
        filtered: false,
        request: Payload::Empty,
        success: 200,
        response: Payload::Json("HookDeliveryView"),
        problems: &READ_PROBLEMS,
    },
    Operation {
        method: "post",
        path: OPERATOR_VERIFICATION_JOB_REPLAY_PATH,
        operation_id: "replayVerificationJob",
        summary: "Return a dead-lettered verification job to pending under its next generation.",
        description: Some(OPERATOR_ACTION),
        authenticated: true,
        idempotent: true,
        paged: false,
        filtered: false,
        request: Payload::Json("OperatorActionRequest"),
        success: 200,
        response: Payload::Json("VerificationJobView"),
        problems: &RECOVERABLE_ACTION_PROBLEMS,
    },
    Operation {
        method: "post",
        path: OPERATOR_VERIFICATION_JOB_DISCARD_PATH,
        operation_id: "discardVerificationJob",
        summary: "End a dead-lettered verification job for good; its version is never released.",
        description: Some(OPERATOR_ACTION),
        authenticated: true,
        idempotent: true,
        paged: false,
        filtered: false,
        request: Payload::Json("OperatorActionRequest"),
        success: 200,
        response: Payload::Json("VerificationJobView"),
        problems: &JOB_ACTION_PROBLEMS,
    },
    Operation {
        method: "post",
        path: OPERATOR_ERASURE_JOB_REPLAY_PATH,
        operation_id: "replayErasureJob",
        summary: "Return a dead-lettered erasure job to pending under its next generation.",
        description: Some(OPERATOR_ACTION),
        authenticated: true,
        idempotent: true,
        paged: false,
        filtered: false,
        request: Payload::Json("OperatorActionRequest"),
        success: 200,
        response: Payload::Json("ErasureJobView"),
        problems: &JOB_ACTION_PROBLEMS,
    },
    Operation {
        method: "post",
        path: OPERATOR_ERASURE_JOB_DISCARD_PATH,
        operation_id: "discardErasureJob",
        summary: "Refused: an owed erasure is never discarded. Replay the job or pause erasure.",
        description: Some(OPERATOR_ACTION),
        authenticated: true,
        idempotent: true,
        paged: false,
        filtered: false,
        request: Payload::Json("OperatorActionRequest"),
        success: 200,
        response: Payload::Json("ErasureJobView"),
        problems: &ERASURE_DISCARD_PROBLEMS,
    },
    Operation {
        method: "post",
        path: OPERATOR_HOOK_DELIVERY_REPLAY_PATH,
        operation_id: "replayHookDelivery",
        summary: "Return a dead-lettered hook delivery to pending under its next generation.",
        description: Some(OPERATOR_ACTION),
        authenticated: true,
        idempotent: true,
        paged: false,
        filtered: false,
        request: Payload::Json("OperatorActionRequest"),
        success: 200,
        response: Payload::Json("HookDeliveryView"),
        problems: &RECOVERABLE_ACTION_PROBLEMS,
    },
    Operation {
        method: "post",
        path: OPERATOR_HOOK_DELIVERY_DISCARD_PATH,
        operation_id: "discardHookDelivery",
        summary: "End a dead-lettered hook delivery for good; it is never sent again.",
        description: Some(OPERATOR_ACTION),
        authenticated: true,
        idempotent: true,
        paged: false,
        filtered: false,
        request: Payload::Json("OperatorActionRequest"),
        success: 200,
        response: Payload::Json("HookDeliveryView"),
        problems: &RECOVERABLE_ACTION_PROBLEMS,
    },
];

/// The JSON Schema of every body the operations name, keyed by component
/// name, with each type's own definitions hoisted beside it.
fn component_schemas() -> Result<Map<String, Value>, serde_json::Error> {
    use registry_documents_core::{
        DocumentGrantPage, DocumentGrantView, DocumentPage, DocumentPolicyList, DocumentView,
        ErasureJobPage, ErasureJobView, HookDeliveryPage, HookDeliveryView, IssueGrantRequest,
        OperatorActionRequest, ReservationView, ReserveDocumentRequest, VerificationJobPage,
        VerificationJobView,
    };
    let derived = [
        (
            "ReserveDocumentRequest",
            schemars::schema_for!(ReserveDocumentRequest),
        ),
        ("ReservationView", schemars::schema_for!(ReservationView)),
        (
            "ReservationReceipt",
            schemars::schema_for!(registry_documents_core::Receipt<ReservationView>),
        ),
        (
            "GrantReceipt",
            schemars::schema_for!(registry_documents_core::Receipt<DocumentGrantView>),
        ),
        (
            "ReservationSettlement",
            schemars::schema_for!(registry_documents_core::Settlement<ReservationView>),
        ),
        (
            "GrantSettlement",
            schemars::schema_for!(registry_documents_core::Settlement<DocumentGrantView>),
        ),
        ("DocumentView", schemars::schema_for!(DocumentView)),
        ("DocumentPage", schemars::schema_for!(DocumentPage)),
        (
            "IssueGrantRequest",
            schemars::schema_for!(IssueGrantRequest),
        ),
        (
            "DocumentGrantView",
            schemars::schema_for!(DocumentGrantView),
        ),
        (
            "DocumentGrantPage",
            schemars::schema_for!(DocumentGrantPage),
        ),
        (
            "DocumentPolicyList",
            schemars::schema_for!(DocumentPolicyList),
        ),
        (
            "VerificationJobView",
            schemars::schema_for!(VerificationJobView),
        ),
        (
            "VerificationJobPage",
            schemars::schema_for!(VerificationJobPage),
        ),
        ("ErasureJobView", schemars::schema_for!(ErasureJobView)),
        ("ErasureJobPage", schemars::schema_for!(ErasureJobPage)),
        ("HookDeliveryView", schemars::schema_for!(HookDeliveryView)),
        ("HookDeliveryPage", schemars::schema_for!(HookDeliveryPage)),
        (
            "OperatorActionRequest",
            schemars::schema_for!(OperatorActionRequest),
        ),
    ];
    let mut components = Map::new();
    for (name, schema) in derived {
        let mut schema = serde_json::to_value(schema)?;
        refuse_null(&mut schema);
        retarget_references(&mut schema);
        let Value::Object(mut object) = schema else {
            unreachable!("schemars derives a schema object for a struct")
        };
        object.remove("$schema");
        object.remove("title");
        if let Some(Value::Object(definitions)) = object.remove("$defs") {
            components.extend(definitions);
        }
        components.insert(name.to_owned(), Value::Object(object));
    }
    Ok(components)
}

/// Point every `#/$defs/` reference at the OpenAPI components.
fn retarget_references(schema: &mut Value) {
    match schema {
        Value::Object(object) => {
            if let Some(Value::String(reference)) = object.get_mut("$ref") {
                if let Some(name) = reference.strip_prefix("#/$defs/") {
                    *reference = format!("#/components/schemas/{name}");
                }
            }
            object.values_mut().for_each(retarget_references);
        }
        Value::Array(items) => items.iter_mut().for_each(retarget_references),
        _ => {}
    }
}

fn payload_content(payload: Payload) -> Option<Value> {
    match payload {
        Payload::Empty => None,
        Payload::Json(schema) => Some(json!({"application/json": {
            "schema": {"$ref": format!("#/components/schemas/{schema}")}
        }})),
        Payload::Content => Some(json!({"*/*": {
            "schema": {"type": "string", "contentMediaType": "application/octet-stream"}
        }})),
    }
}

/// The parameters of `operation`: its path identifiers, its paging query,
/// and its idempotency key.
fn parameters(operation: &Operation) -> Vec<Value> {
    let mut parameters: Vec<Value> = operation
        .path
        .split('/')
        .filter_map(|segment| segment.strip_prefix('{')?.strip_suffix('}'))
        .map(|name| {
            let schema = if name == "deliveryId" {
                json!({"type": "string", "pattern": "^[a-z][a-z0-9_-]{0,63}$"})
            } else {
                json!({"type": "string", "format": "uuid"})
            };
            json!({
                "name": name,
                "in": "path",
                "required": true,
                "schema": schema
            })
        })
        .collect();
    if operation.paged {
        parameters.push(json!({
            "name": "cursor",
            "in": "query",
            "required": false,
            "description": "The opaque cursor a previous page returned as `nextCursor`.",
            "schema": {"type": "string", "maxLength": MAXIMUM_CURSOR_BYTES}
        }));
        parameters.push(json!({
            "name": "limit",
            "in": "query",
            "required": false,
            "description": "Items per page.",
            "schema": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAXIMUM_PAGE_SIZE,
                "default": DEFAULT_PAGE_SIZE
            }
        }));
    }
    if operation.filtered {
        let states: Vec<&str> = WorkState::ALL.iter().map(|state| state.as_str()).collect();
        parameters.push(json!({
            "name": "state",
            "in": "query",
            "required": false,
            "description": "Only items in this state; every state when omitted.",
            "schema": {"type": "string", "enum": states}
        }));
    }
    if operation.idempotent {
        parameters.push(json!({
            "name": "Idempotency-Key",
            "in": "header",
            "required": true,
            "description": "The caller's key for this request. A retry with the same key and body answers the first outcome; another body under the key is refused.",
            "schema": {"type": "string", "minLength": 1, "maxLength": MAXIMUM_IDEMPOTENCY_KEY_BYTES, "pattern": "^[!-~]+$"}
        }));
    }
    parameters
}

pub fn runtime_documents() -> Result<BTreeMap<&'static str, String>, serde_json::Error> {
    let mut derived = serde_json::to_value(schemars::schema_for!(RuntimeConfig))?;
    refuse_null_outside_shared_blocks(&mut derived)?;
    set_const(&mut derived, "apiVersion", DOCUMENTS_RUNTIME_API_VERSION);
    set_const(&mut derived, "kind", DOCUMENTS_RUNTIME_KIND);
    install_runtime_constraints(&mut derived);
    Ok([(
        RUNTIME_SCHEMA_FILE,
        render(&with_header(
            derived,
            DOCUMENTS_RUNTIME_SCHEMA_ID,
            "Registry Stack Document Store runtime configuration",
        ))?,
    )]
    .into())
}

/// The schema of the authored project file, `documents.yaml`.
pub fn project_documents() -> Result<BTreeMap<&'static str, String>, serde_json::Error> {
    let mut derived = serde_json::to_value(schemars::schema_for!(DocumentsProject))?;
    // The reader refuses `null` in every authored member (CFG-EMPTY-1).
    refuse_null(&mut derived);
    set_const(&mut derived, "apiVersion", DOCUMENTS_PROJECT_API_VERSION);
    set_const(&mut derived, "kind", DOCUMENTS_PROJECT_KIND);
    Ok([(
        PROJECT_SCHEMA_FILE,
        render(&with_header(
            derived,
            DOCUMENTS_PROJECT_SCHEMA_ID,
            "Registry Stack Document Store project",
        ))?,
    )]
    .into())
}

/// The data schema of each event family, one closed object per trigger.
pub fn event_documents() -> Result<BTreeMap<&'static str, String>, serde_json::Error> {
    HookTrigger::ALL
        .into_iter()
        .map(|trigger| {
            Ok((
                trigger.data_schema_file(),
                render(&crate::hooks::event_data_schema(trigger))?,
            ))
        })
        .collect()
}

/// The OpenAPI 3.1 description of every operation the public listener
/// serves, with the problem each can answer.
pub fn openapi_documents() -> Result<BTreeMap<&'static str, String>, serde_json::Error> {
    let mut paths = Map::new();
    for operation in OPERATIONS {
        let mut responses = Map::new();
        let mut success = json!({"description": match operation.response {
            Payload::Empty => "The operation succeeded. The body is empty.",
            Payload::Json(_) => "The operation succeeded.",
            Payload::Content => "The document version's content, exactly as reserved and verified.",
        }});
        if let Some(content) = payload_content(operation.response) {
            success["content"] = content;
        }
        if operation.success == 201 {
            success["headers"] = json!({"Location": {
                "description": "The path of the created resource.",
                "required": true,
                "schema": {"type": "string"}
            }});
        }
        responses.insert(operation.success.to_string(), success);
        let mut by_status: BTreeMap<u16, Vec<&str>> = BTreeMap::new();
        for problem in operation.problems {
            by_status
                .entry(problem.http_status())
                .or_default()
                .push(problem.code());
        }
        for (status, mut codes) in by_status {
            codes.sort_unstable();
            let mut response = json!({
                "description": format!("A problem: {}.", codes.join(", ")),
                "content": {"application/problem+json": {"schema": {
                    "allOf": [
                        {"$ref": "#/components/schemas/Problem"},
                        {"properties": {"code": {"enum": codes}}}
                    ]
                }}}
            });
            if status == 503 {
                response["headers"] = retry_after();
            }
            if status == 401 {
                response["headers"] = json!({"WWW-Authenticate": {
                    "description": "The bearer challenge.",
                    "required": true,
                    "schema": {"type": "string", "const": "Bearer"}
                }});
            }
            responses.insert(status.to_string(), response);
        }
        let mut entry = json!({
            "operationId": operation.operation_id,
            "summary": operation.summary,
            "security": if operation.authenticated { json!([{"bearer": []}]) } else { json!([]) },
            "responses": responses,
        });
        if let Some(description) = operation.description {
            entry["description"] = json!(description);
        }
        let parameters = parameters(operation);
        if !parameters.is_empty() {
            entry["parameters"] = Value::Array(parameters);
        }
        if let Some(content) = payload_content(operation.request) {
            entry["requestBody"] = json!({"required": true, "content": content});
        }
        paths
            .entry(operation.path.to_owned())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .expect("every path item is an object")
            .insert(operation.method.to_owned(), entry);
    }
    let mut schemas = component_schemas()?;
    let problem_types: Vec<String> = ProblemCode::ALL
        .iter()
        .map(|problem| type_uri(problem.code()))
        .collect();
    let codes: Vec<&str> = ProblemCode::ALL
        .iter()
        .map(|problem| problem.code())
        .collect();
    schemas.insert(
        "Readiness".to_owned(),
        json!({
            "type": "object",
            "required": ["status", "posture", "developmentSettings"],
            "properties": {
                "status": {"const": "ready"},
                "posture": {"enum": ["production", "development"]},
                "developmentSettings": {"type": "array", "items": {
                    "type": "object", "required": ["code", "pointer"],
                    "properties": {"code": {"type": "string"}, "pointer": {"type": "string"}}
                }}
            }
        }),
    );
    schemas.insert(
        "Problem".to_owned(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["type", "title", "status", "detail", "code", "traceId"],
            "properties": {
                "type": {"type": "string", "enum": problem_types},
                "title": {"type": "string"},
                "status": {"type": "integer"},
                "detail": {"type": "string"},
                "code": {"type": "string", "enum": codes},
                "traceId": {"type": "string"},
                "currentGeneration": {"type": "integer", "minimum": 1, "description": "The item's current generation, on operator.generation-mismatch alone."},
                "failedCheck": {"type": "string", "description": "The check that refused the request, included only in development."}
            }
        }),
    );
    let document = json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Registry Stack Document Store API",
            "version": "v1alpha1",
            "license": {"identifier": "Apache-2.0", "name": "Apache-2.0"},
            "description": "Registry Stack Document Store HTTP contract. Every refusal is one \
                            application/problem+json document from the closed vocabulary."
        },
        "paths": paths,
        "components": {
            "securitySchemes": {
                "bearer": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
            },
            "schemas": schemas
        }
    });
    Ok([(OPENAPI_FILE, render(&document)?)].into())
}

fn retry_after() -> Value {
    json!({"Retry-After": {
        "description": "Whole seconds to wait before trying again.",
        "required": true,
        "schema": {"type": "integer", "minimum": 1}
    }})
}

/// Write the documents `generate` returns into the directory named by
/// `--output`, the only argument.
pub fn write_documents(
    name: &str,
    generate: fn() -> Result<BTreeMap<&'static str, String>, serde_json::Error>,
) -> std::process::ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    let output = match (arguments.next(), arguments.next(), arguments.next()) {
        (Some(flag), Some(output), None) if flag == "--output" => std::path::PathBuf::from(output),
        _ => {
            eprintln!("usage: {name} --output <directory>");
            return std::process::ExitCode::from(2);
        }
    };
    let written = generate()
        .map_err(|error| error.to_string())
        .and_then(|documents| {
            std::fs::create_dir_all(&output).map_err(|error| error.to_string())?;
            documents.into_iter().try_for_each(|(file, contents)| {
                std::fs::write(output.join(file), contents).map_err(|error| error.to_string())
            })
        });
    match written {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{name} generation failed: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn with_header(derived: Value, identifier: &str, title: &str) -> Value {
    let mut object = match derived {
        Value::Object(object) => object,
        _ => unreachable!("schemars derives a schema object for a struct"),
    };
    object.insert(
        "$schema".to_owned(),
        Value::String("https://json-schema.org/draft/2020-12/schema".to_owned()),
    );
    object.insert("$id".to_owned(), Value::String(identifier.to_owned()));
    object.insert("title".to_owned(), Value::String(title.to_owned()));
    Value::Object(object)
}

fn render(document: &Value) -> Result<String, serde_json::Error> {
    let mut rendered = serde_json::to_string_pretty(document)?;
    rendered.push('\n');
    Ok(rendered)
}

/// Refuse `null` in every member this product defines. The shared blocks
/// keep the definitions the platform publishes for them.
fn refuse_null_outside_shared_blocks(schema: &mut Value) -> Result<(), serde_json::Error> {
    let shared: Value =
        serde_json::from_str(&registry_platform_config::schema::shared_blocks_document()?)?;
    let shared: BTreeSet<String> = shared
        .get("$defs")
        .and_then(Value::as_object)
        .map(|definitions| definitions.keys().cloned().collect())
        .unwrap_or_default();
    let Some(object) = schema.as_object_mut() else {
        return Ok(());
    };
    for (key, member) in object.iter_mut() {
        if key != "$defs" {
            refuse_null(member);
            continue;
        }
        if let Some(definitions) = member.as_object_mut() {
            for (name, definition) in definitions.iter_mut() {
                if !shared.contains(name) {
                    refuse_null(definition);
                }
            }
        }
    }
    Ok(())
}

/// Drop the `null` schemars adds to each optional member: the shared reader
/// refuses `null` in every member (CFG-EMPTY-1), so a schema that admitted
/// it would accept a document the runtime refuses.
fn refuse_null(schema: &mut Value) {
    match schema {
        Value::Object(object) => {
            if object.get("default") == Some(&Value::Null) {
                object.remove("default");
            }
            if let Some(Value::Array(types)) = object.get_mut("type") {
                types.retain(|kind| kind != "null");
                if let [only] = types.as_slice() {
                    let only = only.clone();
                    object.insert("type".to_owned(), only);
                }
            }
            if let Some(Value::Array(branches)) = object.get_mut("anyOf") {
                branches.retain(|branch| branch.get("type") != Some(&Value::from("null")));
                if let [only] = branches.as_slice() {
                    let only = only.clone();
                    object.remove("anyOf");
                    if let Value::Object(only) = only {
                        object.extend(only);
                    }
                }
            }
            for member in object.values_mut() {
                refuse_null(member);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(refuse_null),
        _ => {}
    }
}

fn install_runtime_constraints(schema: &mut Value) {
    // `identity` is optional in the Rust type only so that a missing block
    // gets a refusal naming the key to add; the document requires it.
    if let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut) {
        if !required.contains(&json!("identity")) {
            required.push(json!("identity"));
        }
    }
    for (definition, property) in [
        ("PackageConfig", "root"),
        ("FileSecretProviderConfig", "root"),
        ("AuditConfig", "path"),
    ] {
        set_definition_property(schema, definition, property, "pattern", json!("^/"));
    }
    if let Some(audit) = schema
        .pointer_mut("/$defs/AuditConfig")
        .and_then(Value::as_object_mut)
    {
        audit.insert(
            "if".to_owned(),
            json!({
                "required": ["destination"],
                "properties": {"destination": {"const": "stdout"}}
            }),
        );
        audit.insert(
            "then".to_owned(),
            json!({
                "not": {"anyOf": [
                    {"required": ["path"]},
                    {"required": ["rotateBytes"]},
                    {"required": ["retentionDays"]}
                ]}
            }),
        );
        audit.insert(
            "else".to_owned(),
            json!({"required": ["path", "retentionDays"]}),
        );
    }
    // Every access profile resolves its caller from the matched client, so
    // every issuer entry states the clients it admits. The shared block
    // also admits the keyword `unrestricted`, which this runtime refuses in
    // every mode, so the member is restated as `from-package` or the list
    // and the shared definition is dropped.
    if let Some(clients) = schema.pointer_mut("/$defs/IssuerConfig/properties/allowedClients") {
        *clients = json!({
            "description": "The clients whose access tokens this issuer admits. Required in every\nentry: `from-package` admits the requester clients of the package's access\nprofiles, and a list of at least one distinct client admits those clients.\nA client belongs to one issuer, and the lists of all entries together must\ncover every client a profile names. An omitted or empty list, an empty or\nrepeated client, and `unrestricted` are refused.",
            "oneOf": [
                {"type": "string", "const": "from-package"},
                {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1},
                    "minItems": 1,
                    "uniqueItems": true,
                },
            ],
        });
    }
    if let Some(definitions) = schema.pointer_mut("/$defs").and_then(Value::as_object_mut) {
        definitions.remove("OidcAllowedClients");
        definitions.remove("OidcPackageAllowedClients");
    }
    if let Some(providers) = schema
        .pointer_mut("/$defs/SecretProvidersConfig")
        .and_then(Value::as_object_mut)
    {
        providers.insert(
            "anyOf".to_owned(),
            json!([
                {"required": ["file"], "properties": {"file": {"$ref": "#/$defs/FileSecretProviderConfig"}}},
                {"required": ["environment"], "properties": {"environment": {"$ref": "#/$defs/EnvironmentSecretProviderConfig"}}}
            ]),
        );
    }
    if let Some(object) = schema.as_object_mut() {
        object.insert(
            "allOf".to_owned(),
            registry_platform_config::schema::jwks_document_provider_requirements(),
        );
    }
}

fn set_definition_property(
    schema: &mut Value,
    definition: &str,
    property: &str,
    keyword: &str,
    value: Value,
) {
    if let Some(member) = schema
        .pointer_mut(&format!("/$defs/{definition}/properties/{property}"))
        .and_then(Value::as_object_mut)
    {
        member.insert(keyword.to_owned(), value);
    }
}

fn set_const(schema: &mut Value, property: &str, expected: &str) {
    if let Some(member) = schema
        .pointer_mut(&format!("/properties/{property}"))
        .and_then(Value::as_object_mut)
    {
        member.insert("const".to_owned(), json!(expected));
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests parse the committed examples to prove the schema accepts them"
    )]

    use super::*;

    fn product() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/documents")
    }

    fn schema(documents: &BTreeMap<&'static str, String>, file: &str) -> Value {
        serde_json::from_str(&documents[file]).unwrap()
    }

    fn example(relative: &str) -> Value {
        let text = std::fs::read_to_string(product().join(relative)).unwrap();
        serde_norway::from_str(&text).unwrap()
    }

    #[test]
    fn runtime_schema_is_deterministic_and_versioned() {
        let first = runtime_documents().unwrap();
        assert_eq!(first, runtime_documents().unwrap());
        let document = schema(&first, RUNTIME_SCHEMA_FILE);
        assert_eq!(document["$id"], DOCUMENTS_RUNTIME_SCHEMA_ID);
        assert_eq!(
            document["properties"]["apiVersion"]["const"],
            DOCUMENTS_RUNTIME_API_VERSION
        );
        assert_eq!(
            document["properties"]["kind"]["const"],
            DOCUMENTS_RUNTIME_KIND
        );
        let required = document["required"].as_array().unwrap();
        assert_eq!(
            required
                .iter()
                .filter(|member| *member == "identity")
                .count(),
            1
        );
    }

    #[test]
    fn the_runtime_schema_states_the_bounds_the_runtime_enforces() {
        let document = schema(&runtime_documents().unwrap(), RUNTIME_SCHEMA_FILE);
        for (definition, property) in [
            ("PackageConfig", "root"),
            ("FileSecretProviderConfig", "root"),
            ("AuditConfig", "path"),
        ] {
            assert_eq!(
                document["$defs"][definition]["properties"][property]["pattern"], "^/",
                "{definition}.{property} must be absolute"
            );
        }
        let clients = &document["$defs"]["IssuerConfig"]["properties"]["allowedClients"];
        let forms = clients["oneOf"].as_array().expect("two written forms");
        assert_eq!(forms.len(), 2, "{clients}");
        assert_eq!(forms[0], json!({"type": "string", "const": "from-package"}));
        assert_eq!(forms[1]["type"], "array");
        assert_eq!(forms[1]["minItems"], 1);
        assert_eq!(forms[1]["uniqueItems"], true);
        assert_eq!(forms[1]["items"]["minLength"], 1);
        assert!(clients.get("$ref").is_none(), "{clients}");
        assert!(document["$defs"].get("OidcAllowedClients").is_none());
        assert!(document["$defs"].get("OidcPackageAllowedClients").is_none());
    }

    #[test]
    fn project_schema_is_deterministic_and_versioned() {
        let first = project_documents().unwrap();
        assert_eq!(first, project_documents().unwrap());
        let document = schema(&first, PROJECT_SCHEMA_FILE);
        assert_eq!(document["$id"], DOCUMENTS_PROJECT_SCHEMA_ID);
        assert_eq!(
            document["properties"]["apiVersion"]["const"],
            DOCUMENTS_PROJECT_API_VERSION
        );
        assert_eq!(
            document["properties"]["kind"]["const"],
            DOCUMENTS_PROJECT_KIND
        );
    }

    fn config_validator(
        documents: &BTreeMap<&'static str, String>,
        file: &str,
    ) -> jsonschema::JSONSchema {
        jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema(documents, file))
            .unwrap_or_else(|error| panic!("{file} compiles: {error}"))
    }

    #[test]
    fn the_examples_satisfy_their_schemas() {
        for (documents, file, example_path) in [
            (
                runtime_documents().unwrap(),
                RUNTIME_SCHEMA_FILE,
                "examples/starter/runtime.example.yaml",
            ),
            (
                project_documents().unwrap(),
                PROJECT_SCHEMA_FILE,
                "examples/starter/documents.yaml",
            ),
            (
                runtime_documents().unwrap(),
                RUNTIME_SCHEMA_FILE,
                "examples/resident-letter/runtime.example.yaml",
            ),
            (
                project_documents().unwrap(),
                PROJECT_SCHEMA_FILE,
                "examples/resident-letter/documents.yaml",
            ),
        ] {
            let validator = config_validator(&documents, file);
            let instance = example(example_path);
            let errors: Vec<String> = match validator.validate(&instance) {
                Ok(()) => Vec::new(),
                Err(errors) => errors
                    .map(|error| format!("{error} at {}", error.instance_path))
                    .collect(),
            };
            assert!(errors.is_empty(), "{example_path}: {errors:#?}");
        }
    }

    #[test]
    fn project_schema_checks_representation_and_its_mandate_sources() {
        let validator = config_validator(&project_documents().unwrap(), PROJECT_SCHEMA_FILE);
        let mut project = example("examples/starter/documents.yaml");
        project["documentPolicies"]["citizen-delivery"]["representation"] = json!({
            "register": "civil-register",
            "mandateSources": ["guardianship"],
            "representativeProfiles": ["citizen"]
        });
        assert!(validator.is_valid(&project));

        let mut unknown = project.clone();
        unknown["documentPolicies"]["citizen-delivery"]["representation"]["unknown"] = json!(true);
        assert!(!validator.is_valid(&unknown), "accepted an unknown key");

        let nine = [
            "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
        ];
        for (sources, valid) in [
            (json!([]), false),
            (json!(["guardianship", "guardianship"]), false),
            (json!(&nine[..8]), true),
            (json!(nine), false),
        ] {
            project["documentPolicies"]["citizen-delivery"]["representation"]["mandateSources"] =
                sources.clone();
            assert_eq!(validator.is_valid(&project), valid, "{sources}");
        }
    }

    #[test]
    fn runtime_schema_requires_the_file_provider_for_call_context_alone() {
        let validator = config_validator(&runtime_documents().unwrap(), RUNTIME_SCHEMA_FILE);
        let mut runtime = example("examples/starter/runtime.example.yaml");
        // The issuer uses discovery. Keep every other reference on the environment provider.
        runtime["secretProviders"] = json!({"environment": {}});
        runtime["database"]["runtimeUrlRef"] = json!("secret:env/RUNTIME_URL");
        runtime["database"]["migrationUrlRef"] = json!("secret:env/MIGRATION_URL");
        runtime["audit"]["hashKeyRef"] = json!("secret:env/AUDIT_KEY");
        runtime["contentVerification"]["authorizationRef"] = json!("secret:env/VERIFIER_AUTH");
        runtime["destinations"]["hooks"]["owning-system-events"]["hmacSha256KeyRef"] =
            json!("secret:env/HOOK_KEY");
        assert!(validator.is_valid(&runtime));

        runtime["authentication"]["callContext"] = json!({
            "trustDomain": "https://session.example.test",
            "jwksSource": {"type": "static", "documentRef": "secret:file/session-context-jwks"}
        });
        let errors = validator
            .validate(&runtime)
            .expect_err("callContext requires secretProviders.file");
        let paths: Vec<_> = errors
            .map(|error| error.instance_path.to_string())
            .collect();
        assert_eq!(paths, ["/secretProviders"]);

        runtime["secretProviders"]["file"] = json!({"root": "/run/secrets/registry-documents"});
        assert!(validator.is_valid(&runtime));
    }

    #[test]
    fn runtime_schema_checks_mandate_bindings_and_their_limit() {
        let validator = config_validator(&runtime_documents().unwrap(), RUNTIME_SCHEMA_FILE);
        let mut runtime = example("examples/starter/runtime.example.yaml");
        runtime["authentication"]["callContext"] = json!({
            "trustDomain": "https://session.example.test",
            "jwksSource": {"type": "static", "documentRef": "secret:file/session-context-jwks"}
        });
        let binding = |index| {
            json!({
                "audience": format!("urn:register:{index}"),
                "baseUrl": "https://register.example.test",
                "tokenEndpoint": "https://identity.example.test/oauth2/token",
                "clientAssertionAudience": "https://identity.example.test",
                "clientId": "documents-mandate-check",
                "privateKeyRef": "secret:file/documents-mandate-check-private-jwk"
            })
        };
        runtime["mandateChecks"]["civil-register"] = binding(0);
        assert!(validator.is_valid(&runtime));

        let mut unknown = runtime.clone();
        unknown["mandateChecks"]["civil-register"]["statusPath"] = json!("/other");
        assert!(!validator.is_valid(&unknown), "accepted an unknown key");

        for index in 1..32 {
            runtime["mandateChecks"][format!("register-{index}")] = binding(index);
        }
        assert!(validator.is_valid(&runtime), "rejected 32 bindings");
        runtime["mandateChecks"]["other-register"] = binding(32);
        assert!(!validator.is_valid(&runtime), "accepted 33 bindings");
    }

    #[test]
    fn openapi_lists_every_operation_and_only_catalogued_problems() {
        let documents = openapi_documents().unwrap();
        assert_eq!(documents, openapi_documents().unwrap());
        let document = schema(&documents, OPENAPI_FILE);
        for operation in OPERATIONS {
            let entry = &document["paths"][operation.path][operation.method];
            assert_eq!(entry["operationId"], operation.operation_id);
        }
        let codes: Vec<&str> = document["components"]["schemas"]["Problem"]["properties"]["code"]
            ["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|code| code.as_str().unwrap())
            .collect();
        let catalogued: Vec<&str> = ProblemCode::ALL
            .iter()
            .map(|problem| problem.code())
            .collect();
        assert_eq!(codes, catalogued);
    }

    #[test]
    fn openapi_states_bearer_security_and_resolves_every_reference() {
        let document = schema(&openapi_documents().unwrap(), OPENAPI_FILE);
        assert_eq!(
            document["components"]["securitySchemes"]["bearer"]["scheme"],
            "bearer"
        );
        for operation in OPERATIONS {
            let entry = &document["paths"][operation.path][operation.method];
            let expected = if operation.authenticated {
                json!([{"bearer": []}])
            } else {
                json!([])
            };
            assert_eq!(entry["security"], expected, "{}", operation.operation_id);
            assert_eq!(
                entry["responses"].get("401").is_some(),
                operation.authenticated,
                "{}",
                operation.operation_id
            );
        }
        let mut references = Vec::new();
        collect_references(&document, &mut references);
        assert!(!references.is_empty());
        for reference in references {
            let name = reference
                .strip_prefix("#/components/schemas/")
                .unwrap_or_else(|| panic!("{reference} points outside the components"));
            assert!(
                document["components"]["schemas"].get(name).is_some(),
                "{reference} does not resolve"
            );
        }
    }

    fn collect_references(value: &Value, references: &mut Vec<String>) {
        match value {
            Value::Object(object) => {
                if let Some(Value::String(reference)) = object.get("$ref") {
                    references.push(reference.clone());
                }
                object
                    .values()
                    .for_each(|value| collect_references(value, references));
            }
            Value::Array(items) => items
                .iter()
                .for_each(|value| collect_references(value, references)),
            _ => {}
        }
    }

    #[test]
    fn the_erasure_route_states_why_it_takes_no_idempotency_key() {
        let openapi = schema(&openapi_documents().unwrap(), OPENAPI_FILE);
        let operation = &openapi["paths"][DOCUMENT_ERASURE_PATH]["post"];
        let description = operation["description"].as_str().unwrap();
        assert!(description.contains("Idempotency-Key"), "{description}");
        assert!(description.contains("repeat"), "{description}");
        let parameters = operation["parameters"].as_array().unwrap();
        assert!(!parameters
            .iter()
            .any(|parameter| parameter["name"] == "Idempotency-Key"));
    }

    #[test]
    fn operator_lists_state_their_filter_and_every_operator_route_its_scope() {
        let openapi = schema(&openapi_documents().unwrap(), OPENAPI_FILE);
        let states: Vec<Value> = WorkState::ALL
            .iter()
            .map(|state| json!(state.as_str()))
            .collect();
        for path in [
            OPERATOR_VERIFICATION_JOBS_PATH,
            OPERATOR_ERASURE_JOBS_PATH,
            OPERATOR_HOOK_DELIVERIES_PATH,
        ] {
            let operation = &openapi["paths"][path]["get"];
            let state = operation["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .find(|parameter| parameter["name"] == "state")
                .unwrap_or_else(|| panic!("{path} names no state filter"));
            assert_eq!(state["schema"]["enum"], Value::Array(states.clone()));
            assert!(operation["responses"].get("404").is_some(), "{path}");
        }
        for path in [
            OPERATOR_VERIFICATION_JOBS_PATH,
            OPERATOR_VERIFICATION_JOB_PATH,
            OPERATOR_ERASURE_JOBS_PATH,
            OPERATOR_ERASURE_JOB_PATH,
            OPERATOR_HOOK_DELIVERIES_PATH,
            OPERATOR_HOOK_DELIVERY_PATH,
        ] {
            let description = openapi["paths"][path]["get"]["description"]
                .as_str()
                .unwrap();
            assert!(description.contains("operatorProfiles"), "{path}");
            assert!(description.contains("resource.not-found"), "{path}");
            assert!(description.contains("no longer declares"), "{path}");
        }
        let delivery = openapi["paths"][OPERATOR_HOOK_DELIVERY_PATH]["get"]["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .find(|parameter| parameter["name"] == "deliveryId")
            .unwrap();
        assert!(delivery["schema"].get("format").is_none());
    }

    fn codes<'a>(operation: &'a Value, status: &str) -> Vec<&'a str> {
        operation["responses"][status]["content"]["application/problem+json"]["schema"]["allOf"][1]
            ["properties"]["code"]["enum"]
            .as_array()
            .unwrap_or_else(|| panic!("{} has no {status} answer", operation["operationId"]))
            .iter()
            .map(|code| code.as_str().unwrap())
            .collect()
    }

    #[test]
    fn only_listing_documents_discloses_a_refused_mandate() {
        let openapi = schema(&openapi_documents().unwrap(), OPENAPI_FILE);
        for path in [DOCUMENTS_PATH, DOCUMENT_PATH, DOCUMENT_CONTENT_PATH] {
            let operation = &openapi["paths"][path]["get"];
            if path == DOCUMENTS_PATH {
                assert_eq!(
                    codes(operation, "403"),
                    [
                        "acting-for.unsupported",
                        "mandate.refused",
                        "profile.not-authorized"
                    ]
                );
                assert_eq!(
                    codes(operation, "400"),
                    [
                        "call-context.invalid",
                        "call-context.required",
                        "request.invalid"
                    ]
                );
                assert!(operation["responses"].get("404").is_none());
            } else {
                assert_eq!(
                    codes(operation, "400"),
                    ["call-context.invalid", "call-context.required"],
                    "{path}"
                );
                assert_eq!(
                    codes(operation, "403"),
                    ["acting-for.unsupported", "profile.not-authorized"],
                    "{path}"
                );
                assert_eq!(codes(operation, "404"), ["resource.not-found"], "{path}");
            }
        }
    }

    #[test]
    fn all_three_document_reads_can_retry_an_unavailable_mandate_check() {
        let openapi = schema(&openapi_documents().unwrap(), OPENAPI_FILE);
        for path in [DOCUMENT_PATH, DOCUMENT_CONTENT_PATH, DOCUMENTS_PATH] {
            let operation = &openapi["paths"][path]["get"];
            assert_eq!(
                codes(operation, "503"),
                ["mandate.unavailable", "service.unavailable"],
                "{path}"
            );
            let retry = &operation["responses"]["503"]["headers"]["Retry-After"];
            assert_eq!(retry["required"], true, "{path}");
            assert_eq!(retry["schema"]["type"], "integer", "{path}");
        }
    }

    #[test]
    fn reservations_and_views_describe_an_optional_canonical_party_uuid() {
        let openapi = schema(&openapi_documents().unwrap(), OPENAPI_FILE);
        let schemas = &openapi["components"]["schemas"];
        let digest = format!("sha256:{}", "a".repeat(64));
        let request = json!({
            "policyId": "named-share", "custodian": {"subject": "citizen-1"},
            "expectedDigest": digest, "length": 10, "mediaType": "application/pdf"
        });
        let view = json!({
            "id": "document-1", "custodian": request["custodian"], "actions": [],
            "policy": {"id": "named-share", "version": "1", "digest": digest},
            "version": {
                "id": "version-1", "status": "ready", "reservedAt": "2026-01-01T00:00:00Z",
                "expectedDigest": digest, "length": 10, "mediaType": "application/pdf"
            }
        });
        let uuid = "3f6c1a52-8b7e-4d0a-9c15-2e4b7a9d6f10";
        for (name, mut body) in [("ReserveDocumentRequest", request), ("DocumentView", view)] {
            let party = &schemas[name]["properties"]["party"];
            assert_eq!(party["type"], "string", "{name}");
            assert_eq!(party["format"], "uuid", "{name}");
            let validator = jsonschema::JSONSchema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .compile(&json!({
                    "$ref": format!("#/components/schemas/{name}"),
                    "components": openapi["components"]
                }))
                .unwrap();
            assert!(validator.is_valid(&body), "{name} requires party");
            body["party"] = json!(uuid);
            assert!(validator.is_valid(&body), "{name} rejects a canonical UUID");
            for invalid in [
                Value::Null,
                json!(uuid.to_ascii_uppercase()),
                json!(uuid.replace('-', "")),
                json!(format!("{{{uuid}}}")),
                json!("not-a-uuid"),
            ] {
                body["party"] = invalid;
                assert!(
                    !validator.is_valid(&body),
                    "{name} accepts {}",
                    body["party"]
                );
            }
        }
        let visibility = schemas["DocumentView"]["properties"]["party"]["description"]
            .as_str()
            .unwrap();
        assert!(visibility.contains("reserving service"));
        assert!(visibility.contains("representative"));
        let page = schemas["DocumentPage"]["description"].as_str().unwrap();
        assert!(page.contains("selected party"));
        assert!(page.contains("mandate"));
    }

    #[test]
    fn represented_reads_describe_the_headers_session_supplies_without_requesting_them() {
        let openapi = schema(&openapi_documents().unwrap(), OPENAPI_FILE);
        for path in [DOCUMENTS_PATH, DOCUMENT_PATH, DOCUMENT_CONTENT_PATH] {
            let operation = &openapi["paths"][path]["get"];
            let description = operation["description"].as_str().unwrap_or_default();
            for term in [
                "Session",
                "Registry-Acting-For",
                "Txn-Token",
                "selected party",
                "never falls back",
                "Retry-After: 5",
            ] {
                assert!(description.contains(term), "{path} omits {term}");
            }
            assert!(
                !operation["parameters"].as_array().unwrap().iter().any(|p| {
                    matches!(
                        p["name"].as_str(),
                        Some("Registry-Acting-For" | "Txn-Token")
                    )
                }),
                "{path}"
            );
        }
    }

    #[test]
    fn other_routes_never_require_a_context_or_check_a_mandate() {
        let openapi = schema(&openapi_documents().unwrap(), OPENAPI_FILE);
        for route in OPERATIONS {
            let id = route.operation_id;
            if matches!(
                id,
                "listDocuments" | "readDocument" | "downloadDocumentVersion"
            ) {
                continue;
            }
            let operation = &openapi["paths"][route.path][route.method];
            if matches!(route.path, HEALTH_PATH | READY_PATH) {
                assert!(operation["responses"].get("400").is_none(), "{id}");
                assert!(operation["responses"].get("403").is_none(), "{id}");
                if route.path == HEALTH_PATH {
                    assert!(operation["responses"].get("503").is_none());
                    continue;
                }
            } else {
                let mut invalid = vec!["call-context.invalid"];
                if route.idempotent {
                    invalid.push("idempotency.key-invalid");
                }
                if route.paged || route.request != Payload::Empty {
                    invalid.push("request.invalid");
                }
                assert_eq!(codes(operation, "400"), invalid, "{id}");
                let mut forbidden = vec!["acting-for.unsupported", "profile.not-authorized"];
                if matches!(id, "reserveDocument" | "readDocumentReservationReceipt") {
                    forbidden.insert(1, "custody.not-permitted");
                }
                assert_eq!(codes(operation, "403"), forbidden, "{id}");
            }
            assert_eq!(codes(operation, "503"), ["service.unavailable"], "{id}");
        }
    }

    #[test]
    fn operator_actions_take_a_key_and_a_closed_body_and_answer_their_conflicts() {
        let openapi = schema(&openapi_documents().unwrap(), OPENAPI_FILE);
        for path in [
            OPERATOR_VERIFICATION_JOB_REPLAY_PATH,
            OPERATOR_VERIFICATION_JOB_DISCARD_PATH,
            OPERATOR_ERASURE_JOB_REPLAY_PATH,
            OPERATOR_ERASURE_JOB_DISCARD_PATH,
            OPERATOR_HOOK_DELIVERY_REPLAY_PATH,
            OPERATOR_HOOK_DELIVERY_DISCARD_PATH,
        ] {
            let operation = &openapi["paths"][path]["post"];
            let description = operation["description"].as_str().unwrap();
            assert!(description.contains("recoveryProfiles"), "{path}");
            assert!(description.contains("resource.not-found"), "{path}");
            assert!(operation["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .any(|parameter| parameter["name"] == "Idempotency-Key"
                    && parameter["required"] == true));
            assert_eq!(
                operation["requestBody"]["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/OperatorActionRequest"
            );
            assert!(operation["responses"].get("200").is_some(), "{path}");
            assert_eq!(
                codes(operation, "403"),
                ["acting-for.unsupported", "profile.not-authorized"]
            );
            assert_eq!(codes(operation, "404"), ["resource.not-found"]);
            let conflicts = codes(operation, "409");
            if path == OPERATOR_ERASURE_JOB_DISCARD_PATH {
                assert_eq!(conflicts, ["operator.erasure-discard-refused"]);
                continue;
            }
            for code in [
                "idempotency.key-reused",
                "operator.generation-mismatch",
                "operator.not-dead-lettered",
            ] {
                assert!(conflicts.contains(&code), "{path} {code}");
            }
            assert!(!conflicts.contains(&"operator.erasure-discard-refused"));
        }
        let request = &openapi["components"]["schemas"]["OperatorActionRequest"];
        assert_eq!(request["additionalProperties"], false);
        assert!(request["properties"].get("reason").is_none());
        assert_eq!(
            request["required"],
            serde_json::json!(["expectedGeneration", "reasonCode"])
        );
        assert_eq!(
            request["properties"]["reasonCode"]["$ref"],
            "#/components/schemas/OperatorReasonCode"
        );
        assert_eq!(
            request["properties"]["operatorReference"]["$ref"],
            "#/components/schemas/OperatorReference"
        );
        let codes = &openapi["components"]["schemas"]["OperatorReasonCode"];
        let spelled: Vec<&str> = codes["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .map(|code| code["const"].as_str().unwrap())
            .collect();
        let expected: Vec<&str> = registry_documents_core::OperatorReasonCode::ALL
            .iter()
            .map(|code| code.as_str())
            .collect();
        assert_eq!(spelled, expected);
        let reference = &openapi["components"]["schemas"]["OperatorReference"];
        assert_eq!(reference["minLength"], 1);
        assert_eq!(reference["maxLength"], 64);
        assert_eq!(reference["pattern"], "^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,63}$");
        assert!(openapi["components"]["schemas"]
            .get("TicketReference")
            .is_none());
        assert_eq!(request["properties"]["expectedGeneration"]["minimum"], 1);
        assert_eq!(
            openapi["components"]["schemas"]["Problem"]["properties"]["currentGeneration"]["type"],
            "integer"
        );
    }

    #[test]
    fn openapi_describes_exactly_the_routes_the_listener_serves() {
        let source = include_str!("http.rs");
        // The inline test module builds its own routers. Scan both sides of it
        // so any production registrations still take part in the comparison.
        let (before_tests, tests_and_rest) =
            source.split_once("\n#[cfg(test)]\nmod tests {\n").unwrap();
        let (_, after_tests) = tests_and_rest.split_once("\n}\n").unwrap();
        // A registration rustfmt wraps puts its path on the next line, so the
        // path is the first argument after `.route(`, wherever it falls.
        let served: std::collections::BTreeSet<&str> = [before_tests, after_tests]
            .into_iter()
            .flat_map(|part| part.split(".route(").skip(1))
            .filter_map(|rest| rest.split(',').next())
            .map(str::trim)
            // The metrics listener is operator-private, not part of the API.
            .filter(|path| *path != "METRICS_PATH")
            .collect();
        let described: std::collections::BTreeSet<&str> = OPERATIONS
            .iter()
            .map(|operation| match operation.path {
                HEALTH_PATH => "HEALTH_PATH",
                READY_PATH => "READY_PATH",
                DOCUMENTS_PATH => "DOCUMENTS_PATH",
                RESERVATION_RECEIPTS_PATH => "RESERVATION_RECEIPTS_PATH",
                GRANT_RECEIPTS_PATH => "GRANT_RECEIPTS_PATH",
                RESERVATION_SETTLEMENTS_PATH => "RESERVATION_SETTLEMENTS_PATH",
                GRANT_SETTLEMENTS_PATH => "GRANT_SETTLEMENTS_PATH",
                DOCUMENT_PATH => "DOCUMENT_PATH",
                DOCUMENT_CONTENT_PATH => "DOCUMENT_CONTENT_PATH",
                DOCUMENT_GRANTS_PATH => "DOCUMENT_GRANTS_PATH",
                GRANTS_PATH => "GRANTS_PATH",
                GRANT_PATH => "GRANT_PATH",
                DOCUMENT_ERASURE_PATH => "DOCUMENT_ERASURE_PATH",
                POLICIES_PATH => "POLICIES_PATH",
                UPLOAD_CONTENT_PATH => "UPLOAD_CONTENT_PATH",
                OPERATOR_VERIFICATION_JOBS_PATH => "OPERATOR_VERIFICATION_JOBS_PATH",
                OPERATOR_VERIFICATION_JOB_PATH => "OPERATOR_VERIFICATION_JOB_PATH",
                OPERATOR_ERASURE_JOBS_PATH => "OPERATOR_ERASURE_JOBS_PATH",
                OPERATOR_ERASURE_JOB_PATH => "OPERATOR_ERASURE_JOB_PATH",
                OPERATOR_HOOK_DELIVERIES_PATH => "OPERATOR_HOOK_DELIVERIES_PATH",
                OPERATOR_HOOK_DELIVERY_PATH => "OPERATOR_HOOK_DELIVERY_PATH",
                OPERATOR_VERIFICATION_JOB_REPLAY_PATH => "OPERATOR_VERIFICATION_JOB_REPLAY_PATH",
                OPERATOR_VERIFICATION_JOB_DISCARD_PATH => "OPERATOR_VERIFICATION_JOB_DISCARD_PATH",
                OPERATOR_ERASURE_JOB_REPLAY_PATH => "OPERATOR_ERASURE_JOB_REPLAY_PATH",
                OPERATOR_ERASURE_JOB_DISCARD_PATH => "OPERATOR_ERASURE_JOB_DISCARD_PATH",
                OPERATOR_HOOK_DELIVERY_REPLAY_PATH => "OPERATOR_HOOK_DELIVERY_REPLAY_PATH",
                OPERATOR_HOOK_DELIVERY_DISCARD_PATH => "OPERATOR_HOOK_DELIVERY_DISCARD_PATH",
                other => panic!("{other} is not a served path"),
            })
            .collect();
        assert_eq!(served, described);
    }

    #[test]
    fn event_schemas_are_deterministic_closed_and_one_per_trigger() {
        let first = event_documents().unwrap();
        assert_eq!(first, event_documents().unwrap());
        assert_eq!(first.len(), HookTrigger::ALL.len());
        for trigger in HookTrigger::ALL {
            let document = schema(&first, trigger.data_schema_file());
            assert_eq!(document["$id"], trigger.data_schema_id());
            assert_eq!(document["additionalProperties"], false);
            let mut published = document["properties"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<Vec<_>>();
            published.sort();
            let mut fields = trigger
                .fields()
                .iter()
                .map(|field| (*field).to_owned())
                .collect::<Vec<_>>();
            fields.sort();
            assert_eq!(published, fields, "{}", trigger.as_str());
        }
    }

    #[test]
    fn committed_documents_match_generated_bytes() {
        let generated = product().join("generated");
        for (directory, documents, example) in [
            (
                generated.join("runtime"),
                runtime_documents().unwrap(),
                "runtime-schema",
            ),
            (
                generated.join("project"),
                project_documents().unwrap(),
                "project-schema",
            ),
            (
                generated.join("events"),
                event_documents().unwrap(),
                "event-schemas",
            ),
            (generated.clone(), openapi_documents().unwrap(), "openapi"),
        ] {
            for (file, contents) in documents {
                assert_eq!(
                    std::fs::read_to_string(directory.join(file))
                        .unwrap_or_else(|_| panic!("the committed {file}")),
                    contents,
                    "regenerate with the {example} example"
                );
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Fixed names of the Document Store artifacts and HTTP wire contract.

/// apiVersion of the operator runtime configuration document.
pub const DOCUMENTS_RUNTIME_API_VERSION: &str =
    "id.registrystack.org/formats/documents/runtime/v1alpha1";

/// Kind of the operator runtime configuration document.
pub const DOCUMENTS_RUNTIME_KIND: &str = "DocumentsRuntimeConfig";

/// apiVersion of the authored project document, `documents.yaml`.
pub const DOCUMENTS_PROJECT_API_VERSION: &str =
    "id.registrystack.org/formats/documents/project/v1alpha2";

/// Kind of the authored project document.
pub const DOCUMENTS_PROJECT_KIND: &str = "DocumentsProject";

/// apiVersion of the report every `documentsctl` command writes as JSON.
pub const DOCUMENTS_CTL_REPORT_API_VERSION: &str =
    "id.registrystack.org/formats/documents/ctl-report/v1alpha1";

/// Kind of the report every `documentsctl` command writes as JSON.
pub const DOCUMENTS_CTL_REPORT_KIND: &str = "DocumentsCtlReport";

/// File name of the authored project document inside a project directory
/// and inside `package.root`.
pub const PROJECT_FILE: &str = "documents.yaml";

/// File name of the runtime configuration JSON Schema.
pub const RUNTIME_SCHEMA_FILE: &str = "runtime.schema.json";

/// `$id` of the runtime configuration JSON Schema.
pub const DOCUMENTS_RUNTIME_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/documents/runtime/runtime.v1alpha1.schema.json";

/// File name of the project JSON Schema.
pub const PROJECT_SCHEMA_FILE: &str = "project.schema.json";

/// `$id` of the project JSON Schema.
pub const DOCUMENTS_PROJECT_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/documents/project/project.v1alpha2.schema.json";

/// `$id` of the data schema of a `document-version.ready` event.
pub const DOCUMENT_VERSION_READY_EVENT_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/documents/events/document-version-ready.v1alpha1.schema.json";

/// File name of the data schema of a `document-version.ready` event.
pub const DOCUMENT_VERSION_READY_EVENT_SCHEMA_FILE: &str = "document-version-ready.schema.json";

/// `$id` of the data schema of a `document-version.rejected` event.
pub const DOCUMENT_VERSION_REJECTED_EVENT_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/documents/events/document-version-rejected.v1alpha1.schema.json";

/// File name of the data schema of a `document-version.rejected` event.
pub const DOCUMENT_VERSION_REJECTED_EVENT_SCHEMA_FILE: &str =
    "document-version-rejected.schema.json";

/// `$id` of the data schema of a `document-grant.changed` event.
pub const DOCUMENT_GRANT_CHANGED_EVENT_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/documents/events/document-grant-changed.v1alpha1.schema.json";

/// File name of the data schema of a `document-grant.changed` event.
pub const DOCUMENT_GRANT_CHANGED_EVENT_SCHEMA_FILE: &str = "document-grant-changed.schema.json";

/// URN prefix of the `source` of every event a Document Store emits; the
/// project id follows it.
pub const DOCUMENTS_EVENT_SOURCE_PREFIX: &str = "urn:registrystack:documents:";

/// Base of every Document Store problem type URI.
pub const DOCUMENTS_PROBLEM_TYPE_BASE: &str =
    "https://id.registrystack.org/problems/registry-documents/";

// HTTP wire names the runtime and every client share. They live here, beside
// the artifact names, because they are contract: a route that moves strands
// every caller at once.

/// Unauthenticated liveness route on the listener.
pub const HEALTH_PATH: &str = "/health";
/// Unauthenticated readiness route on the listener: the database and the
/// audit destination answer.
pub const READY_PATH: &str = "/ready";
/// The route that reserves and lists documents.
pub const DOCUMENTS_PATH: &str = "/v1/documents";
/// Read the result of a reservation under the original caller's key and body.
pub const RESERVATION_RECEIPTS_PATH: &str = "/v1/document-reservation-receipts";
/// Read an issuance under the original caller, document, key and body.
pub const GRANT_RECEIPTS_PATH: &str = "/v1/documents/{documentId}/grant-receipts";
/// Close the key of a reservation, or read what it reserved.
pub const RESERVATION_SETTLEMENTS_PATH: &str = "/v1/document-reservation-settlements";
/// Close the key of an issuance, or read the grant it issued.
pub const GRANT_SETTLEMENTS_PATH: &str = "/v1/documents/{documentId}/grant-settlements";
/// The route that reads one document.
pub const DOCUMENT_PATH: &str = "/v1/documents/{documentId}";
/// The route that releases the content of one document version.
pub const DOCUMENT_CONTENT_PATH: &str = "/v1/documents/{documentId}/versions/{versionId}/content";
/// The route an upload's content is sent to.
pub const UPLOAD_CONTENT_PATH: &str = "/v1/uploads/{uploadId}/content";
/// The route that issues and lists the grants of one document.
pub const DOCUMENT_GRANTS_PATH: &str = "/v1/documents/{documentId}/grants";
/// The route that lists the grants naming the caller.
pub const GRANTS_PATH: &str = "/v1/document-grants";
/// The route that revokes one grant.
pub const GRANT_PATH: &str = "/v1/document-grants/{grantId}";
/// The route a custodian asks for a document's erasure on.
pub const DOCUMENT_ERASURE_PATH: &str = "/v1/documents/{documentId}/erasure";
/// The route that lists the policies the caller may place documents under.
pub const POLICIES_PATH: &str = "/v1/document-policies";
/// The route that lists the content verification jobs of the policies the
/// caller operates.
pub const OPERATOR_VERIFICATION_JOBS_PATH: &str = "/v1/operator/verification-jobs";
/// The route that reads the content verification job of one version.
pub const OPERATOR_VERIFICATION_JOB_PATH: &str = "/v1/operator/verification-jobs/{versionId}";
/// The route that lists the erasure jobs of the policies the caller
/// operates.
pub const OPERATOR_ERASURE_JOBS_PATH: &str = "/v1/operator/erasure-jobs";
/// The route that reads the erasure job of one version.
pub const OPERATOR_ERASURE_JOB_PATH: &str = "/v1/operator/erasure-jobs/{versionId}";
/// The route that lists the hook deliveries of the policies the caller
/// operates.
pub const OPERATOR_HOOK_DELIVERIES_PATH: &str = "/v1/operator/hook-deliveries";
/// The route that reads one hook delivery.
pub const OPERATOR_HOOK_DELIVERY_PATH: &str = "/v1/operator/hook-deliveries/{eventId}/{deliveryId}";
/// The route that returns one dead-lettered verification job to pending.
pub const OPERATOR_VERIFICATION_JOB_REPLAY_PATH: &str =
    "/v1/operator/verification-jobs/{versionId}/replay";
/// The route that ends one dead-lettered verification job for good.
pub const OPERATOR_VERIFICATION_JOB_DISCARD_PATH: &str =
    "/v1/operator/verification-jobs/{versionId}/discard";
/// The route that returns one dead-lettered erasure job to pending.
pub const OPERATOR_ERASURE_JOB_REPLAY_PATH: &str = "/v1/operator/erasure-jobs/{versionId}/replay";
/// The route that refuses to end an erasure job: an owed erasure is never
/// abandoned.
pub const OPERATOR_ERASURE_JOB_DISCARD_PATH: &str = "/v1/operator/erasure-jobs/{versionId}/discard";
/// The route that returns one dead-lettered hook delivery to pending.
pub const OPERATOR_HOOK_DELIVERY_REPLAY_PATH: &str =
    "/v1/operator/hook-deliveries/{eventId}/{deliveryId}/replay";
/// The route that ends one dead-lettered hook delivery for good.
pub const OPERATOR_HOOK_DELIVERY_DISCARD_PATH: &str =
    "/v1/operator/hook-deliveries/{eventId}/{deliveryId}/discard";

/// The header a creating request names its idempotency key in.
pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
/// The longest idempotency key accepted.
pub const MAXIMUM_IDEMPOTENCY_KEY_BYTES: usize = 256;

#[cfg(test)]
mod tests {
    use super::*;

    /// The names are contract: a change here is a product decision, never a
    /// formatting pass.
    #[test]
    fn fixed_names_are_pinned() {
        assert_eq!(
            DOCUMENTS_RUNTIME_API_VERSION,
            "id.registrystack.org/formats/documents/runtime/v1alpha1"
        );
        assert_eq!(DOCUMENTS_RUNTIME_KIND, "DocumentsRuntimeConfig");
        assert_eq!(
            DOCUMENTS_PROJECT_API_VERSION,
            "id.registrystack.org/formats/documents/project/v1alpha2"
        );
        assert_eq!(DOCUMENTS_PROJECT_KIND, "DocumentsProject");
        assert_eq!(
            DOCUMENTS_CTL_REPORT_API_VERSION,
            "id.registrystack.org/formats/documents/ctl-report/v1alpha1"
        );
        assert_eq!(DOCUMENTS_CTL_REPORT_KIND, "DocumentsCtlReport");
        assert_eq!(PROJECT_FILE, "documents.yaml");
        assert_eq!(RUNTIME_SCHEMA_FILE, "runtime.schema.json");
        assert_eq!(
            DOCUMENTS_RUNTIME_SCHEMA_ID,
            "https://id.registrystack.org/schemas/documents/runtime/runtime.v1alpha1.schema.json"
        );
        assert_eq!(PROJECT_SCHEMA_FILE, "project.schema.json");
        assert_eq!(
            DOCUMENTS_PROJECT_SCHEMA_ID,
            "https://id.registrystack.org/schemas/documents/project/project.v1alpha2.schema.json"
        );
        assert_eq!(
            DOCUMENTS_PROBLEM_TYPE_BASE,
            "https://id.registrystack.org/problems/registry-documents/"
        );
    }

    #[test]
    fn event_names_are_pinned() {
        assert_eq!(
            DOCUMENT_VERSION_READY_EVENT_SCHEMA_ID,
            "https://id.registrystack.org/schemas/documents/events/document-version-ready.v1alpha1.schema.json"
        );
        assert_eq!(
            DOCUMENT_VERSION_READY_EVENT_SCHEMA_FILE,
            "document-version-ready.schema.json"
        );
        assert_eq!(
            DOCUMENT_VERSION_REJECTED_EVENT_SCHEMA_ID,
            "https://id.registrystack.org/schemas/documents/events/document-version-rejected.v1alpha1.schema.json"
        );
        assert_eq!(
            DOCUMENT_VERSION_REJECTED_EVENT_SCHEMA_FILE,
            "document-version-rejected.schema.json"
        );
        assert_eq!(
            DOCUMENT_GRANT_CHANGED_EVENT_SCHEMA_ID,
            "https://id.registrystack.org/schemas/documents/events/document-grant-changed.v1alpha1.schema.json"
        );
        assert_eq!(
            DOCUMENT_GRANT_CHANGED_EVENT_SCHEMA_FILE,
            "document-grant-changed.schema.json"
        );
        assert_eq!(
            DOCUMENTS_EVENT_SOURCE_PREFIX,
            "urn:registrystack:documents:"
        );
    }

    #[test]
    fn http_wire_names_are_pinned() {
        assert_eq!(HEALTH_PATH, "/health");
        assert_eq!(READY_PATH, "/ready");
        assert_eq!(DOCUMENTS_PATH, "/v1/documents");
        assert_eq!(DOCUMENT_PATH, "/v1/documents/{documentId}");
        assert_eq!(
            DOCUMENT_CONTENT_PATH,
            "/v1/documents/{documentId}/versions/{versionId}/content"
        );
        assert_eq!(UPLOAD_CONTENT_PATH, "/v1/uploads/{uploadId}/content");
        assert_eq!(DOCUMENT_GRANTS_PATH, "/v1/documents/{documentId}/grants");
        assert_eq!(GRANTS_PATH, "/v1/document-grants");
        assert_eq!(GRANT_PATH, "/v1/document-grants/{grantId}");
        assert_eq!(DOCUMENT_ERASURE_PATH, "/v1/documents/{documentId}/erasure");
        assert_eq!(POLICIES_PATH, "/v1/document-policies");
        assert_eq!(
            OPERATOR_VERIFICATION_JOBS_PATH,
            "/v1/operator/verification-jobs"
        );
        assert_eq!(
            OPERATOR_VERIFICATION_JOB_PATH,
            "/v1/operator/verification-jobs/{versionId}"
        );
        assert_eq!(OPERATOR_ERASURE_JOBS_PATH, "/v1/operator/erasure-jobs");
        assert_eq!(
            OPERATOR_ERASURE_JOB_PATH,
            "/v1/operator/erasure-jobs/{versionId}"
        );
        assert_eq!(
            OPERATOR_HOOK_DELIVERIES_PATH,
            "/v1/operator/hook-deliveries"
        );
        assert_eq!(
            OPERATOR_HOOK_DELIVERY_PATH,
            "/v1/operator/hook-deliveries/{eventId}/{deliveryId}"
        );
        assert_eq!(
            OPERATOR_VERIFICATION_JOB_REPLAY_PATH,
            "/v1/operator/verification-jobs/{versionId}/replay"
        );
        assert_eq!(
            OPERATOR_VERIFICATION_JOB_DISCARD_PATH,
            "/v1/operator/verification-jobs/{versionId}/discard"
        );
        assert_eq!(
            OPERATOR_ERASURE_JOB_REPLAY_PATH,
            "/v1/operator/erasure-jobs/{versionId}/replay"
        );
        assert_eq!(
            OPERATOR_ERASURE_JOB_DISCARD_PATH,
            "/v1/operator/erasure-jobs/{versionId}/discard"
        );
        assert_eq!(
            OPERATOR_HOOK_DELIVERY_REPLAY_PATH,
            "/v1/operator/hook-deliveries/{eventId}/{deliveryId}/replay"
        );
        assert_eq!(
            OPERATOR_HOOK_DELIVERY_DISCARD_PATH,
            "/v1/operator/hook-deliveries/{eventId}/{deliveryId}/discard"
        );
        assert_eq!(IDEMPOTENCY_KEY_HEADER, "idempotency-key");
        assert_eq!(MAXIMUM_IDEMPOTENCY_KEY_BYTES, 256);
    }
}

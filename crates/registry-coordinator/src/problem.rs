// SPDX-License-Identifier: Apache-2.0

//! The closed problem vocabulary of Registry Coordinator.
//!
//! Every refusal the HTTP service answers is an RFC 9457 problem document
//! whose `code` is one of these values and whose `type` is that code under
//! [`PROBLEM_TYPE_BASE`], with each `.` read as a path separator. The
//! vocabulary is closed on purpose: a caller can enumerate every problem this
//! product can ever return, and a problem code outside this list is a defect,
//! not a compatibility event. A code joins the list in the same change that
//! first returns it.
//!
//! The runtime raises its own internal error codes, which `coordinatorctl`
//! reports and the service records; [`for_error`] is the one place that turns
//! an internal code into the public problem the service answers with. Several
//! internal spellings collapse into one public code where a caller has nothing
//! different to do about them.
//!
//! `authorization.refused` is deliberately absent: it is an audit reason
//! family used by other Registry Stack products, and audit reasons and problem
//! codes must not be conflated. Bearer refusals use `authentication.refused`
//! and `operation.not-authorized`. An unsupported party on an admitted
//! request answers `acting-for.unsupported`.
//!
//! `run.not-visible` answers every run the caller may not see, whether or not
//! the run exists, and whether its workflow lies outside the caller's policy or it
//! belongs to another caller, so the run routes are never an existence
//! oracle. `workflow.not-served` is answered only after the caller's policy has
//! already admitted a start of the named workflow, so it tells a caller nothing
//! about workflows outside its own policy.
//!
//! The `request.*` family carries the request-edge rejections (a route that
//! does not exist, a method the route refuses, a body too large or not JSON)
//! and the bounded-field refusals of the request itself, under this product's
//! own prefix exactly as Casework, Scheduling and Messaging do: no shared
//! platform problem prefix exists in the Registry Stack catalog.
//!
//! `audit.response-unavailable` is the one 503 after which the operation may
//! already have completed; a caller inspects the run before repeating it.

/// The problem type namespace of Registry Coordinator.
pub const PROBLEM_TYPE_BASE: &str = "https://id.registrystack.org/problems/registry-coordinator/";

pub const ACTING_FOR_UNSUPPORTED_PROBLEM: &str =
    registry_platform_oidc::call_context::ACTING_FOR_UNSUPPORTED_CODE;
pub const ADMISSION_HELD_PROBLEM: &str = "admission.held";
pub const ADMISSION_RECOVERY_ONLY_PROBLEM: &str = "admission.recovery-only";
pub const AUDIT_RESPONSE_UNAVAILABLE_PROBLEM: &str = "audit.response-unavailable";
pub const AUTHENTICATION_REFUSED_PROBLEM: &str = "authentication.refused";
pub const BINDING_CONFLICT_PROBLEM: &str = "binding.conflict";
pub const BINDING_LIVE_CONFLICT_PROBLEM: &str = "binding.live-conflict";
pub const CALL_CONTEXT_INVALID_PROBLEM: &str =
    registry_platform_oidc::call_context::CALL_CONTEXT_INVALID_CODE;
pub(crate) const CALL_CONTEXT_REQUIRED_PROBLEM: &str = "call-context.required";
pub const CHECK_NOT_WAITING_PROBLEM: &str = "check.not-waiting";
pub const DEFINITION_REFUSED_PROBLEM: &str = "definition.refused";
pub const DEPLOYMENT_ACTIVATION_CHANGED_PROBLEM: &str = "deployment.activation-changed";
pub const DEPLOYMENT_REFUSED_PROBLEM: &str = "deployment.refused";
pub const EVALUATION_UNCERTAIN_PROBLEM: &str = "evaluation.uncertain";
pub const EVENT_INVALID_PROBLEM: &str = "event.invalid";
pub const EVENT_TOO_LARGE_PROBLEM: &str = "event.too-large";
pub const EVENT_UNAUTHENTICATED_PROBLEM: &str = "event.unauthenticated";
pub const EXECUTION_HELD_PROBLEM: &str = "execution.held";
pub const WORKFLOW_NOT_SERVED_PROBLEM: &str = "workflow.not-served";
pub const WORKFLOW_REVISION_MISMATCH_PROBLEM: &str = "workflow.revision-mismatch";
pub const IDEMPOTENCY_KEY_INVALID_PROBLEM: &str = "idempotency.key-invalid";
pub const IDEMPOTENCY_KEY_REUSED_PROBLEM: &str = "idempotency.key-reused";
pub const INPUT_INVALID_PROBLEM: &str = "input.invalid";
pub const MUTATION_UNCERTAIN_PROBLEM: &str = "mutation.uncertain";
pub const OPERATION_NOT_AUTHORIZED_PROBLEM: &str = "operation.not-authorized";
pub const RECEIPT_EXPIRED_PROBLEM: &str = "receipt.expired";
pub const RECONCILE_RACED_PROBLEM: &str = "reconcile.raced";
pub const RECONCILE_REFUSED_PROBLEM: &str = "reconcile.refused";
pub const RECONCILE_UNSUPPORTED_PROBLEM: &str = "reconcile.unsupported";
pub const REQUEST_ACTING_FOR_INVALID_PROBLEM: &str = "request.acting-for-invalid";
pub const REQUEST_BODY_TOO_LARGE_PROBLEM: &str = "request.body-too-large";
pub const REQUEST_INVALID_PROBLEM: &str = "request.invalid";
pub const REQUEST_LIMIT_OUT_OF_RANGE_PROBLEM: &str = "request.limit-out-of-range";
pub const REQUEST_METHOD_NOT_ALLOWED_PROBLEM: &str = "request.method-not-allowed";
pub const REQUEST_NOT_FOUND_PROBLEM: &str = "request.not-found";
pub const REQUEST_REASON_INVALID_PROBLEM: &str = "request.reason-invalid";
pub const REQUEST_RETENTION_INVALID_PROBLEM: &str = "request.retention-invalid";
pub const REQUEST_UNPROCESSABLE_PROBLEM: &str = "request.unprocessable";
pub const REQUEST_UNSUPPORTED_MEDIA_TYPE_PROBLEM: &str = "request.unsupported-media-type";
pub const RESTORE_HOLD_REQUIRED_PROBLEM: &str = "restore.hold-required";
pub const RESTORE_LEASE_INCOMPATIBLE_PROBLEM: &str = "restore.lease-incompatible";
pub const RESTORE_REVIEW_REQUIRED_PROBLEM: &str = "restore.review-required";
pub const RESTORE_UNRESOLVED_PROBLEM: &str = "restore.unresolved";
pub const RETRY_REFUSED_PROBLEM: &str = "retry.refused";
pub const RUN_CANCEL_REFUSED_PROBLEM: &str = "run.cancel-refused";
pub const RUN_DEFINITION_INCOMPATIBLE_PROBLEM: &str = "run.definition-incompatible";
pub const RUN_NOT_VISIBLE_PROBLEM: &str = "run.not-visible";
pub const RUN_PAYLOAD_ERASED_PROBLEM: &str = "run.payload-erased";
pub const RUNTIME_FAILURE_PROBLEM: &str = "runtime.failure";
pub const SERVICE_UNAVAILABLE_PROBLEM: &str = "service.unavailable";

/// Every problem code Registry Coordinator can return, in code-string order.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ProblemCode {
    ActingForUnsupported,
    AdmissionHeld,
    AdmissionRecoveryOnly,
    AuditResponseUnavailable,
    AuthenticationRefused,
    BindingConflict,
    BindingLiveConflict,
    CallContextInvalid,
    CallContextRequired,
    CheckNotWaiting,
    DefinitionRefused,
    DeploymentActivationChanged,
    DeploymentRefused,
    EvaluationUncertain,
    EventInvalid,
    EventTooLarge,
    EventUnauthenticated,
    ExecutionHeld,
    IdempotencyKeyInvalid,
    IdempotencyKeyReused,
    InputInvalid,
    MutationUncertain,
    OperationNotAuthorized,
    ReceiptExpired,
    ReconcileRaced,
    ReconcileRefused,
    ReconcileUnsupported,
    RequestActingForInvalid,
    RequestBodyTooLarge,
    RequestInvalid,
    RequestLimitOutOfRange,
    RequestMethodNotAllowed,
    RequestNotFound,
    RequestReasonInvalid,
    RequestRetentionInvalid,
    RequestUnprocessable,
    RequestUnsupportedMediaType,
    RestoreHoldRequired,
    RestoreLeaseIncompatible,
    RestoreReviewRequired,
    RestoreUnresolved,
    RetryRefused,
    RunCancelRefused,
    RunDefinitionIncompatible,
    RunNotVisible,
    RunPayloadErased,
    RuntimeFailure,
    ServiceUnavailable,
    WorkflowNotServed,
    WorkflowRevisionMismatch,
}

impl ProblemCode {
    /// The complete closed vocabulary, in code-string order.
    pub const ALL: &'static [Self] = &[
        Self::ActingForUnsupported,
        Self::AdmissionHeld,
        Self::AdmissionRecoveryOnly,
        Self::AuditResponseUnavailable,
        Self::AuthenticationRefused,
        Self::BindingConflict,
        Self::BindingLiveConflict,
        Self::CallContextInvalid,
        Self::CallContextRequired,
        Self::CheckNotWaiting,
        Self::DefinitionRefused,
        Self::DeploymentActivationChanged,
        Self::DeploymentRefused,
        Self::EvaluationUncertain,
        Self::EventInvalid,
        Self::EventTooLarge,
        Self::EventUnauthenticated,
        Self::ExecutionHeld,
        Self::IdempotencyKeyInvalid,
        Self::IdempotencyKeyReused,
        Self::InputInvalid,
        Self::MutationUncertain,
        Self::OperationNotAuthorized,
        Self::ReceiptExpired,
        Self::ReconcileRaced,
        Self::ReconcileRefused,
        Self::ReconcileUnsupported,
        Self::RequestActingForInvalid,
        Self::RequestBodyTooLarge,
        Self::RequestInvalid,
        Self::RequestLimitOutOfRange,
        Self::RequestMethodNotAllowed,
        Self::RequestNotFound,
        Self::RequestReasonInvalid,
        Self::RequestRetentionInvalid,
        Self::RequestUnprocessable,
        Self::RequestUnsupportedMediaType,
        Self::RestoreHoldRequired,
        Self::RestoreLeaseIncompatible,
        Self::RestoreReviewRequired,
        Self::RestoreUnresolved,
        Self::RetryRefused,
        Self::RunCancelRefused,
        Self::RunDefinitionIncompatible,
        Self::RunNotVisible,
        Self::RunPayloadErased,
        Self::RuntimeFailure,
        Self::ServiceUnavailable,
        Self::WorkflowNotServed,
        Self::WorkflowRevisionMismatch,
    ];

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::ActingForUnsupported => ACTING_FOR_UNSUPPORTED_PROBLEM,
            Self::AdmissionHeld => ADMISSION_HELD_PROBLEM,
            Self::AdmissionRecoveryOnly => ADMISSION_RECOVERY_ONLY_PROBLEM,
            Self::AuditResponseUnavailable => AUDIT_RESPONSE_UNAVAILABLE_PROBLEM,
            Self::AuthenticationRefused => AUTHENTICATION_REFUSED_PROBLEM,
            Self::BindingConflict => BINDING_CONFLICT_PROBLEM,
            Self::BindingLiveConflict => BINDING_LIVE_CONFLICT_PROBLEM,
            Self::CallContextInvalid => CALL_CONTEXT_INVALID_PROBLEM,
            Self::CallContextRequired => CALL_CONTEXT_REQUIRED_PROBLEM,
            Self::CheckNotWaiting => CHECK_NOT_WAITING_PROBLEM,
            Self::DefinitionRefused => DEFINITION_REFUSED_PROBLEM,
            Self::DeploymentActivationChanged => DEPLOYMENT_ACTIVATION_CHANGED_PROBLEM,
            Self::DeploymentRefused => DEPLOYMENT_REFUSED_PROBLEM,
            Self::EvaluationUncertain => EVALUATION_UNCERTAIN_PROBLEM,
            Self::EventInvalid => EVENT_INVALID_PROBLEM,
            Self::EventTooLarge => EVENT_TOO_LARGE_PROBLEM,
            Self::EventUnauthenticated => EVENT_UNAUTHENTICATED_PROBLEM,
            Self::ExecutionHeld => EXECUTION_HELD_PROBLEM,
            Self::WorkflowNotServed => WORKFLOW_NOT_SERVED_PROBLEM,
            Self::WorkflowRevisionMismatch => WORKFLOW_REVISION_MISMATCH_PROBLEM,
            Self::IdempotencyKeyInvalid => IDEMPOTENCY_KEY_INVALID_PROBLEM,
            Self::IdempotencyKeyReused => IDEMPOTENCY_KEY_REUSED_PROBLEM,
            Self::InputInvalid => INPUT_INVALID_PROBLEM,
            Self::MutationUncertain => MUTATION_UNCERTAIN_PROBLEM,
            Self::OperationNotAuthorized => OPERATION_NOT_AUTHORIZED_PROBLEM,
            Self::ReceiptExpired => RECEIPT_EXPIRED_PROBLEM,
            Self::ReconcileRaced => RECONCILE_RACED_PROBLEM,
            Self::ReconcileRefused => RECONCILE_REFUSED_PROBLEM,
            Self::ReconcileUnsupported => RECONCILE_UNSUPPORTED_PROBLEM,
            Self::RequestActingForInvalid => REQUEST_ACTING_FOR_INVALID_PROBLEM,
            Self::RequestBodyTooLarge => REQUEST_BODY_TOO_LARGE_PROBLEM,
            Self::RequestInvalid => REQUEST_INVALID_PROBLEM,
            Self::RequestLimitOutOfRange => REQUEST_LIMIT_OUT_OF_RANGE_PROBLEM,
            Self::RequestMethodNotAllowed => REQUEST_METHOD_NOT_ALLOWED_PROBLEM,
            Self::RequestNotFound => REQUEST_NOT_FOUND_PROBLEM,
            Self::RequestReasonInvalid => REQUEST_REASON_INVALID_PROBLEM,
            Self::RequestRetentionInvalid => REQUEST_RETENTION_INVALID_PROBLEM,
            Self::RequestUnprocessable => REQUEST_UNPROCESSABLE_PROBLEM,
            Self::RequestUnsupportedMediaType => REQUEST_UNSUPPORTED_MEDIA_TYPE_PROBLEM,
            Self::RestoreHoldRequired => RESTORE_HOLD_REQUIRED_PROBLEM,
            Self::RestoreLeaseIncompatible => RESTORE_LEASE_INCOMPATIBLE_PROBLEM,
            Self::RestoreReviewRequired => RESTORE_REVIEW_REQUIRED_PROBLEM,
            Self::RestoreUnresolved => RESTORE_UNRESOLVED_PROBLEM,
            Self::RetryRefused => RETRY_REFUSED_PROBLEM,
            Self::RunCancelRefused => RUN_CANCEL_REFUSED_PROBLEM,
            Self::RunDefinitionIncompatible => RUN_DEFINITION_INCOMPATIBLE_PROBLEM,
            Self::RunNotVisible => RUN_NOT_VISIBLE_PROBLEM,
            Self::RunPayloadErased => RUN_PAYLOAD_ERASED_PROBLEM,
            Self::RuntimeFailure => RUNTIME_FAILURE_PROBLEM,
            Self::ServiceUnavailable => SERVICE_UNAVAILABLE_PROBLEM,
        }
    }

    /// Resolve a code string back to its variant, or `None` for any string
    /// outside the closed vocabulary.
    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|candidate| candidate.code() == code)
    }

    /// The HTTP status this problem answers with, pinned beside the
    /// vocabulary so the runtime emits one status per code.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::CallContextInvalid
            | Self::CallContextRequired
            | Self::EventInvalid
            | Self::IdempotencyKeyInvalid
            | Self::InputInvalid
            | Self::RequestActingForInvalid
            | Self::RequestInvalid
            | Self::RequestLimitOutOfRange
            | Self::RequestReasonInvalid
            | Self::RequestRetentionInvalid => 400,
            Self::AuthenticationRefused | Self::EventUnauthenticated => 401,
            Self::ActingForUnsupported | Self::OperationNotAuthorized => 403,
            Self::WorkflowNotServed | Self::RequestNotFound | Self::RunNotVisible => 404,
            Self::RequestMethodNotAllowed => 405,
            Self::AdmissionHeld
            | Self::AdmissionRecoveryOnly
            | Self::BindingConflict
            | Self::BindingLiveConflict
            | Self::CheckNotWaiting
            | Self::DefinitionRefused
            | Self::DeploymentActivationChanged
            | Self::DeploymentRefused
            | Self::EvaluationUncertain
            | Self::ExecutionHeld
            | Self::WorkflowRevisionMismatch
            | Self::IdempotencyKeyReused
            | Self::MutationUncertain
            | Self::ReceiptExpired
            | Self::ReconcileRaced
            | Self::ReconcileRefused
            | Self::ReconcileUnsupported
            | Self::RestoreHoldRequired
            | Self::RestoreLeaseIncompatible
            | Self::RestoreReviewRequired
            | Self::RestoreUnresolved
            | Self::RetryRefused
            | Self::RunCancelRefused
            | Self::RunDefinitionIncompatible
            | Self::RunPayloadErased => 409,
            Self::EventTooLarge | Self::RequestBodyTooLarge => 413,
            Self::RequestUnsupportedMediaType => 415,
            Self::RequestUnprocessable => 422,
            Self::RuntimeFailure => 500,
            Self::AuditResponseUnavailable | Self::ServiceUnavailable => 503,
        }
    }

    /// The fixed, value-free problem title. Titles and details carry no
    /// identifiers, workflow inputs, tokens or run data.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::ActingForUnsupported => "Acting for a party is unsupported",
            Self::AdmissionHeld => "Admissions held",
            Self::AdmissionRecoveryOnly => "Service admits no runs",
            Self::AuditResponseUnavailable => "Audited result unavailable",
            Self::AuthenticationRefused => "Authentication refused",
            Self::BindingConflict => "Connection settings changed",
            Self::BindingLiveConflict => "Live connection settings changed",
            Self::CallContextInvalid => "Invalid call context",
            Self::CallContextRequired => "Call context required",
            Self::CheckNotWaiting => "Step is not waiting",
            Self::DefinitionRefused => "Workflow definition refused",
            Self::DeploymentActivationChanged => "Active packages changed",
            Self::DeploymentRefused => "Deployment not serving",
            Self::EvaluationUncertain => "Evaluation outcome uncertain",
            Self::EventInvalid => "Event contract refused",
            Self::EventTooLarge => "Event too large",
            Self::EventUnauthenticated => "Event authentication refused",
            Self::ExecutionHeld => "Execution held",
            Self::WorkflowNotServed => "Workflow not served",
            Self::WorkflowRevisionMismatch => "Workflow revision mismatch",
            Self::IdempotencyKeyInvalid => "Idempotency key invalid",
            Self::IdempotencyKeyReused => "Idempotency key reused",
            Self::InputInvalid => "Start input invalid",
            Self::MutationUncertain => "Mutation outcome uncertain",
            Self::OperationNotAuthorized => "Operation not authorized",
            Self::ReceiptExpired => "Original receipt expired",
            Self::ReconcileRaced => "Run changed during reconciliation",
            Self::ReconcileRefused => "Reconciliation refused",
            Self::ReconcileUnsupported => "Reconciliation unsupported",
            Self::RequestActingForInvalid => "Invalid actor subject or party",
            Self::RequestBodyTooLarge => "Payload too large",
            Self::RequestInvalid => "Request invalid",
            Self::RequestLimitOutOfRange => "List limit out of range",
            Self::RequestMethodNotAllowed => "Method not allowed",
            Self::RequestNotFound => "Route not found",
            Self::RequestReasonInvalid => "Reason invalid",
            Self::RequestRetentionInvalid => "Retention request invalid",
            Self::RequestUnprocessable => "Request unprocessable",
            Self::RequestUnsupportedMediaType => "Unsupported media type",
            Self::RestoreHoldRequired => "Restore hold required",
            Self::RestoreLeaseIncompatible => "Held work incompatible",
            Self::RestoreReviewRequired => "Recovery review incomplete",
            Self::RestoreUnresolved => "Held work unresolved",
            Self::RetryRefused => "Retry refused",
            Self::RunCancelRefused => "Cancel refused",
            Self::RunDefinitionIncompatible => "Run definition unsupported",
            Self::RunNotVisible => "Run not visible",
            Self::RunPayloadErased => "Run payloads erased",
            Self::RuntimeFailure => "Coordinator runtime failure",
            Self::ServiceUnavailable => "Coordinator service unavailable",
        }
    }

    /// The fixed remediation sentence, value-free like the title.
    #[must_use]
    pub const fn detail(self) -> &'static str {
        match self {
            Self::ActingForUnsupported => {
                "This operation does not accept Registry-Acting-For or Registry-Acting-For-Actor headers."
            }
            Self::AdmissionHeld => {
                "Starts stay held after a restore until an operator releases the admission hold."
            }
            Self::AdmissionRecoveryOnly => {
                "This instance runs in recovery-only mode and admits no runs. Send starts to the ordinary service."
            }
            Self::AuditResponseUnavailable => {
                "The operation may have completed, but its audited result could not be released. Inspect the run before repeating the operation."
            }
            Self::AuthenticationRefused => {
                "The caller credential or completion signature is missing, invalid, or expired."
            }
            Self::BindingConflict => {
                "The run's original connection settings differ from this service's runtime configuration."
            }
            Self::BindingLiveConflict => {
                "Connection settings that runs in progress use differ from this service's runtime configuration."
            }
            Self::CallContextInvalid => "The call context could not be verified for this request.",
            Self::CallContextRequired => {
                "Starting this workflow requires a verified call context naming the party."
            }
            Self::CheckNotWaiting => "That step is not waiting.",
            Self::DefinitionRefused => {
                "The workflow's workflow definition, one of its mappings or one of its Transforms refused the request."
            }
            Self::DeploymentActivationChanged => {
                "An apply changed the active packages after this service started. Restart it with the runtime file that apply used."
            }
            Self::DeploymentRefused => {
                "The deployment's activation, runtime configuration or state key custody check failed."
            }
            Self::EvaluationUncertain => {
                "An evaluation may have completed at its provider, so the run is never evaluated again."
            }
            Self::EventInvalid => "The signed event must satisfy the accepted canonical envelope and typed event contract.",
            Self::EventTooLarge => "The signed event exceeds the event value profile: 131072 canonical bytes, 32 levels of nesting, 4096 values, 256 items per array, 256 members per object, and 16384 bytes per string. Have the producer project fewer or smaller fields into the event.",
            Self::EventUnauthenticated => "Send a fresh signed delivery from the exact configured source to its accepted trigger.",
            Self::ExecutionHeld => {
                "Execution is under restore hold until an operator releases it."
            }
            Self::WorkflowNotServed => "This deployment does not serve the named workflow.",
            Self::WorkflowRevisionMismatch => {
                "The expected workflow revision differs from the active revision or the original admission."
            }
            Self::IdempotencyKeyInvalid => {
                "Supply an Idempotency-Key header of 1 to 256 visible ASCII bytes."
            }
            Self::IdempotencyKeyReused => {
                "This request does not match the start recorded for this key. To recover the run, use the original caller, workflow, revision, input and idempotency key. If acting for a party, use the same actor and party. A new key can start a second run."
            }
            Self::InputInvalid => {
                "The start input does not satisfy the workflow's declared input schema and value bounds."
            }
            Self::MutationUncertain => {
                "A mutation may have completed at its provider, so the run never sends it again. Reconcile it when its operation offers a read-only receipt lookup; otherwise inspect or cancel the run."
            }
            Self::OperationNotAuthorized => {
                "The caller's policy does not allow this operation."
            }
            Self::ReceiptExpired => {
                "The original command's receipt can no longer be recovered. This is not evidence that the command was not sent."
            }
            Self::ReconcileRaced => {
                "The run's progress changed while it was being reconciled. Inspect it again."
            }
            Self::ReconcileRefused => {
                "Reconcile applies only to a held mutation with a prepared command, its original binding and no active lease."
            }
            Self::ReconcileUnsupported => {
                "The held operation has no original-result lookup."
            }
            Self::RequestActingForInvalid => {
                "For starter workflows, use a lowercase, hyphenated party UUID in the input and check the starter's token subject. For signed page context, check the person's subject. In either case, the subject must contain 1 to 512 visible ASCII characters."
            }
            Self::RequestBodyTooLarge => {
                "The request body exceeds the accepted size: 65536 bytes for a JSON request, or 1048576 bytes for a signed event delivery."
            }
            Self::RequestInvalid => "The request could not be read as a Coordinator request.",
            Self::RequestLimitOutOfRange => "The list limit must be between 1 and 100.",
            Self::RequestMethodNotAllowed => "The route exists but not for this method.",
            Self::RequestNotFound => "The requested route does not exist.",
            Self::RequestReasonInvalid => {
                "reasonCode must name a closed operator reason code, and operatorReference must satisfy the operator reference grammar when supplied or required."
            }
            Self::RequestRetentionInvalid => {
                "The retention cutoff must be in the past and the limit between 1 and 100."
            }
            Self::RequestUnprocessable => "The request body could not be processed.",
            Self::RequestUnsupportedMediaType => "The request body is not JSON.",
            Self::RestoreHoldRequired => {
                "This recovery action requires execution to be under restore hold."
            }
            Self::RestoreLeaseIncompatible => {
                "Held work no longer matches its protected definition or prepared command."
            }
            Self::RestoreReviewRequired => {
                "Execution history must be complete and the prior deployment fenced before recovery is reviewed."
            }
            Self::RestoreUnresolved => {
                "Held work remains unresolved, so the restore hold cannot be released."
            }
            Self::RetryRefused => {
                "Inspect the run again. Retry-same requires held work before its deadline, and any confirmed step, generation and code must still match. A command that may have arrived and is held with caller-changed, database-changed, repeat-too-late or send-record-missing goes again only when expected.code names that code: look at the receiver first. With send-record-unreadable it does not go again. Under a restore hold or a restore review nothing goes again: use reconcile, or look at the receiver and end the run."
            }
            Self::RunCancelRefused => {
                "Inspect the run again: any confirmed step, generation and hold must still match. Each check of a wait raises the generation, so inspect directly before the cancel. If they match, a review may still be open and this workflow has no onCancel route. Keep the run waiting, or withdraw the request in the service that holds it. A cancel with expected.checked needs a command in doubt, the attempt of the inspection and no running attempt. If an attempt still runs, wait until it ended, inspect the run and look at the receiver again. If the attempt changed, the command went out again, so look again too. If a receipt was found, the step is settled and the run goes on. A payout needs payment-provider and an answer of its Adapter, and nothing else takes payment-provider. A late decision needs reconcile."
            }
            Self::RunDefinitionIncompatible => {
                "This service's Coordinator version cannot interpret the run's pinned definition."
            }
            Self::RunNotVisible => "No run with this identifier is visible to the caller.",
            Self::RunPayloadErased => {
                "Retention erased this run's payloads, so it can no longer be retried or reconciled."
            }
            Self::RuntimeFailure => "Coordinator could not complete the request.",
            Self::ServiceUnavailable => {
                "A dependency of the Coordinator, such as its database, audit stream or token verifier, is unavailable. Try again after the service recovers."
            }
        }
    }
}

/// Expand a dotted problem code into its full problem type URI.
#[must_use]
pub fn type_uri(code: &str) -> String {
    format!("{PROBLEM_TYPE_BASE}{}", code.replace('.', "/"))
}

/// The public problem the HTTP service answers for an internal error code,
/// or `None` for a code the service never answers with. The service treats
/// `None` as a defect and answers `runtime.failure`; a unit test holds every
/// error code raised in this crate either to a problem here or to the list of
/// codes raised only by startup, worker and command-line paths.
pub(crate) fn for_error(code: &str) -> Option<ProblemCode> {
    Some(match code {
        "access.unauthenticated" => ProblemCode::AuthenticationRefused,
        "access.denied" => ProblemCode::OperationNotAuthorized,
        "access.unavailable"
        | "observation-unavailable"
        | "reminder-unanswered"
        | "store-unavailable"
        | "protected-state-unavailable"
        | "audit-unavailable" => ProblemCode::ServiceUnavailable,
        "audit-response-unavailable" => ProblemCode::AuditResponseUnavailable,
        ACTING_FOR_UNSUPPORTED_PROBLEM => ProblemCode::ActingForUnsupported,
        CALL_CONTEXT_INVALID_PROBLEM => ProblemCode::CallContextInvalid,
        CALL_CONTEXT_REQUIRED_PROBLEM => ProblemCode::CallContextRequired,
        "request.invalid" | "admission-invalid" | "case-reference-invalid" => {
            ProblemCode::RequestInvalid
        }
        "request.acting-for-invalid" => ProblemCode::RequestActingForInvalid,
        "request.body-too-large" => ProblemCode::RequestBodyTooLarge,
        "request.content-type-invalid" => ProblemCode::RequestUnsupportedMediaType,
        "list-limit-invalid" => ProblemCode::RequestLimitOutOfRange,
        "event-invalid" => ProblemCode::EventInvalid,
        "event-too-large" => ProblemCode::EventTooLarge,
        "event-unauthenticated" => ProblemCode::EventUnauthenticated,
        "reason-invalid"
        | "reason-code-invalid"
        | "reason-code-not-settled"
        | "reason-code-not-other"
        | "reason-outcome-reference-invalid"
        | "reason-notice-reference-invalid"
        | "reason-reference-invalid"
        | "reason-reference-required" => ProblemCode::RequestReasonInvalid,
        "retention-invalid" => ProblemCode::RequestRetentionInvalid,
        "run-absent" => ProblemCode::RunNotVisible,
        "workflow-absent" => ProblemCode::WorkflowNotServed,
        "input-invalid" | "definition.input" => ProblemCode::InputInvalid,
        "start-key-invalid" => ProblemCode::IdempotencyKeyInvalid,
        "start-conflict" => ProblemCode::IdempotencyKeyReused,
        "workflow-revision-mismatch" => ProblemCode::WorkflowRevisionMismatch,
        "recovery-only" => ProblemCode::AdmissionRecoveryOnly,
        "restore-admissions-held" => ProblemCode::AdmissionHeld,
        "restore-hold" => ProblemCode::ExecutionHeld,
        "restore-hold-required" => ProblemCode::RestoreHoldRequired,
        "restore-lease-incompatible" => ProblemCode::RestoreLeaseIncompatible,
        "restore-review-required" => ProblemCode::RestoreReviewRequired,
        "restore-unresolved" => ProblemCode::RestoreUnresolved,
        "retry-refused" => ProblemCode::RetryRefused,
        "cancel-refused" => ProblemCode::RunCancelRefused,
        "definition-refused" => ProblemCode::RunDefinitionIncompatible,
        "receipt-expired" => ProblemCode::ReceiptExpired,
        "evaluation-uncertain" => ProblemCode::EvaluationUncertain,
        "mutation-uncertain" | "reminder-uncertain" => ProblemCode::MutationUncertain,
        "payload-erased" => ProblemCode::RunPayloadErased,
        "binding-conflict" | "workflow-binding" => ProblemCode::BindingConflict,
        "live-binding-conflict" => ProblemCode::BindingLiveConflict,
        "reconcile-refused"
        | "reminder-refused"
        | "reminder-open"
        | "handover-refused"
        | "handover-closed"
        | "handover-call-uncertain"
        | "handover-reminder-uncertain"
        | "definition-invalid" => ProblemCode::ReconcileRefused,
        "reconciliation-unavailable" => ProblemCode::ReconcileUnsupported,
        "reconcile-raced" => ProblemCode::ReconcileRaced,
        "check-not-waiting" => ProblemCode::CheckNotWaiting,
        "activation-changed" => ProblemCode::DeploymentActivationChanged,
        "deployment.refused"
        | "state-key-custody"
        | "settings-not-applied"
        | "config.invalid-value"
        | "coordinator.deployment.configuration"
        | "coordinator.runtime.insecure-url"
        | "coordinator.runtime-config.refused" => ProblemCode::DeploymentRefused,
        "status-unavailable" | "run-state-invalid" | "list-workflow-invalid" => {
            ProblemCode::RuntimeFailure
        }
        "acting-for.unverified-source"
        | "coordinator.acting-for.unverified-source"
        | "acting-for.unsupported-operation"
        | "coordinator.acting-for.unsupported-operation" => ProblemCode::DefinitionRefused,
        code if code.starts_with("definition.")
            || code == "coordinator.definition.circular-reference"
            || code.starts_with("mapping.")
            || code.starts_with("transform.") =>
        {
            ProblemCode::DefinitionRefused
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, fs, path::Path};

    /// Error codes this crate raises only while starting the service, in the
    /// worker, or in `coordinatorctl`. None of them becomes an HTTP problem.
    const UNSERVED: &[&str] = &[
        "platform.activation.posture-mismatch",
        "access.configuration",
        "action-active-package",
        "action-active-packages-not-compared",
        "action-contracts-differ",
        "action-contracts-file",
        "action-contracts-not-compared",
        "action-runs-not-counted",
        "adapter.configuration",
        "coordinator.access.configuration",
        "coordinator.casework.project",
        "coordinator.cli.usage",
        "coordinator.command.usage",
        "coordinator.decision.configuration",
        "coordinator.dependencies.office-fact",
        "coordinator.external-http.configuration",
        "coordinator.event.configuration",
        "coordinator.evidence.unavailable",
        "coordinator.operation.contract-invalid",
        "coordinator.operation.proposal-action",
        "coordinator.output.busy",
        "coordinator.output.changed",
        "coordinator.output.draft",
        "coordinator.output.exists",
        "coordinator.output.file-system",
        "coordinator.output.interrupted",
        "coordinator.output.left",
        "coordinator.output.occupied",
        "coordinator.output.project",
        "coordinator.output.reviewed",
        "coordinator.output.unfinished",
        "coordinator.output.unused",
        "coordinator.output.write",
        "coordinator.project.lock-dependencies",
        "coordinator.workflow.package-mismatch",
        "calendar-invalid",
        "calendar-overflow",
        "case-reference-unanswered",
        "continuation-unconfirmed",
        "database-identity-invalid",
        "database-invalid",
        "database-tls-required",
        "database-version",
        "deployment-invalid",
        "deployment.workflow-live-runs",
        "deployment.workflow-unlisted",
        "development-peer",
        "identity.facts.issuer-required",
        "identity.facts.unknown-issuer",
        "lease-stale",
        "listener-unavailable",
        "namespace-invalid",
        "namespace-occupied",
        "output-unavailable",
        "package.refused",
        "pack.cases",
        "pack.contract",
        "pack.digest",
        "pack.inventory",
        "pack.model",
        "pack.pin",
        "pack.read",
        "pack.size",
        "procedure.activity",
        "procedure.binding",
        "procedure.cutoff",
        "procedure.draft",
        "procedure.handover",
        "procedure.join",
        "procedure.reminder",
        "procedure.work-list",
        "procedure.read",
        "procedure.size",
        "procedure.source",
        "project.init",
        "reminder-unconfirmed",
        "resolution-unconfirmed",
        "runtime-config-required",
        "runtime-config-unresolved",
        "scenario.bound",
        "scenario.branch",
        "scenario.call-input",
        "scenario.cancel-refused",
        "scenario.command",
        "scenario.expectation",
        "scenario.missing",
        "scenario.read",
        "scenario.receipt-expired",
        "scenario.recovery",
        "scenario.reminder-reply",
        "scenario.reply",
        "scenario.reply-output",
        "scenario.reply-step",
        "scenario.source-event",
        "scenario.source-input",
        "scenario.step",
        "scenario.wait",
        "scenario.wait-event",
        "scenario.wait-observation",
        "scenario.wait-step",
        "scenarios.unknown-reference",
        "schema-version",
        "service-invalid",
        "service-refused",
        "service-required",
        "service-unavailable",
        "signal-unavailable",
        "state-keys-invalid",
        "token-file-required",
        "token-invalid",
        "worker-unavailable",
        "workflow.types-refused",
    ];

    /// Every literal error code this crate's source raises, with the files
    /// that raise it: the first argument of `CoordinatorError::new` anywhere,
    /// and of the code-taking helpers that build a `CoordinatorError` in the
    /// store, definition, mapping, function and scenario modules.
    fn raised_codes() -> BTreeMap<String, Vec<String>> {
        fn visit(root: &Path, dir: &Path, found: &mut BTreeMap<String, Vec<String>>) {
            let mut entries: Vec<_> = fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            entries.sort();
            for path in entries {
                if path.is_dir() {
                    visit(root, &path, found);
                    continue;
                }
                if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                let file = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                // This module names the needles it scans for.
                if file == "problem.rs" {
                    continue;
                }
                let mut needles = vec!["CoordinatorError::new("];
                if file == "store.rs" || file.starts_with("store/") {
                    needles.push("refused(");
                }
                if file == "definition.rs" {
                    needles.extend(["fail(", "authored("]);
                }
                if file == "mapping_check.rs" {
                    needles.push("authored(");
                }
                if file == "functions.rs" {
                    needles.push("failure(");
                }
                if file == "scenarios.rs" {
                    needles.extend(["error(", "contract_error("]);
                }
                let text = fs::read_to_string(&path).unwrap();
                for needle in needles {
                    for (at, _) in text.match_indices(needle) {
                        let helper = needle != "CoordinatorError::new(";
                        let before = &text[..at];
                        let preceded_by_identifier = before
                            .chars()
                            .next_back()
                            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                        let trimmed_before = before.trim_end();
                        let preceded_by_path_or_method =
                            trimmed_before.ends_with("::") || trimmed_before.ends_with('.');
                        if helper && (preceded_by_identifier || preceded_by_path_or_method) {
                            continue;
                        }
                        let rest = text[at + needle.len()..].trim_start();
                        let Some(literal) = rest.strip_prefix('"') else {
                            continue;
                        };
                        let code = literal.split('"').next().unwrap().to_owned();
                        let files = found.entry(code).or_default();
                        if !files.contains(&file) {
                            files.push(file.clone());
                        }
                    }
                }
            }
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = BTreeMap::new();
        visit(&root, &root, &mut found);
        found
    }

    #[test]
    fn every_raised_error_code_answers_a_problem_or_is_never_served() {
        let raised = raised_codes();
        for code in [
            "access.unauthenticated",
            "run-absent",
            "definition.cycle",
            "scenario.reply",
        ] {
            assert!(raised.contains_key(code), "the scan missed {code}");
        }
        for (code, files) in &raised {
            assert!(
                for_error(code).is_some() || UNSERVED.contains(&code.as_str()),
                "{code} (raised in {files:?}) maps to no problem; map it in for_error, or list it in UNSERVED if no HTTP route can reach it"
            );
        }
        for code in UNSERVED {
            assert!(raised.contains_key(*code), "{code} is no longer raised");
            assert_eq!(for_error(code), None, "{code} is listed as never served");
        }
    }

    #[test]
    fn every_problem_is_reachable_from_an_internal_code_or_the_request_edge() {
        let edge = [
            ProblemCode::RequestMethodNotAllowed,
            ProblemCode::RequestNotFound,
            ProblemCode::RequestUnprocessable,
        ];
        let raised = raised_codes();
        for problem in ProblemCode::ALL {
            assert!(
                edge.contains(problem)
                    || raised.keys().any(|code| for_error(code) == Some(*problem)),
                "{} is never answered",
                problem.code()
            );
        }
    }

    #[test]
    fn unrelated_admission_errors_remain_request_invalid() {
        let problem = for_error("admission-invalid").unwrap();
        assert_eq!(problem.http_status(), 400);
        assert_eq!(problem.code(), "request.invalid");
    }

    #[test]
    fn duplicate_internal_spellings_collapse_into_one_public_code() {
        for (internal, public) in [
            ("access.unavailable", ProblemCode::ServiceUnavailable),
            ("store-unavailable", ProblemCode::ServiceUnavailable),
            (
                "protected-state-unavailable",
                ProblemCode::ServiceUnavailable,
            ),
            ("audit-unavailable", ProblemCode::ServiceUnavailable),
            ("input-invalid", ProblemCode::InputInvalid),
            ("definition.input", ProblemCode::InputInvalid),
            (
                "coordinator.definition.circular-reference",
                ProblemCode::DefinitionRefused,
            ),
            ("binding-conflict", ProblemCode::BindingConflict),
            ("workflow-binding", ProblemCode::BindingConflict),
            ("deployment.refused", ProblemCode::DeploymentRefused),
            ("state-key-custody", ProblemCode::DeploymentRefused),
            ("settings-not-applied", ProblemCode::DeploymentRefused),
            ("config.invalid-value", ProblemCode::DeploymentRefused),
            (
                "coordinator.runtime.insecure-url",
                ProblemCode::DeploymentRefused,
            ),
            (
                "acting-for.unverified-source",
                ProblemCode::DefinitionRefused,
            ),
            (
                "coordinator.acting-for.unverified-source",
                ProblemCode::DefinitionRefused,
            ),
            (
                "acting-for.unsupported-operation",
                ProblemCode::DefinitionRefused,
            ),
            (
                "coordinator.acting-for.unsupported-operation",
                ProblemCode::DefinitionRefused,
            ),
            ("mapping.branch", ProblemCode::DefinitionRefused),
            ("transform.arity", ProblemCode::DefinitionRefused),
            ("mutation-uncertain", ProblemCode::MutationUncertain),
        ] {
            assert_eq!(for_error(internal), Some(public), "{internal}");
        }
        assert_eq!(for_error("synthetic-unknown"), None);
    }

    #[test]
    fn the_vocabulary_is_complete_and_closed() {
        assert_eq!(ProblemCode::ALL.len(), 50);
        for code in ProblemCode::ALL {
            assert_eq!(ProblemCode::from_code(code.code()), Some(*code));
        }
        assert_eq!(ProblemCode::from_code("authorization.refused"), None);
        assert_eq!(ProblemCode::from_code("run-absent"), None);
        assert_eq!(ProblemCode::from_code(""), None);
        for (internal, public, status) in [
            ("event-invalid", ProblemCode::EventInvalid, 400),
            (
                "event-unauthenticated",
                ProblemCode::EventUnauthenticated,
                401,
            ),
            ("event-too-large", ProblemCode::EventTooLarge, 413),
        ] {
            assert_eq!(for_error(internal), Some(public));
            assert_eq!(public.http_status(), status);
        }
    }

    #[test]
    fn codes_are_listed_in_code_string_order() {
        let codes: Vec<&str> = ProblemCode::ALL.iter().map(|code| code.code()).collect();
        let mut sorted = codes.clone();
        sorted.sort_unstable();
        assert_eq!(codes, sorted);
    }

    #[test]
    fn codes_are_family_dot_kebab_case() {
        for code in ProblemCode::ALL {
            let (family, name) = code.code().split_once('.').expect("a family and a name");
            for part in [family, name] {
                assert!(!part.is_empty(), "{}", code.code());
                assert!(
                    part.bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte == b'-'),
                    "{}",
                    code.code()
                );
            }
        }
    }

    #[test]
    fn type_uris_expand_dots_into_path_segments() {
        assert_eq!(
            type_uri(RUN_NOT_VISIBLE_PROBLEM),
            "https://id.registrystack.org/problems/registry-coordinator/run/not-visible"
        );
        assert_eq!(
            type_uri(REQUEST_UNSUPPORTED_MEDIA_TYPE_PROBLEM),
            "https://id.registrystack.org/problems/registry-coordinator/request/unsupported-media-type"
        );
    }

    #[test]
    fn every_code_pins_a_status_title_and_detail() {
        let statuses = [400, 401, 403, 404, 405, 409, 410, 413, 415, 422, 500, 503];
        for code in ProblemCode::ALL {
            assert!(
                statuses.contains(&code.http_status()),
                "{}: {}",
                code.code(),
                code.http_status()
            );
            assert!(!code.title().is_empty(), "{}", code.code());
            assert!(!code.detail().is_empty(), "{}", code.code());
        }
    }

    async fn start_refusal(internal: &'static str, status: u16, code: &str) -> serde_json::Value {
        let error = crate::CoordinatorError::new(internal, "private-subject private-party");
        let response = crate::http::problem(error);
        assert_eq!(response.status().as_u16(), status);
        let bytes = axum::body::to_bytes(response.into_body(), 65_536)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], status);
        assert_eq!(body["code"], code);
        assert!(!body.to_string().contains("private-"));
        body
    }

    #[tokio::test]
    async fn acting_for_invalid_distinguishes_starter_and_signed_page_subjects() {
        let code = "request.acting-for-invalid";
        let body = start_refusal(code, 400, code).await;
        assert_ne!(body["title"], "Invalid starter subject or party");
        let detail = body["detail"].as_str().unwrap().to_ascii_lowercase();
        assert!(detail.contains("starter") && detail.contains("token"));
        assert!(detail.contains("party") && detail.contains("uuid"));
        assert!(detail.contains("lowercase") && detail.contains("hyphenated"));
        assert!(detail.contains("signed") && detail.contains("page") && detail.contains("context"));
        assert!(detail.contains("person") && detail.contains("subject"));
        assert!(detail.contains("1 to 512") && detail.contains("visible ascii"));
    }

    #[tokio::test]
    async fn key_reuse_can_conflict_on_revision_or_represented_pair_with_identical_input() {
        let body = start_refusal("start-conflict", 409, "idempotency.key-reused").await;
        let detail = body["detail"].as_str().unwrap().to_ascii_lowercase();
        assert!(!detail.contains("with different input"), "{detail}");
        for term in ["original", "workflow", "revision", "key", "input", "party"] {
            assert!(detail.contains(term), "missing {term}: {detail}");
        }
        assert!(
            detail.contains("caller") || detail.contains("owner") || detail.contains("identity")
        );
        assert!(detail.contains("actor") || detail.contains("person"));
    }

    /// The request-edge family pins the sibling products' statuses, so the
    /// runtime's edge and every client agree on what a rejected request
    /// looks like.
    #[test]
    fn the_request_edge_family_pins_the_sibling_statuses() {
        assert_eq!(ProblemCode::RequestInvalid.http_status(), 400);
        assert_eq!(ProblemCode::RequestNotFound.http_status(), 404);
        assert_eq!(ProblemCode::RequestMethodNotAllowed.http_status(), 405);
        assert_eq!(ProblemCode::RequestBodyTooLarge.http_status(), 413);
        assert_eq!(ProblemCode::RequestUnsupportedMediaType.http_status(), 415);
        assert_eq!(ProblemCode::RequestUnprocessable.http_status(), 422);
    }

    /// A run the caller may not see answers 404, not 403, so the run routes
    /// never confirm that another caller's run, or a run in a workflow outside
    /// the caller's policy, exists.
    #[test]
    fn an_invisible_run_answers_not_found() {
        assert_eq!(ProblemCode::RunNotVisible.http_status(), 404);
        assert_eq!(for_error("run-absent"), Some(ProblemCode::RunNotVisible));
        assert_eq!(ProblemCode::AuthenticationRefused.http_status(), 401);
        assert_eq!(ProblemCode::OperationNotAuthorized.http_status(), 403);
        assert_eq!(ProblemCode::ServiceUnavailable.http_status(), 503);
        assert_eq!(ProblemCode::AuditResponseUnavailable.http_status(), 503);
    }
}

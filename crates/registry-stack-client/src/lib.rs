//! Curated Rust client facade for Registry Stack products.
//!
//! Each product remains in its own module so route, authentication, error,
//! record, and verification contracts cannot be mistaken for one another.

pub mod breg {
    pub use registry_breg_client::{
        event_record_view, event_record_view_from_json, verify_hook_delivery,
        verify_hook_delivery_at, BRegAccessReason, BRegActionApplication, BRegActionBinding,
        BRegActionBounds, BRegActionContinuation, BRegActionDescriptor, BRegActionError,
        BRegActionInputBinding, BRegActionInputDescriptor, BRegActionInvocationRequest,
        BRegActionMode, BRegActionReceipt, BRegActionReferenceInputDescriptor,
        BRegActionResultEffectDescriptor, BRegActionResultReference, BRegActionReview,
        BRegActionTargetConditions, BRegActionTargetConditionsRequest, BRegActorStatement,
        BRegAvailability, BRegAvailabilityReason, BRegBatchBinding, BRegBatchBuilder,
        BRegBatchGetItem, BRegBatchGetProblem, BRegBatchOperation, BRegBatchReceipt,
        BRegBatchResult, BRegComplete, BRegContinuation, BRegContinuationProjection,
        BRegCreateBinding, BRegCreateRequest, BRegCreationRevision, BRegDirectWrite, BRegEtag,
        BRegEventRecordDescriptor, BRegEventRecordError, BRegEventRecordEvidence,
        BRegEventRecordView, BRegHookDelivery, BRegHookFreshness, BRegHookVerificationError,
        BRegIdempotencyKey, BRegIngestionChunk, BRegIngestionChunkReceipt,
        BRegIngestionReceiptBatch, BRegIngestionRunListQuery, BRegIngestionRunRequest,
        BRegListRequest, BRegLookupRequest, BRegMetadata, BRegMetadataOperation,
        BRegMetadataSelectionError, BRegMutationRequestError, BRegOperationKind, BRegPage,
        BRegPatchBinding, BRegPatchBuilder, BRegPatchRequest, BRegPreparedAction,
        BRegPreparedCreate, BRegPreparedProposal, BRegProbeStatus, BRegProblemCode, BRegProposal,
        BRegProposalAnswerRequest, BRegProposalApplication, BRegProposalAsk, BRegProposalAskAnswer,
        BRegProposalAskState, BRegProposalAskWant, BRegProposalAttachment,
        BRegProposalAttachmentValue, BRegProposalCollection, BRegProposalDecision,
        BRegProposalDecisionStatus, BRegProposalGetBinding, BRegProposalLink, BRegProposalPage,
        BRegProposalQuery, BRegProposalResultReference, BRegProposalReviewAnswer,
        BRegProposalReviewAnswerDocument, BRegProposalReviewAnswerDownload, BRegProposalReviewAsk,
        BRegProposalReviewBinding, BRegProposalReviewContext, BRegProposalReviewDocument,
        BRegProposalReviewHandoff, BRegProposalReviewHandoffReason, BRegProposalReviewHandoffState,
        BRegProposalReviewResult, BRegProposalReviewSubject, BRegProposalState, BRegProposalStatus,
        BRegProposalSubmission, BRegProposalSubmissionApplication, BRegProposalTarget,
        BRegProposalTurn, BRegProtocolFailure, BRegRawDocument, BRegRecordFormat,
        BRegRecordOptions, BRegRecoveryHint, BRegRequestError, BRegResponseMetadata,
        BRegStatisticalDatasetDescriptor, BRegStatisticalDimensionDescriptor,
        BRegStatisticalDisplay, BRegStatisticalMeasure, BRegStatisticalMeasureDescriptor,
        BRegVerifiedHookDelivery, BaseRegistryClient, BaseRegistryClientConfig,
        BaseRegistryClientError, PeerPolicy, PolicySelection, ReviewProgressCode, Uuid,
        BREG_INGESTION_CHUNK_ALGORITHM_VERSION, EVENT_RECORD_DESCRIPTOR_VERSION,
        EVENT_RECORD_VIEW_CONTRACT,
    };
}

pub mod casework {
    pub use registry_casework_client::{
        accepted_binding, review_submission_key_digest, submission_digest, timed_submission_digest,
        work_submission_digest, AbsenceInput, AbsenceList, AbsenceRecord, AbsencesQuery,
        AcceptedBindingValidation, AssignmentRequest, BearerToken, BootstrapDirectoryRequest,
        CalendarPolicy, CaseworkAuth, CaseworkClient, CaseworkClientConfig, CaseworkClientError,
        CaseworkComplete, CaseworkProblemCode, CaseworkProtocolFailure,
        CaseworkTaskAssertionSource, ClockNextEffect, ClockPolicy, ClockReassignment,
        ClockReminder, ClockRuntimeState, ClockStep, ClockStepAction, ClockStepInstant,
        CompletionDelivery, CompletionDeliveryPage, CompletionDeliveryQuery,
        CompletionDeliveryState, CompletionFailureClass, CompletionRedeliveryReason,
        CompletionRedeliveryRequest, ContentDigest, CorrectionInput, CorrectionRecipient,
        CorrectionRule, Decision, DecisionKind, DelegateRequest, DelegatedStaffReadAuth,
        Description, DirectoryMember, DirectoryResponse, DirectoryTargetPage,
        DirectoryTargetPurpose, DirectoryTargetsQuery, DirectoryTeamUpdateRequest, ElapsedDuration,
        EqualsPredicate, FollowUpInput, FollowUpReply, FollowUpRequest, FollowUpRule,
        FormalReturnPolicy, HolidaySetDocument, HolidaySetRevisionInput, HumanIdentity,
        HumanSourceCredential, IssuerPrincipal, OfficeControls, OneOfPredicate,
        OperatorReviewRequest, OperatorReviewRequestPage, OperatorReviewRequestQuery,
        OperatorReviewState, OwnReviewDecision, OwnReviewDecisionPage, OwnReviewDecisionQuery,
        Page, PageStatus, PeerPolicy, PolicyBinding, PolicySelection, PreviousReviewResult,
        QueueRecord, RequiredReviewAnswer, ReturnLimit, ReviewAcceptance,
        ReviewAccountabilityRecord, ReviewAnswerDocument, ReviewAnswerDownload, ReviewAnswerProof,
        ReviewAnswerReference, ReviewAnswerRole, ReviewAnswerSubmission, ReviewAsk, ReviewAskOnDue,
        ReviewAskState, ReviewAskWant, ReviewBoundAnswer, ReviewCancelRequest,
        ReviewCancelResponse, ReviewCardinality, ReviewCaseloadApplyRequest,
        ReviewCaseloadMoveRequest, ReviewCaseloadPreview, ReviewCaseloadResult, ReviewCaseloadTask,
        ReviewClockOccurrence, ReviewClockRecomputeApplyRequest, ReviewClockRecomputePreview,
        ReviewClockRecomputeRequest, ReviewClockRecomputeResult, ReviewClockRecomputeTask,
        ReviewClockState, ReviewCloseRequest, ReviewCompletion, ReviewCompletionType,
        ReviewContext, ReviewContextAnswer, ReviewContextAsk, ReviewContextCapability,
        ReviewContextContract, ReviewContextPolicy, ReviewContextProviderPolicy, ReviewCorrection,
        ReviewCorrectionItem, ReviewCorrections, ReviewCreateRequest, ReviewDecisionReceipt,
        ReviewDecisionType, ReviewFileSlot, ReviewFinding, ReviewFollowUp, ReviewFollowUps,
        ReviewGroupSnapshot, ReviewGroupWork, ReviewHistoryAudience, ReviewHistoryEntry,
        ReviewHistoryPage, ReviewMember, ReviewMutationErrorClass, ReviewNegativeDecisionMode,
        ReviewNoteRequest, ReviewPageQuery, ReviewPolicy, ReviewPolicyClosure,
        ReviewPolicyDependencies, ReviewProgressCode, ReviewPurpose, ReviewRequestAccepted,
        ReviewRequestLifecycle, ReviewRequestView, ReviewResubmissionPolicy, ReviewResult,
        ReviewResultFeedEntry, ReviewResultFeedPage, ReviewResultFile, ReviewResultObservation,
        ReviewResultResponse, ReviewResultStatus, ReviewReturnBinding, ReviewReturnProof,
        ReviewReturnSnapshot, ReviewRevisit, ReviewRoleAnswers, ReviewSourceBindingStatus,
        ReviewSourceProjection, ReviewStaffingQuery, ReviewStageAsksPolicy, ReviewStagePolicy,
        ReviewSubmissionClosure, ReviewSuccessor, ReviewTask, ReviewTaskAskRequest,
        ReviewTaskAsked, ReviewTaskContext, ReviewTaskContextData, ReviewTaskDecisionRequest,
        ReviewTaskDraft, ReviewTaskDraftInput, ReviewTaskFile, ReviewTaskFileStatus,
        ReviewTaskMarker, ReviewTaskOwnership, ReviewTaskPage, ReviewTaskSort, ReviewTaskState,
        ReviewValidationError, ReviewValidationReason, ReviewWork, ReviewWorkSubmission,
        RoutingCondition, RoutingPredicate, RoutingRule, SchedulingTaskPermission,
        SourceContextBinding, StaffingDiagnostic, StageClockAnchor, StageClockAnchorType,
        SubjectBinding, SubjectClockAnchor, SubjectClockAnchorType, SubmissionDigest,
        SupervisoryReviewTask, SupervisoryReviewTaskPage, SupervisoryReviewTaskQuery,
        SupervisoryReviewTaskState, TaskApprovalRequest, TaskAssertionResponse,
        TaskAuthorizationMode, TaskGrantBounds, TaskGrantList, TaskGrantRevocation,
        TaskGrantStatus, TaskGrantStatusDetails, TaskGrantView, TaskPermission,
        TaskTemplatePreview, TaskTemplatePreviews, TeamRecord, TimedReviewCancelResponse,
        TimedReviewCreateRequest, TimedReviewRequestAccepted, TimedReviewResult,
        TimedReviewResultResponse, TimedReviewResultStatus, Uuid, WorkingDays, WorkingDaysBefore,
        WorkingWeekday, HUMAN_SOURCE_CREDENTIAL_CONTRACT, MAXIMUM_REVIEW_CONSTRAINT_TITLE_CHARS,
        REVIEW_CLOSE_CONTRACT, REVIEW_CLOSE_HEADER, REVIEW_EXPIRY_CONTRACT, REVIEW_GROUP_CONTRACT,
        REVIEW_GROUP_HEADER, REVIEW_RETURN_CONTRACT, REVIEW_RETURN_HEADER,
        REVIEW_SUBMISSION_CLOSE_PATH, REVIEW_WORK_CONTRACT, REVIEW_WORK_HEADER,
        REVIEW_WORK_SUBMISSION_PATH,
    };
}

pub mod messaging {
    pub use registry_messaging_client::{
        settlement_binding, type_uri, AttemptOutcome, AttemptSummary, BearerToken, Channel,
        DirectContent, MessageDispatch, MessageLinks, MessageReceipt, MessageReport,
        MessageSettlement, MessageStatus, MessageView, MessagingClient, MessagingClientConfig,
        MessagingClientError, MessagingComplete, MessagingProtocolFailure, PeerPolicy, ProblemCode,
        Recipient, RenderedParts, SegmentCount, SmsEncoding, SubmitMessageRequest, TemplatePreview,
        TemplatePreviewRequest, TemplateReference, TransportKind, HEALTH_PATH,
        IDEMPOTENCY_KEY_HEADER, MAXIMUM_IDEMPOTENCY_KEY_BYTES, MAXIMUM_RETRY_AFTER_SECONDS,
        MESSAGES_PATH, MESSAGE_CANCEL_PATH, MESSAGE_PATH, MESSAGE_RECEIPT_PATH,
        MESSAGE_SETTLEMENT_PATH, MESSAGING_PROBLEM_TYPE_BASE, READY_PATH, TEMPLATE_PREVIEW_PATH,
    };
}

pub mod scheduling {
    pub use registry_scheduling_client::{
        render_icalendar, type_uri, AdditionalAllocationRequest, AdmissionRequest,
        AllocationDocument, AllocationRequirementDocument, AppointmentDocument,
        AppointmentHistoryEntryDocument, AppointmentStateDocument, AttendanceDocument,
        AttendanceState, AvailabilityEntry, AvailabilityPreviewDocument,
        AvailabilityPreviewRequest, AvailabilitySelection, BearerToken, BusyApplyOutcome,
        BusyApplyOutcomeKind, BusyCommitmentImpact, BusyCoverage, BusyImpactSummary,
        BusyIntervalInput, BusyReconciliationPreview, BusyReconciliationRequest,
        BusyRequestValidationError, BusySourceStatus, CalendarEvent, CalendarExportError,
        CancelAppointmentRequest, CreateAppointmentRequest, ExplainDocument, ExternalReference,
        HoldDocument, LocationDocument, ManagerSelection, OfferingDocument,
        OperationalAllocationDocument, OperationalAppointmentDocument, OperationalAppointmentQuery,
        OperationalTimeBasis, PageDocument, PartyCounts, PartyCountsRequirement, PartyReference,
        PartyReferenceRole, PeerPolicy, ProblemCode, RecordAttendanceRequest, ReminderDocument,
        RescheduleAppointmentRequest, ResourceDocument, SchedulingAuth, SchedulingClient,
        SchedulingClientConfig, SchedulingClientError, SchedulingComplete, SchedulingModeDocument,
        SchedulingProtocolFailure, SchedulingServiceDocument, ServiceDocument, TransportKind,
        WindowDocument, APPOINTMENTS_PATH, APPOINTMENT_RECEIPT_PATH, AVAILABILITY_EXPLAIN_PATH,
        AVAILABILITY_PATH, AVAILABILITY_PREVIEW_PATH, BUSY_SOURCE_APPLY_PATH,
        BUSY_SOURCE_PREVIEW_PATH, CURSOR_QUERY_PARAMETER, HOLDS_PATH, IDEMPOTENCY_KEY_HEADER,
        LIMIT_QUERY_PARAMETER, LOCATIONS_PATH, MAXIMUM_BOOKING_DURATION_MINUTES,
        MAXIMUM_CALENDAR_EVENTS, MAXIMUM_IDEMPOTENCY_KEY_BYTES, OFFERINGS_PATH,
        OPERATIONAL_APPOINTMENTS_PATH, RESOURCES_PATH, SCHEDULING_PATH,
        SCHEDULING_PROBLEM_TYPE_BASE, SERVICES_PATH,
    };
}

pub mod discovery {
    pub use registry_discovery_client::{
        accept_service_selection, renew_unchanged_service_selection, AcceptedServiceSelection,
        DiscoveryClient, DiscoveryClientConfig, DiscoveryClientError, DiscoveryProblem,
        EvidenceResolutionContext, EvidenceSelectionRequest, EvidenceServiceQuery,
        EvidenceServiceSelection, MatchedCapability, PeerPolicy, SelectionRequest, ServiceKind,
        ServiceRecord, ServiceSearchResponse, ServiceSelection,
    };
}

pub mod evidence {
    pub use registry_evidence_client::{
        AssuranceProfile, AudienceScopedRequest, AudienceScopedResult, EvidenceClient,
        EvidenceClientConfig, EvidenceClientError, EvidenceRequestBatchItemSpec,
        EvidenceRequestBatchSpec, EvidenceRequestSpec, EvidenceResponseFormat,
        HolderBoundRequestSpec, HolderPublicKey, NonVerifyingEvidenceClient, PeerPolicy,
        PendingReinstatement, PendingReinstatementPage, PreparedEvidenceRequest,
        PreparedEvidenceRequestBatch, PreparedHolderBoundRequest, ProgressivePreparedRequest,
        RawEvidenceRequestBatchResponse, RawEvidenceResponse, RetainedEvidenceVerification,
        SelectorValue, StatusChangeReport, StatusEntryChange, SubjectBindingReceipt,
        SubjectContinuity, SubjectExpectations, SubjectRequest, TrustProfile, VerificationError,
        VerificationProfile, VerifiedAssertion, VerifiedAudienceScopedCredential,
        VerifiedAudienceScopedEvidence, VerifiedEvidence, VerifiedEvidenceRequestBatch,
    };
}

pub mod record {
    pub use registry_record::{
        RegistryRecord, RegistryRecordCollectionResponse, RegistryRecordDecodeError,
        RegistryRecordJsonLdContext, RegistryRecordMeta, RegistryRecordPageInfo,
        RegistryRecordRepresentation, RegistryRecordResponse, RegistryRecordSingleResponse,
        REGISTRY_RECORD_CONTEXT_IDENTIFIER, REGISTRY_RECORD_PROFILE_IDENTIFIER,
        REGISTRY_RECORD_SCHEMA_IDENTIFIER,
    };
}

pub mod auth {
    pub use registry_platform_httputil::client::{
        BearerToken, OAuthErrorCode, PrivateKeyJwt, PrivateKeyJwtConfig, StaticToken, TokenError,
        TokenProvider, MAXIMUM_TRUSTED_ROOT_CERTIFICATE_BUNDLE_BYTES,
    };
}

pub use registry_coordinator_client as coordinator;
pub use registry_render_client as render;

#[cfg(test)]
mod tests {
    use crate::breg::{BaseRegistryClientConfig, PeerPolicy};

    #[test]
    fn breg_config_uses_the_facade_peer_policy() {
        let _config = BaseRegistryClientConfig::new(
            "http://127.0.0.1:8080".parse().unwrap(),
            PeerPolicy::RefuseDevelopmentPeer,
        );
    }
}

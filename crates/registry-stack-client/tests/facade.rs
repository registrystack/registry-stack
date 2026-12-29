use registry_stack_client::{
    auth, booking, breg, casework, discovery, document_generation, evidence, notifications, record,
};

#[test]
fn facade_keeps_every_product_under_its_own_module() {
    fn names<T>() -> &'static str {
        std::any::type_name::<T>()
    }

    assert!(names::<breg::BaseRegistryClient>().contains("registry_breg_client"));
    assert!(names::<breg::BRegMetadataOperation>().contains("registry_breg_client"));
    assert!(names::<breg::BRegBatchGetItem>().contains("registry_breg_client"));
    assert!(names::<breg::BRegBatchGetProblem>().contains("registry_breg_client"));
    assert!(names::<breg::BRegProposalTarget>().contains("registry_breg_client"));
    assert_eq!(breg::Uuid::nil(), casework::Uuid::nil());
    assert!(names::<casework::CaseworkClient>().contains("registry_casework_client"));
    assert!(names::<notifications::NotificationsClient>().contains("registry_notifications_client"));
    assert!(names::<notifications::ProblemCode>().contains("registry_notifications_core"));
    assert!(names::<booking::BookingClient>().contains("registry_booking_client"));
    assert!(names::<booking::ProblemCode>().contains("registry_booking_core"));
    assert!(names::<document_generation::DocumentGenerationClient>()
        .contains("registry_document_generation_client"));
    assert_eq!(booking::BOOKING_PATH, "/v1/booking");
    assert!(names::<discovery::DiscoveryClient>().contains("registry_discovery_client"));
    assert!(names::<evidence::EvidenceClient>().contains("registry_evidence_client"));
    assert!(names::<evidence::StatusEntryChange>().contains("registry_evidence_client"));
    assert!(names::<evidence::PendingReinstatementPage>().contains("registry_evidence_client"));
    assert!(names::<record::RegistryRecord>().contains("registry_record"));
    assert!(names::<auth::BearerToken>().contains("registry_platform_httputil"));
}

#[test]
fn facade_names_the_shared_review_progress_code() {
    let code = breg::ReviewProgressCode::parse("initial-verification").unwrap();
    let code: casework::ReviewProgressCode = code;
    assert_eq!(code.as_str(), "initial-verification");
}

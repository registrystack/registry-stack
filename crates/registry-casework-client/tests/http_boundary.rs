use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::Router;
use registry_casework_client::{
    AbsencesQuery, AssignmentRequest, BearerToken, CaseworkAuth, CaseworkClient,
    CaseworkClientConfig, CaseworkClientError, CaseworkProblemCode, CaseworkProtocolFailure,
    ContentDigest, DelegateRequest, DirectoryTargetPurpose, DirectoryTargetsQuery, IssuerPrincipal,
    ReviewCancelRequest, ReviewCancelResponse, ReviewCaseloadApplyRequest,
    ReviewCaseloadMoveRequest, ReviewClockRecomputeApplyRequest, ReviewClockRecomputeRequest,
    ReviewContext, ReviewCreateRequest, ReviewHistoryAudience, ReviewNoteRequest,
    ReviewRequestAccepted, ReviewTaskContextData, ReviewTaskDraftInput, ReviewValidationReason,
    SourceContextBinding, SupervisoryReviewTaskQuery, SupervisoryReviewTaskState,
};
use registry_casework_core::{
    ReviewContextPolicy, ReviewNegativeDecisionMode, ReviewOutcomePolicy, ReviewOutcomeSettlement,
    ReviewPolicy, ReviewPublicReasonRule, ReviewPurpose, ReviewRetentionPolicy, ReviewStagePolicy,
    SubjectBinding, TaskApprovalRequest,
};
use serde_json::{json, Value};
use url::Url;
use uuid::Uuid;

const TRACEPARENT: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";
type HistoryObservations = Arc<Mutex<Vec<(String, HeaderMap)>>>;

fn direct_response_additions() -> Value {
    serde_json::from_str(include_str!("fixtures/direct-response-additions.json"))
        .expect("direct response fixtures")
}

#[tokio::test]
async fn separate_human_source_credential_is_explicit_per_call_and_never_retained() {
    let observations = Arc::new(Mutex::new(Vec::<(String, HeaderMap)>::new()));
    let app = Router::new()
        .route("/v1/review-tasks", get(capture_review_task_discovery))
        .with_state(observations.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let casework = BearerToken::new("casework-only-canary").expect("Casework token");
    let source = BearerToken::new("source-only-canary").expect("source token");
    let auth = CaseworkAuth::new(&casework, "staff").with_source_credential(
        registry_casework_client::HumanSourceCredential::new(&source, "source-reviewer"),
    );
    let debug = format!("{auth:?}");
    assert!(!debug.contains("casework-only-canary"));
    assert!(!debug.contains("source-only-canary"));
    client
        .review_tasks(auth, &Default::default())
        .await
        .expect("explicit separate source call");
    client
        .review_tasks(CaseworkAuth::new(&casework, "staff"), &Default::default())
        .await
        .expect("legacy next call");
    let observed = observations.lock().expect("observations");
    assert_eq!(observed.len(), 2);
    assert_eq!(
        observed[0].1["authorization"],
        "Bearer casework-only-canary"
    );
    assert_eq!(
        observed[0].1["registry-source-authorization"],
        "Bearer source-only-canary"
    );
    assert_eq!(observed[0].1["registry-source-profile"], "source-reviewer");
    assert!(!observed[1].1.contains_key("registry-source-authorization"));
    assert!(!observed[1].1.contains_key("registry-source-profile"));
    server.abort();
}

#[tokio::test]
async fn ordinary_nested_response_members_are_ignored() {
    let mut description = json!({
        "projectId": "client-fixture",
        "policyVersion": "1",
        "queues": [{"id": "reviews", "label": "Reviews", "futureQueueMember": true}],
        "reviewPolicies": [{
            "id": "registry-correction",
            "version": "1",
            "purpose": "approval",
            "context": {"mode": "submitted", "futureContextMember": true},
            "routing": [],
            "stages": [{
                "id": "review", "queue": "reviews", "decidingProfiles": ["staff"],
                "requiredApprovals": 1, "outcomes": ["approved"],
                "excludeInitiator": false, "excludePreviousStageReviewers": false,
                "publicProgressCode": "initial-verification",
                "futureStageMember": true
            }, {
                "id": "confirm", "queue": "reviews", "decidingProfiles": ["staff"],
                "requiredApprovals": 1, "excludeInitiator": false, "excludePreviousStageReviewers": false
            }],
            "retention": {
                "terminalRetentionDays": 30,
                "accountabilityRetentionDays": 30,
                "futureRetentionMember": true
            },
            "displaySchema": {"type": "object"},
            "outcomes": [{
                "id": "approved", "label": "Approve", "settlement": "approved",
                "reasonRequired": false, "publicReason": "optional",
                "futureOutcomeMember": true
            }, {
                "id": "rejected", "label": "Reject", "settlement": "rejected",
                "reasonRequired": true, "publicReason": "optional"
            }],
            "futurePolicyMember": true
        }],
        "contextProviders": [{
            "id": "registry", "capabilities": ["human-display"],
            "sourceNamespace": "registry", "deploymentRef": "registry-context",
            "futureProviderMember": true
        }],
        "calendars": [{
            "id": "business-days", "timezone": "UTC", "workingWeekdays": ["monday"],
            "holidaySet": "public-holidays", "futureCalendarMember": true
        }],
        "clocks": [],
        "futureDescriptionMember": {"safeToIgnore": true}
    });
    description["reviewPolicies"][0]["stages"][0]["asks"] = direct_response_additions()
        ["description"]["reviewPolicies"][0]["stages"][0]["asks"]
        .clone();
    let directory = json!({
        "revision": 3,
        "teams": [{
            "id": "reviewers",
            "members": [{
                "issuer": "https://issuer.example", "subject": "reviewer",
                "futureMemberMember": true
            }],
            "supervisors": [{
                "issuer": "https://issuer.example", "subject": "supervisor",
                "futureSupervisorMember": true
            }],
            "servedQueues": ["reviews"],
            "revision": 2,
            "futureTeamMember": true
        }],
        "futureDirectoryMember": true
    });
    let absences = json!({
        "directoryRevision": 3,
        "items": [{
            "absenceId": Uuid::from_u128(4),
            "person": {
                "issuer": "https://issuer.example", "subject": "reviewer",
                "futurePersonMember": true
            },
            "from": "2026-10-20T00:00:00Z",
            "until": "2026-10-21T00:00:00Z",
            "cover": {
                "issuer": "https://issuer.example", "subject": "cover",
                "futureCoverMember": true
            },
            "revision": 3,
            "futureAbsenceMember": true
        }],
        "futureListMember": true
    });
    let app = Router::new()
        .route(
            "/v1/casework",
            get(move || {
                let description = description.clone();
                async move { json_fixture_response(description) }
            }),
        )
        .route(
            "/v1/directory",
            get(move || {
                let directory = directory.clone();
                async move { json_fixture_response(directory) }
            }),
        )
        .route(
            "/v1/directory/absences",
            get(move || {
                let absences = absences.clone();
                async move { json_fixture_response(absences) }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    let returned = client
        .description(CaseworkAuth::new(&token, "staff"))
        .await
        .expect("description with additive members");
    assert_eq!(returned.value.review_policies[0].id, "registry-correction");
    let stages = &returned.value.review_policies[0].stages;
    assert_eq!(stages[0].outcomes, Some(vec!["approved".to_owned()]));
    let asks = stages[0].asks.as_ref().expect("stage ask policy");
    assert_eq!(
        asks.answer_within,
        Some(registry_casework_core::ElapsedDuration::Hours(1))
    );
    assert!(asks.pause_clocks);
    assert_eq!(
        stages[0]
            .public_progress_code
            .as_ref()
            .map(|code| code.as_str()),
        Some("initial-verification")
    );
    assert!(stages[1].public_progress_code.is_none());
    let returned = client
        .directory(CaseworkAuth::new(&token, "staff"))
        .await
        .expect("directory with additive members");
    assert_eq!(returned.value.teams[0].members[0].subject, "reviewer");
    let returned = client
        .absences(CaseworkAuth::new(&token, "staff"))
        .await
        .expect("absences with additive members");
    assert_eq!(returned.value.items[0].cover.subject, "cover");
    server.abort();
}

fn json_fixture_response(value: Value) -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        value.to_string(),
    )
}

#[tokio::test]
async fn review_policy_refuses_a_valid_snapshot_for_another_identifier() {
    let mut policy = ReviewPolicy {
        resubmission: Default::default(),
        correctable: Default::default(),
        required_answers: Default::default(),
        answer_roles: Default::default(),
        id: "returned-kind".to_owned(),
        label: None,
        version: "1".to_owned(),
        purpose: ReviewPurpose::Approval,
        context: ReviewContextPolicy::Submitted,
        routing: Vec::new(),
        stages: vec![ReviewStagePolicy {
            id: "review".to_owned(),
            label: None,
            public_progress_code: None,
            queue: "reviews".to_owned(),
            deciding_profiles: vec!["staff".to_owned()],
            required_approvals: 1,
            outcomes: None,
            negative_decisions: ReviewNegativeDecisionMode::Settle,
            asks: None,
            exclude_initiator: false,
            exclude_previous_stage_reviewers: false,
        }],
        clocks: Vec::new(),
        retention: ReviewRetentionPolicy {
            terminal_retention_days: 30,
            accountability_retention_days: 30,
        },
        display_schema: json!({
            "type":"object",
            "additionalProperties":false,
            "properties":{}
        }),
        result_schema: None,
        outcomes: approval_outcomes(),
    };
    let snapshot = fixture_closure(policy.clone());
    let app = Router::new()
        .route(
            "/v1/review-policies/requested-kind",
            get(review_policy_fixture_response),
        )
        .route(
            "/v1/review-policies/returned-kind",
            get(review_policy_fixture_response),
        )
        .with_state(serde_json::to_value(&snapshot).expect("snapshot JSON"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .review_policy(CaseworkAuth::new(&token, "staff"), "requested-kind")
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    // A valid older policy can be used without a timer. It cannot certify
    // an owner-enforced interval by itself.
    let auth = || CaseworkAuth::new(&token, "staff");
    client.review_policy(auth(), "returned-kind").await.unwrap();
    assert!(matches!(
        client.work_review_policy(auth(), "returned-kind").await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    assert!(matches!(
        client.closable_review_policy(auth(), "returned-kind").await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    assert!(matches!(
        client.timed_review_policy(auth(), "returned-kind").await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
    // Ordinary work support cannot certify the decision over a set.
    policy.stages[0].exclude_initiator = true;
    policy.display_schema["x-registry-office"] =
        json!({"procedure":"filing","step":"review","corrections":true});
    let corrections = fixture_closure(policy);
    for (closure, group, work_allowed, group_allowed) in [
        (&snapshot, None, true, false),
        (&snapshot, Some("unknown"), true, false),
        (&snapshot, Some("registry.review.group.v1"), true, true),
        (&corrections, None, false, false),
    ] {
        let reply = serde_json::to_value(closure).unwrap();
        let app = Router::new().route(
            "/v1/review-policies/returned-kind",
            get(move || async move {
                use registry_casework_client::{
                    REVIEW_CLOSE_CONTRACT, REVIEW_CLOSE_HEADER, REVIEW_WORK_CONTRACT,
                    REVIEW_WORK_HEADER,
                };
                let mut response = review_policy_fixture_response(State(reply))
                    .await
                    .into_response();
                let h = response.headers_mut();
                h.insert(REVIEW_CLOSE_HEADER, REVIEW_CLOSE_CONTRACT.parse().unwrap());
                h.insert(REVIEW_WORK_HEADER, REVIEW_WORK_CONTRACT.parse().unwrap());
                h.insert(
                    "registry-review-expiry",
                    registry_review_client::REVIEW_EXPIRY_CONTRACT
                        .parse()
                        .unwrap(),
                );
                if let Some(contract) = group {
                    h.insert("registry-review-group", contract.parse().unwrap());
                }
                response
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let peer = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
            Url::parse(&format!("http://{address}/")).unwrap(),
        ))
        .unwrap();
        assert_eq!(
            peer.work_review_policy(auth(), "returned-kind")
                .await
                .is_ok(),
            work_allowed
        );
        assert_eq!(
            peer.group_review_policy(auth(), "returned-kind")
                .await
                .is_ok(),
            group_allowed
        );
        server.abort();
    }
}

#[tokio::test]
async fn review_policy_refuses_unverified_governed_response_members() {
    let snapshot = fixture_closure(ReviewPolicy {
        resubmission: Default::default(),
        correctable: Default::default(),
        required_answers: Default::default(),
        answer_roles: Default::default(),
        id: "requested-kind".to_owned(),
        label: None,
        version: "1".to_owned(),
        purpose: ReviewPurpose::Approval,
        context: ReviewContextPolicy::Submitted,
        routing: Vec::new(),
        stages: vec![ReviewStagePolicy {
            id: "review".to_owned(),
            label: None,
            public_progress_code: None,
            queue: "reviews".to_owned(),
            deciding_profiles: vec!["staff".to_owned()],
            required_approvals: 1,
            outcomes: None,
            negative_decisions: ReviewNegativeDecisionMode::Settle,
            asks: None,
            exclude_initiator: false,
            exclude_previous_stage_reviewers: false,
        }],
        clocks: Vec::new(),
        retention: ReviewRetentionPolicy {
            terminal_retention_days: 30,
            accountability_retention_days: 30,
        },
        display_schema: json!({
            "type":"object",
            "additionalProperties":false,
            "properties":{}
        }),
        result_schema: None,
        outcomes: approval_outcomes(),
    });
    let mut response = serde_json::to_value(snapshot).expect("snapshot JSON");
    response["futureMember"] = json!({"safeToIgnore": true});
    response["identity"]["futureIdentityMember"] = json!(true);
    let app = Router::new()
        .route(
            "/v1/review-policies/requested-kind",
            get(review_policy_fixture_response),
        )
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .review_policy(CaseworkAuth::new(&token, "staff"), "requested-kind")
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn review_policy_refuses_duplicate_additive_response_members() {
    let snapshot = fixture_closure(ReviewPolicy {
        resubmission: Default::default(),
        correctable: Default::default(),
        required_answers: Default::default(),
        answer_roles: Default::default(),
        id: "requested-kind".to_owned(),
        label: None,
        version: "1".to_owned(),
        purpose: ReviewPurpose::Approval,
        context: ReviewContextPolicy::Submitted,
        routing: Vec::new(),
        stages: vec![ReviewStagePolicy {
            id: "review".to_owned(),
            label: None,
            public_progress_code: None,
            queue: "reviews".to_owned(),
            deciding_profiles: vec!["staff".to_owned()],
            required_approvals: 1,
            outcomes: None,
            negative_decisions: ReviewNegativeDecisionMode::Settle,
            asks: None,
            exclude_initiator: false,
            exclude_previous_stage_reviewers: false,
        }],
        clocks: Vec::new(),
        retention: ReviewRetentionPolicy {
            terminal_retention_days: 30,
            accountability_retention_days: 30,
        },
        display_schema: json!({
            "type":"object",
            "additionalProperties":false,
            "properties":{}
        }),
        result_schema: None,
        outcomes: approval_outcomes(),
    });
    let encoded = serde_json::to_string(&snapshot).expect("snapshot JSON");
    let response = format!(
        r#"{{"futureMember":true,"futureMember":false,{}"#,
        &encoded[1..]
    );
    let app = Router::new()
        .route(
            "/v1/review-policies/requested-kind",
            get(review_policy_raw_response),
        )
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .review_policy(CaseworkAuth::new(&token, "staff"), "requested-kind")
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

async fn review_policy_fixture_response(State(mut response): State<Value>) -> impl IntoResponse {
    enrich_tasks(&mut response);
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        response.to_string(),
    )
}

async fn review_policy_raw_response(State(response): State<String>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        response,
    )
}

#[tokio::test]
async fn review_create_refuses_an_accepted_binding_for_another_policy() {
    let digest = ContentDigest::for_bytes(b"submission");
    let request = ReviewCreateRequest {
        policy: registry_casework_client::PolicyBinding {
            id: "registry-correction".to_owned(),
            version: "1".to_owned(),
            digest: ContentDigest::for_bytes(b"expected-policy"),
        }
        .into(),
        subject: SubjectBinding {
            source: "registry".to_owned(),
            subject_type: "change-request".to_owned(),
            id: "proposal-7".to_owned(),
            version: "3".to_owned(),
            digest: ContentDigest::for_bytes(b"proposal-7"),
        },
        requester_reference: "proposal-7".to_owned(),
        title: None,
        initiator: None,
        changed_inputs: None,
        compared_submission_digest: None,
        work: None,
        context: ReviewContext::CurrentSource {
            binding: SourceContextBinding {
                reference: "proposal-7".to_owned(),
            },
        },
        result_constraints: None,
        first_submitted_at: None,
    };
    let response = json!({
        "requestId": Uuid::from_u128(7),
        "subject": request.subject.clone(),
        "policy": {
            "id": "another-review-kind",
            "version": "1",
            "digest": ContentDigest::for_bytes(b"another-review-kind")
        },
        "submissionDigest": digest.clone(),
    });
    let app = Router::new()
        .route("/v1/review-requests", post(review_create_fixture_response))
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .create_or_recover_review_request(
                CaseworkAuth::new(&token, "requester"),
                "submission-7",
                &request,
                &digest,
            )
            .await,
        Err(CaseworkClientError::Protocol {
            status: 201,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

async fn review_create_fixture_response(State(response): State<Value>) -> impl IntoResponse {
    (
        StatusCode::CREATED,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        response.to_string(),
    )
}

#[tokio::test]
async fn review_result_feed_refuses_unbounded_or_invalid_continuations() {
    let entry = json!({
        "eventId": Uuid::from_u128(8),
        "requestId": Uuid::from_u128(7),
        "resultId": Uuid::from_u128(99),
        "completedAt": "2026-09-19T00:00:00Z"
    });
    let cursor = Uuid::from_u128(8).to_string();
    let nil_identifiers = ["eventId", "requestId", "resultId"].map(|field| {
        let mut invalid_entry = entry.clone();
        invalid_entry[field] = json!(Uuid::nil());
        json!({"items": [invalid_entry, entry.clone()], "nextCursor": cursor})
    });
    let responses = Arc::new(Mutex::new(VecDeque::from([
        json!({"items": vec![entry.clone(); 100], "nextCursor": cursor}),
        json!({"items": vec![entry.clone(); 101]}),
        json!({"items": [], "nextCursor": ""}),
        json!({"items": [], "nextCursor": "x".repeat(4097)}),
        json!({"items": [], "nextCursor": "cursor\n8"}),
        json!({"items": [], "nextCursor": "not-an-event-uuid"}),
    ])));
    responses.lock().expect("responses").extend(nil_identifiers);
    let app = Router::new()
        .route(
            "/v1/review-results",
            get(review_result_feed_fixture_response),
        )
        .with_state(responses);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let query = registry_casework_client::ReviewPageQuery {
        cursor: None,
        limit: Some(100),
    };

    let boundary = client
        .review_results(CaseworkAuth::new(&token, "requester"), &query)
        .await
        .expect("bounded result feed page");
    assert_eq!(boundary.value.items.len(), 100);
    assert_eq!(boundary.value.items[0].event_id, Uuid::from_u128(8));
    assert_eq!(boundary.value.items[0].request_id, Uuid::from_u128(7));
    assert_eq!(boundary.value.items[0].result_id, Uuid::from_u128(99));
    assert_eq!(
        boundary.value.next_cursor,
        Some(Uuid::parse_str(&cursor).unwrap())
    );

    for _ in 0..8 {
        assert!(matches!(
            client
                .review_results(CaseworkAuth::new(&token, "requester"), &query)
                .await,
            Err(CaseworkClientError::Protocol {
                status: 200,
                failure: CaseworkProtocolFailure::Body,
                trace_id: Some(ref trace_id),
            }) if trace_id == "0123456789abcdef0123456789abcdef"
        ));
    }
    server.abort();
}

async fn review_result_feed_fixture_response(
    State(responses): State<Arc<Mutex<VecDeque<Value>>>>,
) -> impl IntoResponse {
    let response = responses
        .lock()
        .expect("responses")
        .pop_front()
        .expect("fixture response");
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        response.to_string(),
    )
}

#[tokio::test]
async fn review_tasks_refuses_an_oversized_response_page() {
    let task = json!({
        "taskId": Uuid::from_u128(7),
        "requestId": Uuid::from_u128(9),
        "stageIndex": 0,
        "stageId": "review",
        "queue": "reviews",
        "revision": 1,
        "eligibleProfiles": ["staff"],
        "state": "open",
        "heldByCaller": false,
    });
    let app = Router::new()
        .route("/v1/review-tasks", get(review_task_fixture_response))
        .with_state(json!({"items": vec![task; 101]}));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .review_tasks(
                CaseworkAuth::new(&token, "staff"),
                &registry_casework_client::ReviewStaffingQuery {
                    queue: None,
                    ownership: None,
                    cursor: None,
                    limit: Some(100),
                    ..Default::default()
                },
            )
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn review_tasks_refuses_a_page_outside_the_requested_inbox() {
    let foreign_queue = json!({
        "taskId": Uuid::from_u128(7),
        "requestId": Uuid::from_u128(9),
        "stageIndex": 0,
        "stageId": "review",
        "queue": "intake",
        "revision": 1,
        "eligibleProfiles": ["staff"],
        "state": "open",
        "heldByCaller": false,
    });
    let foreign_profile = json!({
        "taskId": Uuid::from_u128(10),
        "requestId": Uuid::from_u128(9),
        "stageIndex": 0,
        "stageId": "review",
        "queue": "reviews",
        "revision": 1,
        "eligibleProfiles": ["supervisor"],
        "state": "open",
        "heldByCaller": false,
    });
    let app = Router::new()
        .route("/v1/review-tasks", get(review_task_fixture_response))
        .with_state(json!({"items": [foreign_queue, foreign_profile]}));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .review_tasks(
                CaseworkAuth::new(&token, "staff"),
                &registry_casework_client::ReviewStaffingQuery {
                    queue: Some("reviews".to_owned()),
                    ownership: None,
                    cursor: None,
                    limit: Some(100),
                    ..Default::default()
                },
            )
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn review_task_discovery_forwards_ownership_and_supervision_without_expanding_rows() {
    let observations = Arc::new(Mutex::new(Vec::<(String, HeaderMap)>::new()));
    let app = Router::new()
        .route("/v1/review-tasks", get(capture_review_task_discovery))
        .route(
            "/v1/review-tasks/supervision",
            get(capture_review_task_discovery),
        )
        .with_state(observations.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    client
        .review_tasks(
            CaseworkAuth::new(&token, "staff").with_source_profile("reviewer"),
            &registry_casework_client::ReviewStaffingQuery {
                queue: Some("reviews".to_owned()),
                ownership: Some(registry_casework_client::ReviewTaskOwnership::AssignedToMe),
                cursor: Some(Uuid::from_u128(7)),
                limit: Some(25),
                ..Default::default()
            },
        )
        .await
        .expect("reviewer discovery");
    let page = client
        .supervisory_review_tasks(
            CaseworkAuth::new(&token, "supervisor").with_source_profile("reviewer"),
            &SupervisoryReviewTaskQuery {
                queue: Some("reviews".to_owned()),
                request_id: Some(Uuid::from_u128(9)),
                cursor: Some(Uuid::from_u128(8)),
                limit: Some(10),
                ..Default::default()
            },
        )
        .await
        .expect("supervisory discovery");
    assert_eq!(page.value.items.len(), 1);
    assert_eq!(
        page.value.items[0].staffing_diagnostic,
        Some(registry_casework_client::StaffingDiagnostic::NoCoverAvailable)
    );
    assert_eq!(
        page.value.items[0].accountability_event_id,
        Some(Uuid::from_u128(11))
    );
    // The fixture always returns an open task matching both other filters.
    for (state, wire) in [
        (SupervisoryReviewTaskState::Open, "open"),
        (SupervisoryReviewTaskState::Held, "held"),
        (SupervisoryReviewTaskState::Decided, "decided"),
    ] {
        let result = client
            .supervisory_review_tasks(
                CaseworkAuth::new(&token, "supervisor"),
                &SupervisoryReviewTaskQuery {
                    queue: Some("reviews".to_owned()),
                    request_id: Some(Uuid::from_u128(9)),
                    state: Some(state),
                    ..Default::default()
                },
            )
            .await;
        assert_eq!(
            observations.lock().unwrap().last().unwrap().0,
            format!("/v1/review-tasks/supervision?queue=reviews&requestId=00000000-0000-0000-0000-000000000009&state={wire}&accessProfile=supervisor")
        );
        if state == SupervisoryReviewTaskState::Open {
            assert_eq!(
                result.expect("matching state").value.items,
                page.value.items
            );
        } else {
            assert!(matches!(
                result,
                Err(CaseworkClientError::Protocol {
                    status: 200,
                    failure: CaseworkProtocolFailure::Body,
                    ..
                })
            ));
        }
    }
    assert!(matches!(
        client
            .supervisory_review_tasks(
                CaseworkAuth::new(&token, "supervisor"),
                &SupervisoryReviewTaskQuery {
                    request_id: Some(Uuid::from_u128(10)),
                    ..Default::default()
                },
            )
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    assert!(matches!(
        client
            .supervisory_review_tasks(
                CaseworkAuth::new(&token, "supervisor"),
                &SupervisoryReviewTaskQuery {
                    queue: Some("leaky".to_owned()),
                    limit: Some(10),
                    ..Default::default()
                },
            )
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));

    let observations = observations.lock().expect("observations");
    assert_eq!(
        observations[0].0,
        "/v1/review-tasks?queue=reviews&ownership=assigned-to-me&sort=due&cursor=00000000-0000-0000-0000-000000000007&limit=25&accessProfile=staff"
    );
    assert_eq!(
        observations[1].0,
        "/v1/review-tasks/supervision?queue=reviews&requestId=00000000-0000-0000-0000-000000000009&cursor=00000000-0000-0000-0000-000000000008&limit=10&accessProfile=supervisor"
    );
    assert!(observations[1].1.get("registry-casework-profile").is_none());
    assert!(observations[1].1.get("registry-review-profile").is_none());
    assert_eq!(observations[1].1["registry-source-profile"], "reviewer");
    server.abort();
}

async fn capture_review_task_discovery(
    State(observations): State<HistoryObservations>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    observations
        .lock()
        .expect("observations")
        .push((uri.to_string(), headers));
    let body = if uri
        .query()
        .is_some_and(|query| query.contains("queue=leaky"))
    {
        json!({
            "items": [{
                "taskId": Uuid::from_u128(7),
                "requestId": Uuid::from_u128(9),
                "queue": "leaky",
                "revision": 2,
                "state": {"held": {"holder": {
                    "issuer": "https://issuer.example.test",
                    "subject": "reviewer",
                }}},
            }],
            "status": "complete",
        })
    } else if uri.path().ends_with("/supervision") {
        json!({
            "items": [{
                "taskId": Uuid::from_u128(7),
                "requestId": Uuid::from_u128(9),
                "queue": "reviews",
                "revision": 3,
                "state": "open",
                "staffingDiagnostic": "no-cover-available",
                "accountabilityEventId": Uuid::from_u128(11),
            }],
            "status": "complete",
        })
    } else {
        json!({"items": [], "status": "complete"})
    };
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        body.to_string(),
    )
}

#[tokio::test]
async fn review_note_refuses_a_response_for_another_request() {
    let requested_id = Uuid::from_u128(7);
    let app = Router::new()
        .route(
            "/v1/review-requests/{request}/notes",
            post(review_task_fixture_response),
        )
        .with_state(json!({
            "eventId": Uuid::from_u128(8),
            "requestId": Uuid::from_u128(9),
            "kind": "note",
            "detail": {"audience": "reviewers", "note": "Review note"},
            "occurredAt": "2026-09-20T00:00:00Z",
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .add_review_note(
                CaseworkAuth::new(&token, "staff"),
                requested_id,
                "note-7",
                &ReviewNoteRequest {
                    audience: ReviewHistoryAudience::Reviewers,
                    note: "Review note".to_owned(),
                },
            )
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn review_note_refuses_a_response_whose_event_is_not_a_note() {
    let requested_id = Uuid::from_u128(7);
    let app = Router::new()
        .route(
            "/v1/review-requests/{request}/notes",
            post(review_task_fixture_response),
        )
        .with_state(json!({
            "eventId": Uuid::from_u128(8),
            "requestId": requested_id,
            "taskId": Uuid::from_u128(11),
            "kind": "stage-advanced",
            "detail": {"audience": "reviewers", "note": "Review note"},
            "occurredAt": "2026-09-20T00:00:00Z",
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .add_review_note(
                CaseworkAuth::new(&token, "staff"),
                requested_id,
                "note-7",
                &ReviewNoteRequest {
                    audience: ReviewHistoryAudience::Reviewers,
                    note: "Review note".to_owned(),
                },
            )
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn review_note_refuses_a_response_whose_note_detail_was_substituted() {
    let requested_id = Uuid::from_u128(7);
    let app = Router::new()
        .route(
            "/v1/review-requests/{request}/notes",
            post(review_task_fixture_response),
        )
        .with_state(json!({
            "eventId": Uuid::from_u128(8),
            "requestId": requested_id,
            "kind": "note",
            "detail": {"audience": "requester", "note": "Substituted note"},
            "occurredAt": "2026-09-20T00:00:00Z",
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .add_review_note(
                CaseworkAuth::new(&token, "staff"),
                requested_id,
                "note-7",
                &ReviewNoteRequest {
                    audience: ReviewHistoryAudience::Reviewers,
                    note: "Review note".to_owned(),
                },
            )
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn review_accountability_refuses_a_response_for_another_event() {
    let requested_id = Uuid::from_u128(7);
    let app = Router::new()
        .route(
            "/v1/review-accountability/{event}",
            get(review_task_fixture_response),
        )
        .with_state(json!({
            "eventId": Uuid::from_u128(8),
            "requestId": Uuid::from_u128(9),
            "taskId": Uuid::from_u128(10),
            "actorRef": "actor_fixture",
            "actor": {"issuer": "https://issuer.example", "subject": "reviewer"},
            "profileId": "staff",
            "decision": "approve",
            "occurredAt": "2026-09-20T00:00:00Z",
            "retainedUntil": "2026-10-20T00:00:00Z",
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .review_accountability(CaseworkAuth::new(&token, "staff"), requested_id)
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn review_task_grant_revocation_requires_the_selected_invalidated_grant() {
    let task_id = Uuid::from_u128(7);
    let grant_id = Uuid::from_u128(8);
    let responses = Arc::new(Mutex::new(VecDeque::from([
        json!({"id": Uuid::from_u128(9), "invalidated": true}),
        json!({"id": grant_id, "invalidated": false}),
    ])));
    let app = Router::new()
        .route(
            "/v1/review-tasks/{task}/task-grants/{grant}/revoke",
            post(review_result_feed_fixture_response),
        )
        .with_state(responses);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    for _ in 0..2 {
        assert!(matches!(
            client
                .revoke_review_task_grant(CaseworkAuth::new(&token, "staff"), task_id, grant_id,)
                .await,
            Err(CaseworkClientError::Protocol {
                status: 200,
                failure: CaseworkProtocolFailure::Body,
                ..
            })
        ));
    }
    server.abort();
}

#[tokio::test]
async fn task_grant_assertion_limit_advice_depends_only_on_the_validation_path_and_reason() {
    const LIMIT: &str = "The task grant assertion exceeds the 32768-byte exchange limit. Choose a template with fewer permissions, scopes or subject fields.";
    const GENERIC: &str = "The Casework request is invalid.";
    let token = BearerToken::new("fixture-token").unwrap();
    let task_id = Uuid::from_u128(7);
    let approval = TaskApprovalRequest {
        template_id: "review".into(),
        template_version: "1".into(),
    };
    for (detail, path, reason, expected) in [
        (GENERIC, "$.assertion", "maximum-bytes-exceeded", LIMIT),
        (
            "remote-canary",
            "$.assertion",
            "maximum-bytes-exceeded",
            LIMIT,
        ),
        (LIMIT, "$.assertion", "maximum-bytes-exceeded", LIMIT),
        (LIMIT, "$.templateId", "maximum-bytes-exceeded", GENERIC),
        (LIMIT, "$.assertion", "schema-mismatch", GENERIC),
    ] {
        let refusal = move || async move {
            (
                StatusCode::BAD_REQUEST,
                [
                    ("content-type", "application/problem+json"),
                    ("traceparent", TRACEPARENT),
                    ("registry-casework-validation-path", path),
                    ("registry-casework-validation-reason", reason),
                ],
                json!({
                    "type": "https://id.registrystack.org/problems/registry-casework/request/invalid",
                    "title": "Invalid request", "status": 400, "detail": detail,
                    "code": "request.invalid", "traceId": "0123456789abcdef0123456789abcdef"
                }).to_string(),
            )
        };
        let fixture = FixtureServer::start(Router::new().route(
            "/v1/review-tasks/{task}/task-grants",
            post(refusal).get(refusal),
        ))
        .await;
        let auth = CaseworkAuth::new(&token, "staff");
        let Err(approval_error) = fixture
            .client
            .approve_review_task_grant(auth, task_id, 3, "fixture", &approval)
            .await
        else {
            panic!("expected approval refusal")
        };
        // Listing grants uses the same path without a keyed mutation.
        let Err(list_error) = fixture
            .client
            .list_review_task_grants(CaseworkAuth::new(&token, "staff"), task_id)
            .await
        else {
            panic!("expected list refusal")
        };
        for error in [approval_error, list_error] {
            assert!(!error.is_outcome_unknown());
            assert!(!format!("{error} {error:?}").contains("remote-canary"));
            let CaseworkClientError::Problem {
                status: 400,
                code: CaseworkProblemCode::RequestInvalid,
                detail: Some(actual),
                validation: Some(validation),
                ..
            } = error
            else {
                panic!("expected a validation refusal")
            };
            assert_eq!(actual, expected);
            assert_eq!(validation.path, path);
            assert_eq!(json!(validation.reason), reason);
        }
    }
}

#[tokio::test]
async fn review_task_grant_approval_requires_the_selected_active_template() {
    let task_id = Uuid::from_u128(7);
    let approval = TaskApprovalRequest {
        template_id: "verify-status".into(),
        template_version: "1".into(),
    };
    let grant = |template_id: &str, template_version: &str, invalidated: bool| {
        json!({
            "id": Uuid::from_u128(8),
            "templateId": template_id,
            "templateVersion": template_version,
            "agent": {
                "issuer": "https://issuer.example", "subject": "agent-one",
                "futureAgentMember": true
            },
            "client": "agent-client",
            "resource": "urn:evidence",
            "scopes": ["evidence:invoke"],
            "purpose": "verify-status",
            "bounds": {
                "type": "evidence", "requirement": "status",
                "futureBoundsMember": true
            },
            "evidenceContext": {
                "requesterTags": ["review"], "audience": "casework",
                "futureEvidenceContextMember": true
            },
            "expiresAt": 2_000_000_900_u64,
            "invalidated": invalidated,
        })
    };
    let responses = Arc::new(Mutex::new(VecDeque::from([
        grant("other-template", "1", false),
        grant("verify-status", "2", false),
        grant("verify-status", "1", true),
        grant("verify-status", "1", false),
    ])));
    let app = Router::new()
        .route(
            "/v1/review-tasks/{task}/task-grants",
            post(review_result_feed_fixture_response),
        )
        .with_state(responses);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    for index in 0..3 {
        assert!(matches!(
            client
                .approve_review_task_grant(
                    CaseworkAuth::new(&token, "staff").with_source_profile("reviewer"),
                    task_id,
                    index,
                    &format!("approve-{index}"),
                    &approval,
                )
                .await,
            Err(CaseworkClientError::Protocol {
                status: 200,
                failure: CaseworkProtocolFailure::Body,
                ..
            })
        ));
    }
    let approved = client
        .approve_review_task_grant(
            CaseworkAuth::new(&token, "staff").with_source_profile("reviewer"),
            task_id,
            3,
            "approve-3",
            &approval,
        )
        .await
        .expect("matching active grant");
    assert_eq!(approved.value.template_id, approval.template_id);
    assert_eq!(approved.value.template_version, approval.template_version);
    assert!(!approved.value.invalidated);
    server.abort();
}

#[tokio::test]
async fn staffing_operation_rows_ignore_additive_response_members() {
    let task_id = Uuid::from_u128(7);
    let caseload_preview_id = Uuid::from_u128(8);
    let clock_preview_id = Uuid::from_u128(9);
    let caseload_preview = json!({
        "previewId": caseload_preview_id,
        "directoryRevision": 3,
        "tasks": [{"taskId": task_id, "revision": 2, "futureTaskMember": true}],
        "expiresAt": "2026-10-27T12:00:00Z",
        "futurePreviewMember": true
    });
    let caseload_result = json!({
        "moved": [{"taskId": task_id, "revision": 3, "futureTaskMember": true}],
        "futureResultMember": true
    });
    let clock_preview = json!({
        "previewId": clock_preview_id,
        "directoryRevision": 3,
        "tasks": [{
            "taskId": task_id, "revision": 3,
            "deadlineAt": "2026-10-28T12:00:00Z", "futureTaskMember": true
        }],
        "expiresAt": "2026-10-27T12:00:00Z",
        "futurePreviewMember": true
    });
    let clock_result = json!({
        "tasks": [{
            "taskId": task_id, "revision": 4,
            "deadlineAt": "2026-10-29T12:00:00Z", "futureTaskMember": true
        }],
        "futureResultMember": true
    });
    let app = Router::new()
        .route(
            "/v1/directory/caseload/preview",
            post(move || {
                let response = caseload_preview.clone();
                async move { json_fixture_response(response) }
            }),
        )
        .route(
            "/v1/directory/caseload/apply",
            post(move || {
                let response = caseload_result.clone();
                async move { json_fixture_response(response) }
            }),
        )
        .route(
            "/v1/directory/clocks/recompute/preview",
            post(move || {
                let response = clock_preview.clone();
                async move { json_fixture_response(response) }
            }),
        )
        .route(
            "/v1/directory/clocks/recompute/apply",
            post(move || {
                let response = clock_result.clone();
                async move { json_fixture_response(response) }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let auth = || CaseworkAuth::new(&token, "administrator");
    let movement = ReviewCaseloadMoveRequest {
        from: IssuerPrincipal {
            issuer: "https://issuer.example".into(),
            subject: "reviewer".into(),
        },
        to: IssuerPrincipal {
            issuer: "https://issuer.example".into(),
            subject: "cover".into(),
        },
        queue: Some("reviews".into()),
        reason: "planned absence".into(),
    };

    let preview = client
        .preview_caseload_move(auth(), &movement)
        .await
        .expect("caseload preview with additive members");
    assert_eq!(preview.value.tasks[0].task_id, task_id);
    let applied = client
        .apply_caseload_move(
            auth(),
            "caseload-apply",
            &ReviewCaseloadApplyRequest {
                preview_id: caseload_preview_id,
            },
        )
        .await
        .expect("caseload result with additive members");
    assert_eq!(applied.value.moved[0].revision, 3);
    let preview = client
        .preview_clock_recompute(
            auth(),
            &ReviewClockRecomputeRequest {
                task_ids: vec![task_id],
            },
        )
        .await
        .expect("clock preview with additive members");
    assert_eq!(preview.value.tasks[0].task_id, task_id);
    let applied = client
        .apply_clock_recompute(
            auth(),
            "clock-apply",
            &ReviewClockRecomputeApplyRequest {
                preview_id: clock_preview_id,
            },
        )
        .await
        .expect("clock result with additive members");
    assert_eq!(applied.value.tasks[0].revision, 4);
    server.abort();
}

#[tokio::test]
async fn review_result_refuses_a_non_object_payload() {
    let request_id = Uuid::from_u128(7);
    let digest = ContentDigest::for_bytes(b"fixture");
    let accepted: registry_casework_client::ReviewRequestAccepted = serde_json::from_value(json!({
        "requestId": request_id,
        "subject": {
            "source": "registry",
            "type": "change-request",
            "id": "proposal-7",
            "version": "3",
            "digest": digest,
        },
        "policy": {"id": "registry-correction", "version": "1", "digest": digest},
        "submissionDigest": digest,
    }))
    .expect("accepted binding fixture");
    let response = json!({
        "resultId": Uuid::from_u128(99),
        "requestId": request_id,
        "subject": accepted.subject,
        "policy": accepted.policy,
        "submissionDigest": accepted.submission_digest,
        "status": "changes-requested",
        "outcome": "needs-correction",
        "result": ["not", "an", "object"],
        "completedAt": "2026-09-19T00:00:00Z",
        "availableUntil": "2026-10-19T00:00:00Z",
    });
    let app = Router::new()
        .route(
            "/v1/review-requests/{request}/result",
            get(review_result_fixture_response),
        )
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .review_result(CaseworkAuth::new(&token, "requester"), &accepted)
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

async fn review_result_fixture_response(State(mut response): State<Value>) -> impl IntoResponse {
    enrich_tasks(&mut response);
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        response.to_string(),
    )
}

#[tokio::test]
async fn exact_claim_and_release_refuse_a_response_for_another_task() {
    let requested_task_id = Uuid::from_u128(7);
    let returned_task_id = Uuid::from_u128(8);
    let response = json!({
        "taskId": returned_task_id,
        "requestId": Uuid::from_u128(9),
        "stageIndex": 0,
        "stageId": "review",
        "queue": "reviews",
        "revision": 2,
        "eligibleProfiles": ["staff"],
        "state": "open",
        "heldByCaller": false,
    });
    let app = Router::new()
        .route("/v1/review-tasks/{task}", get(review_task_fixture_response))
        .route(
            "/v1/review-tasks/{task}/claim",
            post(review_task_fixture_response),
        )
        .route(
            "/v1/review-tasks/{task}/release",
            post(review_task_fixture_response),
        )
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    let responses = [
        client
            .review_task(CaseworkAuth::new(&token, "staff"), requested_task_id)
            .await,
        client
            .claim_review_task(
                CaseworkAuth::new(&token, "staff"),
                requested_task_id,
                1,
                "claim-7",
            )
            .await,
        client
            .release_review_task(
                CaseworkAuth::new(&token, "staff"),
                requested_task_id,
                1,
                "release-7",
            )
            .await,
    ];
    for response in responses {
        assert!(matches!(
            response,
            Err(CaseworkClientError::Protocol {
                status: 200,
                failure: CaseworkProtocolFailure::Body,
                ..
            })
        ));
    }
    server.abort();
}

#[tokio::test]
async fn claim_refuses_a_response_that_left_the_task_open() {
    let task_id = Uuid::from_u128(7);
    let response = json!({
        "taskId": task_id,
        "requestId": Uuid::from_u128(9),
        "stageIndex": 0,
        "stageId": "review",
        "queue": "reviews",
        "revision": 2,
        "eligibleProfiles": ["staff"],
        "state": "open",
        "heldByCaller": false,
    });
    let app = Router::new()
        .route(
            "/v1/review-tasks/{task}/claim",
            post(review_task_fixture_response),
        )
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .claim_review_task(CaseworkAuth::new(&token, "staff"), task_id, 1, "claim-7")
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn release_refuses_a_response_that_left_the_task_held() {
    let task_id = Uuid::from_u128(7);
    let response = json!({
        "taskId": task_id,
        "requestId": Uuid::from_u128(9),
        "stageIndex": 0,
        "stageId": "review",
        "queue": "reviews",
        "revision": 2,
        "eligibleProfiles": ["staff"],
        "state": {"held": {"holder": {"issuer": "https://issuer.example.test", "subject": "someone"}}},
        "heldByCaller": true,
    });
    let app = Router::new()
        .route(
            "/v1/review-tasks/{task}/release",
            post(review_task_fixture_response),
        )
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .release_review_task(CaseworkAuth::new(&token, "staff"), task_id, 1, "release-7")
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn exact_assignment_and_delegation_refuse_a_response_for_another_task() {
    let requested_task_id = Uuid::from_u128(7);
    let response = json!({
        "taskId": Uuid::from_u128(8),
        "requestId": Uuid::from_u128(9),
        "stageIndex": 0,
        "stageId": "review",
        "queue": "reviews",
        "revision": 2,
        "eligibleProfiles": ["staff"],
        "state": "open",
        "heldByCaller": false,
    });
    let app = Router::new()
        .route(
            "/v1/review-tasks/{task}/assign",
            post(review_task_fixture_response),
        )
        .route(
            "/v1/review-tasks/{task}/delegate",
            post(review_task_fixture_response),
        )
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let assignee = IssuerPrincipal {
        issuer: "https://issuer.example".to_owned(),
        subject: "reviewer".to_owned(),
    };

    let responses = [
        client
            .assign_review_task(
                CaseworkAuth::new(&token, "supervisor"),
                requested_task_id,
                1,
                "assign-7",
                &AssignmentRequest {
                    assignee: assignee.clone(),
                    reason: Some("reassign".to_owned()),
                },
            )
            .await,
        client
            .delegate_review_task(
                CaseworkAuth::new(&token, "staff"),
                requested_task_id,
                1,
                "delegate-7",
                &DelegateRequest {
                    delegate: assignee,
                    reason: Some("coverage".to_owned()),
                },
            )
            .await,
    ];
    for response in responses {
        assert!(matches!(
            response,
            Err(CaseworkClientError::Protocol {
                status: 200,
                failure: CaseworkProtocolFailure::Body,
                ..
            })
        ));
    }
    server.abort();
}

#[tokio::test]
async fn assignment_and_delegation_refuse_a_response_that_did_not_advance_the_revision() {
    let task_id = Uuid::from_u128(7);
    let response = json!({
        "taskId": task_id,
        "requestId": Uuid::from_u128(9),
        "stageIndex": 0,
        "stageId": "review",
        "queue": "reviews",
        "revision": 1,
        "eligibleProfiles": ["staff"],
        "state": "open",
        "heldByCaller": false,
    });
    let app = Router::new()
        .route(
            "/v1/review-tasks/{task}/assign",
            post(review_task_fixture_response),
        )
        .route(
            "/v1/review-tasks/{task}/delegate",
            post(review_task_fixture_response),
        )
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let assignee = IssuerPrincipal {
        issuer: "https://issuer.example".to_owned(),
        subject: "reviewer".to_owned(),
    };

    let responses = [
        client
            .assign_review_task(
                CaseworkAuth::new(&token, "supervisor"),
                task_id,
                1,
                "assign-7",
                &AssignmentRequest {
                    assignee: assignee.clone(),
                    reason: Some("reassign".to_owned()),
                },
            )
            .await,
        client
            .delegate_review_task(
                CaseworkAuth::new(&token, "staff"),
                task_id,
                1,
                "delegate-7",
                &DelegateRequest {
                    delegate: assignee,
                    reason: Some("coverage".to_owned()),
                },
            )
            .await,
    ];
    for response in responses {
        assert!(matches!(
            response,
            Err(CaseworkClientError::Protocol {
                status: 200,
                failure: CaseworkProtocolFailure::Body,
                ..
            })
        ));
    }
    server.abort();
}

#[tokio::test]
async fn exact_draft_read_refuses_a_response_for_another_task() {
    let requested_task_id = Uuid::from_u128(7);
    let response = json!({
        "taskId": Uuid::from_u128(8),
        "author": {
            "issuer": "https://issuer.example",
            "subject": "reviewer",
        },
        "body": {"note": "bounded draft"},
        "revision": 2,
        "updatedAt": "2026-09-20T00:00:00Z",
    });
    let app = Router::new()
        .route(
            "/v1/review-tasks/{task}/draft",
            get(review_task_fixture_response),
        )
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .review_task_draft(
                CaseworkAuth::new(&token, "staff").with_source_profile("reviewer"),
                requested_task_id,
            )
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn exact_draft_save_refuses_a_response_for_another_task() {
    let requested_task_id = Uuid::from_u128(7);
    let response = json!({
        "taskId": Uuid::from_u128(8),
        "author": {
            "issuer": "https://issuer.example",
            "subject": "reviewer",
        },
        "body": {"note": "bounded draft"},
        "revision": 2,
        "updatedAt": "2026-09-20T00:00:00Z",
    });
    let app = Router::new()
        .route(
            "/v1/review-tasks/{task}/draft",
            put(review_task_fixture_response),
        )
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .save_review_task_draft(
                CaseworkAuth::new(&token, "staff").with_source_profile("reviewer"),
                requested_task_id,
                1,
                "draft-7",
                &ReviewTaskDraftInput {
                    body: json!({"note": "bounded draft"}),
                },
            )
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn draft_save_refuses_a_response_echoing_a_different_body() {
    let requested_task_id = Uuid::from_u128(7);
    let response = json!({
        "taskId": requested_task_id,
        "author": {
            "issuer": "https://issuer.example",
            "subject": "reviewer",
        },
        "body": {"note": "substituted draft"},
        "revision": 2,
        "updatedAt": "2026-09-20T00:00:00Z",
    });
    let app = Router::new()
        .route(
            "/v1/review-tasks/{task}/draft",
            put(review_task_fixture_response),
        )
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .save_review_task_draft(
                CaseworkAuth::new(&token, "staff").with_source_profile("reviewer"),
                requested_task_id,
                1,
                "draft-7",
                &ReviewTaskDraftInput {
                    body: json!({"note": "bounded draft"}),
                },
            )
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn draft_save_refuses_a_response_without_a_valid_draft_revision() {
    let requested_task_id = Uuid::from_u128(7);
    let response = json!({
        "taskId": requested_task_id,
        "author": {
            "issuer": "https://issuer.example",
            "subject": "reviewer",
        },
        "body": {"note": "bounded draft"},
        "revision": 0,
        "updatedAt": "2026-09-20T00:00:00Z",
    });
    let app = Router::new()
        .route(
            "/v1/review-tasks/{task}/draft",
            put(review_task_fixture_response),
        )
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .save_review_task_draft(
                CaseworkAuth::new(&token, "staff").with_source_profile("reviewer"),
                requested_task_id,
                1,
                "draft-7",
                &ReviewTaskDraftInput {
                    body: json!({"note": "bounded draft"}),
                },
            )
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn own_decision_discovery_validates_scope_order_and_receipt_shape() {
    let row = json!({
        "taskId": Uuid::from_u128(7), "requestId": Uuid::from_u128(9),
        "queue": "reviews", "requesterReference": "BATCH-0042",
        "decisionReceipt": {
            "policy": {"id": "registry-correction", "version": "1", "digest": ContentDigest::for_bytes(b"policy")},
            "decision": "answer", "outcome": "confirm", "outcomeLabel": "Confirm",
            "decidedAt": "2026-10-10T01:00:00Z",
        },
    });
    let mut additive_row = row.clone();
    additive_row["futureDecisionMember"] = json!({"safeToIgnore": true});
    additive_row["decisionReceipt"]["futureReceiptMember"] = json!(true);
    additive_row["decisionReceipt"]["policy"]["futurePolicyMember"] = json!(true);
    let valid = json!({
        "items": [additive_row], "status": "complete",
        "futurePageMember": true
    });
    let mut wrong_queue = valid.clone();
    wrong_queue["items"][0]["queue"] = json!("another");
    let mut too_many = valid.clone();
    too_many["items"] = json!([row.clone(), row.clone()]);
    let mut wrong_order = valid.clone();
    let mut later = row.clone();
    later["decisionReceipt"]["decidedAt"] = json!("2026-10-10T02:00:00Z");
    wrong_order["items"] = json!([row, later]);
    let mut empty_label = valid.clone();
    empty_label["items"][0]["decisionReceipt"]["outcomeLabel"] = json!("");
    let mut leaked_reason = valid.clone();
    leaked_reason["items"][0]["privateReason"] = json!("PRIVATE_REASON_CANARY");
    let mut null_private_reason = valid.clone();
    null_private_reason["items"][0]["privateReason"] = Value::Null;
    let mut leaked_result_digest = valid.clone();
    leaked_result_digest["items"][0]["resultDigest"] = json!("RESULT_DIGEST_CANARY");
    let mut null_result_digest = valid.clone();
    null_result_digest["items"][0]["resultDigest"] = Value::Null;
    for (body, limit, permitted) in [
        (valid, 1, true),
        (wrong_queue, 1, false),
        (too_many, 1, false),
        (wrong_order, 2, false),
        (empty_label, 1, false),
        (leaked_reason, 1, false),
        (null_private_reason, 1, false),
        (leaked_result_digest, 1, false),
        (null_result_digest, 1, false),
    ] {
        let app = Router::new()
            .route(
                "/v1/review-tasks/own-decisions",
                get(review_task_fixture_response),
            )
            .with_state(body);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
            Url::parse(&format!("http://{address}/")).unwrap(),
        ))
        .unwrap();
        let token = BearerToken::new("staff-token").unwrap();
        let result = client
            .own_review_decisions(
                CaseworkAuth::new(&token, "staff"),
                &registry_casework_client::OwnReviewDecisionQuery {
                    queue: Some("reviews".to_owned()),
                    limit: Some(limit),
                    ..Default::default()
                },
            )
            .await;
        if permitted {
            assert_eq!(
                result.unwrap().value.items[0].requester_reference,
                "BATCH-0042"
            );
        } else {
            assert!(matches!(
                result,
                Err(CaseworkClientError::Protocol {
                    failure: CaseworkProtocolFailure::Body,
                    ..
                })
            ));
        }
        server.abort();
    }
}

#[tokio::test]
async fn accountability_receipts_must_match_the_retained_action_and_time() {
    let event_id = Uuid::from_u128(11);
    let receipt = json!({
        "policy": {"id": "review", "version": "1", "digest": ContentDigest::for_bytes(b"review")},
        "decision": "answer", "outcome": "return", "outcomeLabel": "Return for correction", "decidedAt": "2026-10-10T01:00:00Z",
    });
    let mut valid = json!({
        "eventId": event_id, "requestId": Uuid::from_u128(9), "taskId": Uuid::from_u128(7),
        "actorRef": "audit-ref", "actor": {"issuer": "https://issuer.example", "subject": "reviewer"},
        "profileId": "staff", "decision": "answer", "decisionReceipt": receipt,
        "occurredAt": "2026-10-10T01:00:00Z", "retainedUntil": "2026-11-10T01:00:00Z",
    });
    valid["actor"]["futureActorMember"] = json!(true);
    valid["decisionReceipt"]["futureReceiptMember"] = json!(true);
    valid["decisionReceipt"]["policy"]["futurePolicyMember"] = json!(true);
    valid["futureAccountabilityMember"] = json!({"safeToIgnore": true});
    let mut legacy = valid.clone();
    legacy.as_object_mut().unwrap().remove("decisionReceipt");
    let mut wrong_action = valid.clone();
    wrong_action["decision"] = json!("approve");
    let mut wrong_time = valid.clone();
    wrong_time["decisionReceipt"]["decidedAt"] = json!("2026-10-10T02:00:00Z");
    // The retained action and the receipt carry one word for a multi-word
    // decision; the action in another spelling does not match the receipt.
    let mut changes = valid.clone();
    changes["decision"] = json!("changes-requested");
    changes["decisionReceipt"]["decision"] = json!("changes-requested");
    let mut changes_in_another_spelling = changes.clone();
    changes_in_another_spelling["decision"] = json!("changes_requested");
    for (body, permitted) in [
        (valid, true),
        (legacy, true),
        (wrong_action, false),
        (wrong_time, false),
        (changes, true),
        (changes_in_another_spelling, false),
    ] {
        let app = Router::new()
            .route(
                "/v1/review-accountability/{event_id}",
                get(review_task_fixture_response),
            )
            .with_state(body);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
            Url::parse(&format!("http://{address}/")).unwrap(),
        ))
        .unwrap();
        let token = BearerToken::new("supervisor-token").unwrap();
        let result = client
            .review_accountability(CaseworkAuth::new(&token, "supervisor"), event_id)
            .await;
        if permitted {
            assert!(result.is_ok());
        } else {
            assert!(matches!(
                result,
                Err(CaseworkClientError::Protocol {
                    failure: CaseworkProtocolFailure::Body,
                    ..
                })
            ));
        }
        server.abort();
    }
}

#[tokio::test]
async fn decided_by_caller_appears_only_on_a_single_decided_task_read() {
    let task_id = Uuid::from_u128(7);
    let task = |state: Value, held_by_caller: bool, decided_by_caller: Option<bool>| {
        let mut task = json!({
            "taskId": task_id,
            "requestId": Uuid::from_u128(9),
            "stageIndex": 0,
            "stageId": "review",
            "queue": "reviews",
            "revision": 2,
            "eligibleProfiles": ["staff"],
            "state": state,
            "heldByCaller": held_by_caller,
        });
        if let Some(decided) = decided_by_caller {
            task["decidedByCaller"] = json!(decided);
        }
        task
    };
    let held = json!({"held": {"holder": {"issuer": "https://issuer.example.test", "subject": "someone"}}});
    let receipt = |decision: &str, outcome: Option<&str>| {
        let mut receipt = json!({
            "policy": {
                "id": "registry-correction",
                "version": "1",
                "digest": ContentDigest::for_bytes(b"registry-correction"),
            },
            "decision": decision,
            "decidedAt": "2026-09-20T00:00:00Z",
        });
        if let Some(outcome) = outcome {
            receipt["outcome"] = json!(outcome);
        }
        receipt
    };
    let serve = |router: Router| async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fixture");
        let address = listener.local_addr().expect("fixture address");
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.expect("serve fixture");
        });
        let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
            Url::parse(&format!("http://{address}/")).expect("fixture URL"),
        ))
        .expect("client");
        (client, server)
    };
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    fn refused<T>(result: Result<T, CaseworkClientError>) -> bool {
        matches!(
            result,
            Err(CaseworkClientError::Protocol {
                status: 200,
                failure: CaseworkProtocolFailure::Body,
                ..
            })
        )
    }

    let mut decided_by_caller = task(json!("decided"), false, Some(true));
    decided_by_caller["decisionReceipt"] = receipt("approve", Some("approved"));
    let mut receipt_for_other_caller = task(json!("decided"), false, Some(false));
    receipt_for_other_caller["decisionReceipt"] = receipt("reject", Some("declined"));
    let mut approve_without_outcome = task(json!("decided"), false, Some(true));
    approve_without_outcome["decisionReceipt"] = receipt("approve", None);
    let mut reject_without_outcome = task(json!("decided"), false, Some(true));
    reject_without_outcome["decisionReceipt"] = receipt("reject", None);
    for (read, accepted) in [
        (decided_by_caller, true),
        (task(json!("decided"), false, Some(false)), true),
        (task(json!("decided"), false, None), false),
        (receipt_for_other_caller, false),
        (approve_without_outcome, false),
        (reject_without_outcome, false),
        (task(json!("open"), false, Some(false)), false),
        (task(held.clone(), true, Some(true)), false),
    ] {
        let (client, server) = serve(
            Router::new()
                .route("/v1/review-tasks/{task}", get(review_task_fixture_response))
                .with_state(read.clone()),
        )
        .await;
        let result = client
            .review_task(CaseworkAuth::new(&token, "staff"), task_id)
            .await;
        if accepted {
            let returned = result.expect("a conforming decided read").value;
            assert_eq!(
                returned.decided_by_caller,
                read["decidedByCaller"].as_bool()
            );
            assert_eq!(
                returned.decision_receipt.is_some(),
                read.get("decisionReceipt").is_some()
            );
        } else {
            assert!(refused(result), "{read}");
        }
        server.abort();
    }

    let (client, server) = serve(
        Router::new()
            .route("/v1/review-tasks", get(review_task_fixture_response))
            .with_state({
                let mut listed = task(json!("open"), false, None);
                listed["decisionReceipt"] = receipt("approve", Some("approved"));
                json!({"items": [listed], "status": "complete"})
            }),
    )
    .await;
    assert!(refused(
        client
            .review_tasks(
                CaseworkAuth::new(&token, "staff"),
                &registry_casework_client::ReviewStaffingQuery {
                    queue: None,
                    ownership: None,
                    cursor: None,
                    limit: Some(100),
                    ..Default::default()
                },
            )
            .await
    ));
    server.abort();

    let (client, server) = serve(
        Router::new()
            .route(
                "/v1/review-tasks/{task}/claim",
                post(review_task_fixture_response),
            )
            .with_state({
                let mut mutated = task(held, true, None);
                mutated["decisionReceipt"] = receipt("approve", Some("approved"));
                mutated
            }),
    )
    .await;
    assert!(refused(
        client
            .claim_review_task(CaseworkAuth::new(&token, "staff"), task_id, 1, "claim-7")
            .await
    ));
    server.abort();
}

async fn review_task_fixture_response(State(mut response): State<Value>) -> impl IntoResponse {
    enrich_tasks(&mut response);
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        response.to_string(),
    )
}

#[tokio::test]
async fn review_task_context_preserves_the_frozen_source_neutral_shape() {
    let task_id = Uuid::nil();
    let app = Router::new().route(
        "/v1/review-tasks/{task}/context",
        get(task_context_response),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let context = client
        .review_task_context(CaseworkAuth::new(&token, "staff"), task_id)
        .await
        .expect("review task context");
    assert_eq!(context.value.task_id, task_id);
    assert_eq!(context.value.requester_reference, "requester-reference");
    assert!(matches!(
        context.value.context,
        ReviewTaskContextData::Submitted { snapshot }
            if snapshot == serde_json::json!({"summary":"Frozen review"})
    ));
    server.abort();
}

fn context_body(strategy: ReviewContextPolicy, display_schema: Value, context: Value) -> Value {
    let snapshot = fixture_closure(ReviewPolicy {
        resubmission: Default::default(),
        correctable: Default::default(),
        required_answers: Default::default(),
        answer_roles: Default::default(),
        id: "standalone-answer".to_owned(),
        label: None,
        version: "1".to_owned(),
        purpose: ReviewPurpose::Approval,
        context: strategy,
        routing: Vec::new(),
        stages: vec![ReviewStagePolicy {
            id: "answer".to_owned(),
            label: None,
            public_progress_code: None,
            queue: "answers".to_owned(),
            deciding_profiles: vec!["staff".to_owned()],
            required_approvals: 1,
            outcomes: None,
            negative_decisions: ReviewNegativeDecisionMode::Settle,
            asks: None,
            exclude_initiator: false,
            exclude_previous_stage_reviewers: false,
        }],
        clocks: Vec::new(),
        retention: ReviewRetentionPolicy {
            terminal_retention_days: 30,
            accountability_retention_days: 30,
        },
        display_schema,
        result_schema: None,
        outcomes: approval_outcomes(),
    });
    json!({
        "taskId": Uuid::nil(),
        "requestId": "10000000-0000-4000-8000-000000000001",
        "subject": {
            "source": "registry", "type": "record", "id": "record-1", "version": "1",
            "digest": ContentDigest::for_bytes(b"record-1")
        },
        "requesterReference": "requester-reference",
        "policy": snapshot.identity.clone(),
        "policyClosure": snapshot,
        "context": context,
    })
}

async fn task_context_fixture_response(State(body): State<String>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        body,
    )
}

async fn serve_context(
    body: Value,
) -> Result<
    registry_casework_client::CaseworkComplete<registry_casework_core::ReviewTaskContext>,
    CaseworkClientError,
> {
    serve_context_json(body.to_string(), Uuid::nil()).await
}

async fn serve_context_json(
    body: String,
    task_id: Uuid,
) -> Result<
    registry_casework_client::CaseworkComplete<registry_casework_core::ReviewTaskContext>,
    CaseworkClientError,
> {
    let app = Router::new()
        .route(
            "/v1/review-tasks/{task}/context",
            get(task_context_fixture_response),
        )
        .with_state(body);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let outcome = client
        .review_task_context(CaseworkAuth::new(&token, "staff"), task_id)
        .await;
    server.abort();
    outcome
}

async fn serve_context_rejection(body: Value) -> CaseworkClientError {
    serve_context(body)
        .await
        .expect_err("context rejection fixture returns a protocol error")
}

#[tokio::test]
async fn review_task_context_refuses_a_submitted_context_that_violates_the_display_schema() {
    let error = serve_context_rejection(context_body(
        ReviewContextPolicy::Submitted,
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {}
        }),
        json!({"mode": "submitted", "snapshot": {"summary": "undisclosed"}}),
    ))
    .await;
    assert!(matches!(
        error,
        CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        }
    ));
}

#[tokio::test]
async fn review_task_context_refuses_a_context_for_another_strategy() {
    let error = serve_context_rejection(context_body(
        current_source_policy(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {}
        }),
        json!({"mode": "submitted", "snapshot": {}}),
    ))
    .await;
    assert!(matches!(
        error,
        CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        }
    ));
}

#[tokio::test]
async fn review_task_context_refuses_a_binding_changed_context_that_still_carries_a_projection() {
    let error = serve_context_rejection(context_body(
        current_source_policy(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {}
        }),
        json!({
            "mode": "current-source",
            "reference": "registry/record-1",
            "bindingStatus": "binding-changed",
            "projection": {
                "binding": {
                    "sourceRevision": "source-revision-1",
                    "version": "1",
                    "generation": "review-source-generation"
                },
                "display": {}
            }
        }),
    ))
    .await;
    assert!(matches!(
        error,
        CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        }
    ));
}

fn source_context(binding_status: &str, projection: Option<Value>) -> Value {
    let mut context = json!({
        "mode": "current-source",
        "reference": "registry/record-1",
        "bindingStatus": binding_status,
    });
    if let Some(projection) = projection {
        context["projection"] = projection;
    }
    context
}

fn matching_projection(version: &str, integrity: Value) -> Value {
    json!({
        "binding": {
            "source": "registry", "type": "record", "id": "record-1",
            "version": version, "digest": integrity
        },
        "display": {}
    })
}

fn empty_display_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {}
    })
}

#[tokio::test]
async fn review_task_context_accepts_a_current_binding_with_a_matching_projection() {
    let complete = serve_context(context_body(
        current_source_policy(),
        empty_display_schema(),
        source_context(
            "current",
            Some(matching_projection(
                "1",
                json!(ContentDigest::for_bytes(b"record-1")),
            )),
        ),
    ))
    .await
    .expect("a current projection of the pinned occurrence is the reviewable context");
    assert!(matches!(
        complete.value.context,
        ReviewTaskContextData::CurrentSource {
            binding_status: registry_casework_core::ReviewSourceBindingStatus::Current,
            ..
        }
    ));
}

#[tokio::test]
async fn review_task_context_refuses_a_current_binding_without_a_projection() {
    let error = serve_context_rejection(context_body(
        current_source_policy(),
        empty_display_schema(),
        source_context("current", None),
    ))
    .await;
    assert!(matches!(
        error,
        CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        }
    ));
}

#[tokio::test]
async fn review_task_context_refuses_a_current_projection_that_does_not_match_the_pinned_subject() {
    for projection in [
        matching_projection("2", json!(ContentDigest::for_bytes(b"record-1"))),
        matching_projection("1", Value::Null),
        matching_projection("1", json!(ContentDigest::for_bytes(b"another-occurrence"))),
    ] {
        let error = serve_context_rejection(context_body(
            current_source_policy(),
            empty_display_schema(),
            source_context("current", Some(projection)),
        ))
        .await;
        assert!(
            matches!(
                error,
                CaseworkClientError::Protocol {
                    status: 200,
                    failure: CaseworkProtocolFailure::Body,
                    ..
                }
            ),
            "a projection of another occurrence must not present itself as current"
        );
    }
}

#[tokio::test]
async fn review_task_context_refuses_a_current_projection_that_violates_the_display_schema() {
    let error = serve_context_rejection(context_body(
        current_source_policy(),
        empty_display_schema(),
        source_context(
            "current",
            Some(json!({
                "binding": {
                    "sourceRevision": "source-revision-1",
                    "version": "1",
                    "integrity": ContentDigest::for_bytes(b"record-1"),
                    "generation": "review-source-generation"
                },
                "display": {"undisclosed": true}
            })),
        ),
    ))
    .await;
    assert!(matches!(
        error,
        CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        }
    ));
}

#[tokio::test]
async fn mutation_forwards_one_call_token_profile_revision_and_key_once() {
    let observations = Arc::new(Mutex::new(Vec::<(String, HeaderMap)>::new()));
    let app = Router::new()
        .route("/v1/review-tasks/{item}/claim", post(capture_headers))
        .with_state(observations.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });

    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let result = client
        .claim_review_task(
            CaseworkAuth::new(&token, "staff").with_source_profile("reviewer"),
            Uuid::nil(),
            7,
            "attempt-7",
        )
        .await;

    assert!(matches!(
        result,
        Err(CaseworkClientError::Protocol {
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    let observations = observations.lock().expect("observations");
    assert_eq!(
        observations.len(),
        1,
        "an unreadable 2xx mutation answer is never resent"
    );
    let (uri, headers) = &observations[0];
    assert_eq!(
        uri,
        "/v1/review-tasks/00000000-0000-0000-0000-000000000000/claim?accessProfile=staff"
    );
    assert_eq!(headers["authorization"], "Bearer one-call-secret");
    assert!(headers.get("registry-casework-profile").is_none());
    assert!(headers.get("registry-review-profile").is_none());
    assert_eq!(headers["registry-source-profile"], "reviewer");
    assert_eq!(headers["if-match"], "\"7\"");
    assert_eq!(headers["idempotency-key"], "attempt-7");
    server.abort();
}

#[tokio::test]
async fn review_note_forwards_the_selected_source_profile() {
    let observations = Arc::new(Mutex::new(Vec::<(String, HeaderMap)>::new()));
    let app = Router::new()
        .route(
            "/v1/review-requests/{request}/notes",
            post(capture_review_note),
        )
        .with_state(observations.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });

    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let response = client
        .add_review_note(
            CaseworkAuth::new(&token, "staff").with_source_profile("reviewer"),
            Uuid::nil(),
            "note-1",
            &ReviewNoteRequest {
                audience: ReviewHistoryAudience::Reviewers,
                note: "Review note".to_owned(),
            },
        )
        .await
        .expect("source-context review note");

    assert_eq!(response.value.kind, "note");
    let observations = observations.lock().expect("observations");
    assert_eq!(observations.len(), 1, "a settled review note is sent once");
    assert_eq!(
        observations[0].0,
        "/v1/review-requests/00000000-0000-0000-0000-000000000000/notes?accessProfile=staff"
    );
    assert_eq!(observations[0].1["authorization"], "Bearer one-call-secret");
    assert!(observations[0].1.get("registry-casework-profile").is_none());
    assert!(observations[0].1.get("registry-review-profile").is_none());
    assert_eq!(observations[0].1["registry-source-profile"], "reviewer");
    assert_eq!(observations[0].1["idempotency-key"], "note-1");
    server.abort();
}

async fn capture_review_note(
    State(observations): State<HistoryObservations>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    observations
        .lock()
        .expect("observations")
        .push((uri.to_string(), headers));
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        r#"{"eventId":"10000000-0000-4000-8000-000000000001","requestId":"00000000-0000-0000-0000-000000000000","kind":"note","detail":{"audience":"reviewers","note":"Review note"},"occurredAt":"2026-09-20T00:00:00Z"}"#,
    )
}

#[tokio::test]
async fn review_clocks_forward_the_selected_source_profile() {
    let observations = Arc::new(Mutex::new(Vec::<(String, HeaderMap)>::new()));
    let app = Router::new()
        .route(
            "/v1/review-requests/{request}/clocks",
            get(capture_review_clocks),
        )
        .with_state(observations.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });

    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let response = client
        .review_clocks(
            CaseworkAuth::new(&token, "staff").with_source_profile("reviewer"),
            Uuid::nil(),
        )
        .await
        .expect("source-context review clocks");

    assert_eq!(response.value.len(), 1);
    assert_eq!(response.value[0].request_id, Uuid::nil());
    let observations = observations.lock().expect("observations");
    assert_eq!(observations.len(), 1, "review clocks are never retried");
    assert_eq!(
        observations[0].0,
        "/v1/review-requests/00000000-0000-0000-0000-000000000000/clocks?accessProfile=staff"
    );
    assert_eq!(observations[0].1["authorization"], "Bearer one-call-secret");
    assert!(observations[0].1.get("registry-casework-profile").is_none());
    assert!(observations[0].1.get("registry-review-profile").is_none());
    assert_eq!(observations[0].1["registry-source-profile"], "reviewer");
    server.abort();
}

async fn capture_review_clocks(
    State(observations): State<HistoryObservations>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    observations
        .lock()
        .expect("observations")
        .push((uri.to_string(), headers));
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        r#"[{"clockOccurrenceId":"10000000-0000-4000-8000-000000000001","clockId":"review-deadline","requestId":"00000000-0000-0000-0000-000000000000","correlation":{"scope":"subject","source":"registry","subjectType":"record","id":"record-1","futureCorrelationMember":true},"state":"running","policyDigest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","anchorAt":"2026-09-20T00:00:00Z","futureOccurrenceMember":true}]"#,
    )
}

#[tokio::test]
async fn review_clocks_refuse_occurrences_for_another_request() {
    let request_id = Uuid::from_u128(7);
    let response = json!([{
        "clockOccurrenceId": Uuid::from_u128(8),
        "clockId": "review-deadline",
        "requestId": Uuid::from_u128(9),
        "correlation": {
            "scope": "subject",
            "source": "registry",
            "subjectType": "record",
            "id": "record-1",
        },
        "state": "running",
        "policyDigest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "anchorAt": "2026-09-20T00:00:00Z",
    }]);
    let app = Router::new()
        .route(
            "/v1/review-requests/{request}/clocks",
            get(review_task_fixture_response),
        )
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    assert!(matches!(
        client
            .review_clocks(CaseworkAuth::new(&token, "requester"), request_id)
            .await,
        Err(CaseworkClientError::Protocol {
            status: 200,
            failure: CaseworkProtocolFailure::Body,
            ..
        })
    ));
    server.abort();
}

#[tokio::test]
async fn cancellation_accepts_only_a_result_bound_to_the_full_accepted_binding() {
    let request_id = Uuid::from_u128(7);
    let subject = SubjectBinding {
        source: "registry".to_owned(),
        subject_type: "change-request".to_owned(),
        id: "proposal-7".to_owned(),
        version: "3".to_owned(),
        digest: ContentDigest::parse(
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        )
        .expect("fixture digest"),
    };
    let cancellation = ReviewCancelRequest {
        subject: subject.clone(),
        reason: "source proposal withdrawn".to_owned(),
    };

    let valid = cancel_response(request_id, "proposal-7", "cancelled", "cancelled");
    let complete = cancel_with_response(request_id, &cancellation, valid)
        .await
        .expect("valid cancellation response");
    assert!(matches!(
        complete.value,
        ReviewCancelResponse::Cancelled { .. }
    ));

    let mut wrong_policy = cancel_response(request_id, "proposal-7", "cancelled", "cancelled");
    wrong_policy["result"]["policy"]["version"] = json!("2");
    let mut wrong_submission = cancel_response(request_id, "proposal-7", "cancelled", "cancelled");
    wrong_submission["result"]["submissionDigest"] =
        json!("sha256:1111111111111111111111111111111111111111111111111111111111111111");
    for invalid in [
        cancel_response(Uuid::from_u128(8), "proposal-7", "cancelled", "cancelled"),
        cancel_response(request_id, "other-proposal", "cancelled", "cancelled"),
        wrong_policy,
        wrong_submission,
        cancel_response(request_id, "proposal-7", "cancelled", "approved"),
        cancel_response(request_id, "proposal-7", "cancelled", "invalid_window"),
    ] {
        assert!(matches!(
            cancel_with_response(request_id, &cancellation, invalid).await,
            Err(CaseworkClientError::Protocol {
                status: 200,
                failure: CaseworkProtocolFailure::Body,
                ..
            })
        ));
    }

    let already_terminal =
        cancel_response(request_id, "proposal-7", "already-terminal", "approved");
    let complete = cancel_with_response(request_id, &cancellation, already_terminal)
        .await
        .expect("a correlated valid prior terminal result");
    assert!(matches!(
        complete.value,
        ReviewCancelResponse::AlreadyTerminal { .. }
    ));
}

async fn cancel_with_response(
    request_id: Uuid,
    cancellation: &ReviewCancelRequest,
    response: Value,
) -> Result<registry_casework_client::CaseworkComplete<ReviewCancelResponse>, CaseworkClientError> {
    let app = Router::new()
        .route(
            "/v1/review-requests/{request}/cancel",
            post(cancel_fixture_response),
        )
        .with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let expected: ReviewRequestAccepted = serde_json::from_value(json!({
        "requestId": request_id,
        "subject": cancellation.subject,
        "policy": {
            "id": "registry-correction",
            "version": "1",
            "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        },
        "submissionDigest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    }))
    .expect("accepted binding fixture");
    let result = client
        .cancel_review_request(
            CaseworkAuth::new(&token, "requester"),
            &expected,
            "cancel-7",
            cancellation,
        )
        .await;
    server.abort();
    result
}

async fn cancel_fixture_response(State(mut response): State<Value>) -> impl IntoResponse {
    enrich_tasks(&mut response);
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        response.to_string(),
    )
}

fn cancel_response(request_id: Uuid, subject_id: &str, outcome: &str, status: &str) -> Value {
    let available_until = if status == "invalid_window" {
        "2026-09-19T00:00:00Z"
    } else {
        "2026-10-19T00:00:00Z"
    };
    let status = if status == "invalid_window" {
        "cancelled"
    } else {
        status
    };
    let mut response = json!({"outcome": outcome, "result": {
        "resultId": Uuid::from_u128(99),
        "requestId": request_id,
        "subject": {
            "source": "registry",
            "type": "change-request",
            "id": subject_id,
            "version": "3",
            "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        },
        "policy": {
            "id": "registry-correction",
            "version": "1",
            "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        },
        "submissionDigest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "status": status,
        "completedAt": "2026-09-19T00:00:00Z",
        "availableUntil": available_until
    }});
    if status == "approved" {
        response["result"]["outcome"] = json!("approved");
    }
    response
}

async fn capture_headers(
    State(observations): State<HistoryObservations>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    observations
        .lock()
        .expect("observations")
        .push((uri.to_string(), headers));
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        "{}",
    )
}

#[tokio::test]
async fn review_history_refuses_oversized_or_cross_request_pages() {
    let requested_request_id = Uuid::from_u128(7);
    let matching_entry = json!({
        "eventId": Uuid::from_u128(8),
        "requestId": requested_request_id,
        "kind": "note",
        "detail": {},
        "occurredAt": "2026-09-20T00:00:00Z",
    });
    let cases = [
        json!({"items": vec![matching_entry; 101]}),
        json!({
            "items": [{
                "eventId": Uuid::from_u128(9),
                "requestId": Uuid::from_u128(10),
                "kind": "note",
                "detail": {},
                "occurredAt": "2026-09-20T00:00:00Z",
            }],
        }),
    ];

    for response in cases {
        let app = Router::new()
            .route(
                "/v1/review-requests/{request}/history",
                get(review_task_fixture_response),
            )
            .with_state(response);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fixture");
        let address = listener.local_addr().expect("fixture address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve fixture");
        });
        let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
            Url::parse(&format!("http://{address}/")).expect("fixture URL"),
        ))
        .expect("client");
        let token = BearerToken::new("one-call-secret").expect("fixture token");

        assert!(matches!(
            client
                .review_history(
                    CaseworkAuth::new(&token, "staff").with_source_profile("reviewer"),
                    requested_request_id,
                    &registry_casework_client::ReviewPageQuery::default(),
                )
                .await,
            Err(CaseworkClientError::Protocol {
                status: 200,
                failure: CaseworkProtocolFailure::Body,
                ..
            })
        ));
        server.abort();
    }
}

#[tokio::test]
async fn directory_targets_forward_the_exact_context_without_a_source_profile() {
    let observations = Arc::new(Mutex::new(Vec::<(String, HeaderMap)>::new()));
    let app = Router::new()
        .route("/v1/directory/targets", get(capture_directory_targets))
        .with_state(observations.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });

    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let page = client
        .directory_targets(
            CaseworkAuth::new(&token, "supervisor"),
            &DirectoryTargetsQuery {
                purpose: DirectoryTargetPurpose::AbsenceCover,
                queue: None,
                person_issuer: Some("https://id.example".into()),
                person_subject: Some("absent-officer".into()),
                cursor: Some("opaque-target-cursor".into()),
                limit: Some(25),
            },
        )
        .await
        .expect("directory target page");

    assert_eq!(page.value.items[0].subject, "cover-officer");
    assert_eq!(
        page.value.items[0].display_name.as_deref(),
        Some("Cover Officer")
    );
    assert_eq!(page.value.next_cursor.as_deref(), Some("target-next"));
    let observations = observations.lock().expect("observations");
    assert_eq!(observations.len(), 1);
    assert_eq!(
        observations[0].0,
        "/v1/directory/targets?purpose=absence-cover&personIssuer=https%3A%2F%2Fid.example&personSubject=absent-officer&cursor=opaque-target-cursor&limit=25&accessProfile=supervisor"
    );
    assert!(observations[0].1.get("registry-casework-profile").is_none());
    assert!(observations[0].1.get("registry-review-profile").is_none());
    assert!(!observations[0].1.contains_key("registry-source-profile"));
    server.abort();
}

async fn capture_directory_targets(
    State(observations): State<HistoryObservations>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    observations
        .lock()
        .expect("observations")
        .push((uri.to_string(), headers));
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        r#"{"items":[{"issuer":"https://id.example","subject":"cover-officer","displayName":"Cover Officer"}],"nextCursor":"target-next","status":"complete"}"#,
    )
}

#[tokio::test]
async fn absence_list_propagates_pagination_and_decodes_the_next_cursor() {
    let observations = Arc::new(Mutex::new(Vec::<(String, HeaderMap)>::new()));
    let app = Router::new()
        .route("/v1/directory/absences", get(capture_absences))
        .with_state(observations.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });

    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let absences = client
        .absences_page(
            CaseworkAuth::new(&token, "staff"),
            &AbsencesQuery {
                cursor: Some("opaque-absence-cursor".into()),
                limit: Some(1000),
            },
        )
        .await
        .expect("absence list");

    assert_eq!(absences.value.directory_revision, 12);
    assert!(absences.value.items.is_empty());
    assert_eq!(absences.value.next_cursor.as_deref(), Some("absence-next"));
    client
        .absences(CaseworkAuth::new(&token, "staff"))
        .await
        .expect("default absence list");
    let invalid = client
        .absences_page(
            CaseworkAuth::new(&token, "staff"),
            &AbsencesQuery {
                cursor: None,
                limit: Some(1001),
            },
        )
        .await
        .expect_err("oversized absence page must be rejected");
    assert!(matches!(
        invalid,
        CaseworkClientError::InvalidRequest { .. }
    ));
    let observations = observations.lock().expect("observations");
    assert_eq!(observations.len(), 2);
    assert_eq!(
        observations[0].0,
        "/v1/directory/absences?cursor=opaque-absence-cursor&limit=1000&accessProfile=staff"
    );
    assert_eq!(
        observations[1].0,
        "/v1/directory/absences?accessProfile=staff"
    );
    assert!(observations[0].1.get("registry-casework-profile").is_none());
    assert!(observations[0].1.get("registry-review-profile").is_none());
    assert!(!observations[0].1.contains_key("registry-source-profile"));
    server.abort();
}

async fn capture_absences(
    State(observations): State<HistoryObservations>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    observations
        .lock()
        .expect("observations")
        .push((uri.to_string(), headers));
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        r#"{"directoryRevision":12,"items":[],"nextCursor":"absence-next"}"#,
    )
}

#[tokio::test]
async fn invalid_mutation_input_fails_before_network_io() {
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse("http://127.0.0.1:1/").expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let result = client
        .claim_review_task(
            CaseworkAuth::new(&token, "staff").with_source_profile("reviewer"),
            Uuid::nil(),
            7,
            "",
        )
        .await;
    assert!(matches!(
        result,
        Err(CaseworkClientError::InvalidRequest { .. })
    ));
}

#[tokio::test]
async fn invalid_directory_target_queries_fail_before_network_io() {
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse("http://127.0.0.1:1/").expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let missing_queue = DirectoryTargetsQuery {
        purpose: DirectoryTargetPurpose::Assignment,
        queue: None,
        person_issuer: None,
        person_subject: None,
        cursor: None,
        limit: Some(25),
    };
    assert!(matches!(
        client
            .directory_targets(CaseworkAuth::new(&token, "staff"), &missing_queue)
            .await,
        Err(CaseworkClientError::InvalidRequest { .. })
    ));

    let partial_person = DirectoryTargetsQuery {
        purpose: DirectoryTargetPurpose::AbsenceCover,
        queue: None,
        person_issuer: Some("https://id.example".into()),
        person_subject: None,
        cursor: None,
        limit: Some(25),
    };
    assert!(matches!(
        client
            .directory_targets(CaseworkAuth::new(&token, "supervisor"), &partial_person)
            .await,
        Err(CaseworkClientError::InvalidRequest { .. })
    ));

    let source_selected = DirectoryTargetsQuery {
        purpose: DirectoryTargetPurpose::AbsencePerson,
        queue: None,
        person_issuer: None,
        person_subject: None,
        cursor: None,
        limit: Some(25),
    };
    assert!(matches!(
        client
            .directory_targets(
                CaseworkAuth::new(&token, "supervisor").with_source_profile("reader"),
                &source_selected,
            )
            .await,
        Err(CaseworkClientError::InvalidRequest { .. })
    ));
}

#[tokio::test]
async fn problem_classification_ignores_prose_and_additive_members() {
    let app = Router::new().route("/v1/casework", get(problem_response));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });

    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let result = client.description(CaseworkAuth::new(&token, "staff")).await;
    assert_eq!(
        result.as_ref().expect_err("problem response").to_string(),
        "Registry Casework refused the request (HTTP 401, problem authentication.refused)"
    );
    assert!(matches!(
        result,
        Err(CaseworkClientError::Problem {
            status: 401,
            code: CaseworkProblemCode::AuthenticationRefused,
            ref detail,
            ..
        }) if detail.as_deref() == Some("The bearer credential is missing, invalid, or expired. Sign in again.")
    ));
    server.abort();
}

#[tokio::test]
async fn review_validation_headers_preserve_only_path_and_closed_reason() {
    let app = Router::new().route("/v1/casework", get(validation_problem_response));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let result = client
        .description(CaseworkAuth::new(&token, "requester"))
        .await;
    assert!(matches!(
        result,
        Err(CaseworkClientError::Problem {
            code: CaseworkProblemCode::RequestInvalid,
            validation: Some(ref validation),
            ..
        }) if validation.path == "$.display/summary"
            && validation.reason == ReviewValidationReason::SchemaMismatch
    ));
    server.abort();
}

#[tokio::test]
async fn only_a_request_refusal_carries_a_path_and_only_an_invalid_value_its_allowed_values() {
    const PATH: (&str, &str) = ("registry-casework-validation-path", "$.decision.note");
    const REASON: (&str, &str) = ("registry-casework-validation-reason", "schema-mismatch");
    const ALLOWED: (&str, &str) = ("registry-casework-validation-allowed", "approved");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    for (code, status, headers, readable) in [
        ("request.unprocessable", 422_u16, vec![PATH, REASON], true),
        ("request.unprocessable", 422, vec![], true),
        ("request.unprocessable", 422, vec![PATH], false),
        (
            "request.unprocessable",
            422,
            vec![PATH, REASON, ALLOWED],
            false,
        ),
        ("review.submission-conflict", 409, vec![PATH, REASON], false),
    ] {
        let named = headers.len() == 2;
        let case = format!("{code} {headers:?}");
        let app = Router::new().route(
            "/v1/casework",
            get(move || async move {
                let mut response = (
                    StatusCode::from_u16(status).unwrap(),
                    [
                        ("content-type", "application/problem+json"),
                        ("traceparent", TRACEPARENT),
                    ],
                    problem_json(code, status),
                )
                    .into_response();
                for (name, value) in headers {
                    response
                        .headers_mut()
                        .insert(name, value.parse().expect("fixture header"));
                }
                response
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fixture");
        let address = listener.local_addr().expect("fixture address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve fixture");
        });
        let error = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
            Url::parse(&format!("http://{address}/")).expect("fixture URL"),
        ))
        .expect("client")
        .description(CaseworkAuth::new(&token, "requester"))
        .await
        .expect_err("a refusal");
        server.abort();
        match error {
            CaseworkClientError::Problem {
                code: CaseworkProblemCode::RequestUnprocessable,
                validation,
                ..
            } if readable => {
                assert_eq!(
                    validation.map(|validation| validation.path),
                    named.then(|| PATH.1.to_owned()),
                    "{case}"
                );
            }
            CaseworkClientError::Protocol {
                failure: CaseworkProtocolFailure::Problem,
                ..
            } if !readable => {}
            error => panic!("{case}: {error:?}"),
        }
    }
}

#[tokio::test]
async fn ask_responses_require_their_contract_shapes() {
    let fixtures: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/ask-response-shapes.json")).unwrap();
    let respond = |State(responses): State<Arc<Mutex<VecDeque<Value>>>>| async move {
        let fixture = responses.lock().unwrap().pop_front().unwrap();
        let status = StatusCode::from_u16(fixture["status"].as_u64().unwrap() as u16).unwrap();
        let media = if status.is_success() {
            "application/json"
        } else {
            "application/problem+json"
        };
        let mut headers = HeaderMap::new();
        headers.insert("content-type", media.parse().unwrap());
        headers.insert("traceparent", TRACEPARENT.parse().unwrap());
        for (name, value) in fixture["headers"].as_object().unwrap() {
            headers.insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.as_str().unwrap().parse().unwrap(),
            );
        }
        (
            status,
            headers,
            fixture["body"].as_str().unwrap().to_owned(),
        )
    };
    let responses = Arc::new(Mutex::new(VecDeque::from(fixtures.clone())));
    let app = Router::new()
        .route("/v1/casework", get(respond))
        .route("/v1/review-policies", get(respond))
        .route("/v1/review-policies/{policy}", get(respond))
        .route("/v1/review-tasks/{task}/context", get(respond))
        .route("/v1/review-tasks/{task}/asks", post(respond))
        .with_state(responses.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).unwrap(),
    ))
    .unwrap();
    let token = BearerToken::new("one-call-secret").unwrap();
    for fixture in fixtures {
        let auth = CaseworkAuth::new(&token, "staff");
        let task = Uuid::from_u128(1);
        let route = fixture["route"].as_str().unwrap();
        let name = &fixture["name"];
        let result = match route {
            "context" => client.review_task_context(auth, task).await.map(|_| ()),
            "ask" => client
                .ask_applicant(auth, task, 2, "ask-1", &the_ask())
                .await
                .map(|_| ()),
            "description" => client.description(auth).await.map(|_| ()),
            "policy" => client.review_policy(auth, "review").await.map(|_| ()),
            "policies" => client.review_policies(auth).await.map(|_| ()),
            _ => panic!("unexpected fixture route {route}"),
        };
        if fixture["accepted"] == true {
            result.unwrap_or_else(|error| panic!("{name}: {error:?}"));
            continue;
        }
        let error = result.expect_err(name.as_str().unwrap());
        if fixture["status"] == 400 {
            let debug = format!("{error:?}");
            let CaseworkClientError::Problem {
                validation: Some(validation),
                ..
            } = error
            else {
                panic!("{name}: {debug}")
            };
            assert_eq!(validation.path, "$.remote-path-canary");
            assert_eq!(validation.allowed.as_ref(), ["remote-value-canary"]);
            assert!(!debug.contains("remote-path-canary"));
            assert!(!debug.contains("remote-value-canary"));
        } else {
            assert!(
                matches!(
                    error,
                    CaseworkClientError::Protocol {
                        status: 200,
                        failure: CaseworkProtocolFailure::Body,
                        ..
                    }
                ),
                "{name}: {error:?}"
            );
            if route == "ask" {
                assert!(error.is_outcome_unknown(), "{name}");
            }
        }
    }
    assert!(responses.lock().unwrap().is_empty());
    server.abort();
}

#[tokio::test]
async fn direct_and_review_problem_boundaries_share_raw_http_fixtures() {
    let fixtures: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/problem-responses.json")).unwrap();
    let responses = fixtures
        .iter()
        .flat_map(|fixture| [fixture.clone(), fixture.clone()])
        .collect::<VecDeque<_>>();
    let respond = |State(responses): State<Arc<Mutex<VecDeque<Value>>>>| async move {
        let fixture = responses.lock().unwrap().pop_front().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/problem+json".parse().unwrap());
        headers.insert("traceparent", TRACEPARENT.parse().unwrap());
        for (name, value) in fixture["headers"].as_object().unwrap() {
            headers.insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.as_str().unwrap().parse().unwrap(),
            );
        }
        (
            StatusCode::from_u16(fixture["status"].as_u64().unwrap() as u16).unwrap(),
            headers,
            fixture["body"].as_str().unwrap().to_owned(),
        )
    };
    let app = Router::new()
        .route("/v1/casework", get(respond))
        .route("/v1/review-results", get(respond))
        .with_state(Arc::new(Mutex::new(responses)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).unwrap(),
    ))
    .unwrap();
    let token = BearerToken::new("one-call-secret").unwrap();
    for fixture in fixtures {
        let auth = || CaseworkAuth::new(&token, "requester");
        for (route, error) in [
            ("direct", client.description(auth()).await.unwrap_err()),
            (
                "delegated",
                client
                    .review_results(auth(), &Default::default())
                    .await
                    .unwrap_err(),
            ),
        ] {
            let name = &fixture["name"];
            let diagnostic = format!("{error} {error:?}");
            assert!(!diagnostic.contains("Synthetic future"), "{route} {name}");
            let status = fixture["status"].as_u64().unwrap() as u16;
            if fixture[route] == true {
                let body: Value = serde_json::from_str(fixture["body"].as_str().unwrap()).unwrap();
                assert_eq!(error.is_outcome_unknown(), status >= 500, "{route} {name}");
                let CaseworkClientError::Problem {
                    status: actual_status,
                    code,
                    problem_type: Some(problem_type),
                    trace_id: Some(trace_id),
                    validation: None,
                    ..
                } = error
                else {
                    panic!("expected structured Problem for {route} {name}: {diagnostic}");
                };
                assert_eq!(actual_status, status);
                assert_eq!(code.code(), body["code"].as_str().unwrap());
                assert_eq!(problem_type, body["type"].as_str().unwrap());
                assert_eq!(trace_id, body["traceId"].as_str().unwrap());
                if matches!(code, CaseworkProblemCode::Unknown(_)) {
                    assert!(!diagnostic.contains(code.code()), "{route} {name}");
                    assert!(!diagnostic.contains(&problem_type), "{route} {name}");
                    assert!(!format!("{code:?}").contains(code.code()), "{route} {name}");
                }
            } else {
                assert!(
                    matches!(error, CaseworkClientError::Protocol {
                    status: actual_status, ..
                } if actual_status == status),
                    "{route} {name}: {diagnostic}"
                );
            }
        }
    }
    server.abort();
}

#[tokio::test]
async fn unknown_future_problem_code_remains_a_safe_typed_problem() {
    let app = Router::new().route("/v1/casework", get(unknown_problem_response));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });

    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let result = client.description(CaseworkAuth::new(&token, "staff")).await;
    let error = result.expect_err("problem response");
    assert_eq!(
        error.to_string(),
        "Registry Casework refused the request (HTTP 409, problem unknown)"
    );
    assert!(!error.is_outcome_unknown());
    assert!(!format!("{error:?}").contains("Synthetic future"));
    assert!(matches!(
        error,
        CaseworkClientError::Problem {
            status: 409,
            code: CaseworkProblemCode::Unknown(code),
            problem_type: Some(problem_type),
            detail: None,
            trace_id: Some(trace_id),
            validation: None,
        } if code == "review.future-safe"
            && problem_type == direct_response_additions()["problem"]["type"].as_str().unwrap()
            && trace_id == "0123456789abcdef0123456789abcdef"
    ));
    server.abort();
}

#[tokio::test]
async fn future_problem_requires_a_bounded_registered_identifier_shape() {
    let app = Router::new().route(
        "/v1/casework",
        get(
            |State(problems): State<Arc<Mutex<VecDeque<String>>>>| async move {
                (
                    StatusCode::CONFLICT,
                    [
                        ("content-type", "application/problem+json"),
                        ("traceparent", TRACEPARENT),
                    ],
                    problems.lock().unwrap().pop_front().expect("next fixture"),
                )
            },
        ),
    );
    let mut unmatched_type = direct_response_additions()["problem"].clone();
    unmatched_type["type"] =
        json!("https://id.registrystack.org/problems/registry-casework/review/other");
    let bounded_code = format!("review.future.{}", "a".repeat(114));
    let problems = [
        problem_json(&bounded_code, 409),
        problem_json("undotted", 409),
        problem_json("review.future--code", 409),
        problem_json(&format!("review.{}", "a".repeat(122)), 409),
        unmatched_type.to_string(),
    ];
    let invalid_count = problems.len() - 1;
    let app = app.with_state(Arc::new(Mutex::new(VecDeque::from(problems))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).unwrap(),
    ))
    .unwrap();
    let token = BearerToken::new("one-call-secret").unwrap();

    assert!(matches!(
        client.description(CaseworkAuth::new(&token, "staff")).await,
        Err(CaseworkClientError::Problem {
            code: CaseworkProblemCode::Unknown(code),
            ..
        }) if code == bounded_code
    ));
    for _ in 0..invalid_count {
        assert!(matches!(
            client.description(CaseworkAuth::new(&token, "staff")).await,
            Err(CaseworkClientError::Protocol {
                status: 409,
                failure: CaseworkProtocolFailure::Problem,
                ..
            })
        ));
    }
    server.abort();
}

async fn problem_response() -> impl IntoResponse {
    (
        StatusCode::UNAUTHORIZED,
        [
            ("content-type", "application/problem+json"),
            ("traceparent", TRACEPARENT),
        ],
        concat!(
            "{\"type\":\"https://id.registrystack.org/problems/registry-casework/",
            "authentication/refused\",\"title\":\"Sign-in required\",",
            "\"status\":401,\"detail\":\"Refresh the current session.\",",
            "\"code\":\"authentication.refused\",",
            "\"traceId\":\"0123456789abcdef0123456789abcdef\",",
            "\"futureMember\":true}"
        ),
    )
}

#[tokio::test]
async fn draft_read_maps_a_problem_bearing_404_to_the_typed_problem() {
    let app = Router::new().route(
        "/v1/review-tasks/{task}/draft",
        get(not_found_problem_response),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    let error = client
        .review_task_draft(
            CaseworkAuth::new(&token, "staff").with_source_profile("reviewer"),
            Uuid::from_u128(7),
        )
        .await
        .expect_err("a problem-bearing 404 names the refusal, not an absent draft");
    assert!(
        matches!(
            error,
            CaseworkClientError::Problem {
                status: 404,
                code: CaseworkProblemCode::RequestNotFound,
                ..
            }
        ),
        "unexpected error: {error:?}"
    );
    server.abort();
}

async fn not_found_problem_response() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        [
            ("content-type", "application/problem+json"),
            ("traceparent", TRACEPARENT),
        ],
        concat!(
            "{\"type\":\"https://id.registrystack.org/problems/registry-casework/",
            "request/not-found\",\"title\":\"Route not found\",",
            "\"status\":404,\"detail\":\"The requested Casework route does not exist.\",",
            "\"code\":\"request.not-found\",",
            "\"traceId\":\"0123456789abcdef0123456789abcdef\"}"
        ),
    )
}

#[tokio::test]
async fn draft_read_keeps_an_empty_404_as_an_absent_draft() {
    let app = Router::new().route(
        "/v1/review-tasks/{task}/draft",
        get(empty_not_found_response),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    let complete = client
        .review_task_draft(
            CaseworkAuth::new(&token, "staff").with_source_profile("reviewer"),
            Uuid::from_u128(7),
        )
        .await
        .expect("an empty 404 means no draft exists yet");
    assert!(complete.value.is_none());
    server.abort();
}

async fn empty_not_found_response() -> axum::http::Response<axum::body::Body> {
    axum::http::Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header("traceparent", TRACEPARENT)
        .body(axum::body::Body::empty())
        .expect("fixture response")
}

async fn task_context_response() -> impl IntoResponse {
    let snapshot = fixture_closure(ReviewPolicy {
        resubmission: Default::default(),
        correctable: Default::default(),
        required_answers: Default::default(),
        answer_roles: Default::default(),
        id: "standalone-answer".to_owned(),
        label: None,
        version: "1".to_owned(),
        purpose: ReviewPurpose::Approval,
        context: ReviewContextPolicy::Submitted,
        routing: Vec::new(),
        stages: vec![ReviewStagePolicy {
            id: "answer".to_owned(),
            label: None,
            public_progress_code: None,
            queue: "answers".to_owned(),
            deciding_profiles: vec!["staff".to_owned()],
            required_approvals: 1,
            outcomes: None,
            negative_decisions: ReviewNegativeDecisionMode::Settle,
            asks: None,
            exclude_initiator: false,
            exclude_previous_stage_reviewers: false,
        }],
        clocks: Vec::new(),
        retention: ReviewRetentionPolicy {
            terminal_retention_days: 30,
            accountability_retention_days: 30,
        },
        display_schema: json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {"summary": {"type": "string"}}
        }),
        result_schema: None,
        outcomes: approval_outcomes(),
    });
    let mut body = json!({
        "taskId": Uuid::nil(),
        "requestId": "10000000-0000-4000-8000-000000000001",
        "subject": {
            "source": "registry", "type": "record", "id": "record-1", "version": "1",
            "digest": ContentDigest::for_bytes(b"record-1")
        },
        "requesterReference": "requester-reference",
        "policy": snapshot.identity.clone(),
        "policyClosure": snapshot,
        "context": {"mode": "submitted", "snapshot": {"summary": "Frozen review"}}
    });
    body["futureTaskContextMember"] = json!({"safeToIgnore": true});
    body["subject"]["futureSubjectMember"] = json!(true);
    body["policy"]["futurePolicyMember"] = json!(true);
    body["context"]["futureContextMember"] = json!(true);
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("traceparent", TRACEPARENT),
        ],
        body.to_string(),
    )
}

async fn validation_problem_response() -> impl IntoResponse {
    (
        StatusCode::BAD_REQUEST,
        [
            ("content-type", "application/problem+json"),
            ("traceparent", TRACEPARENT),
            ("registry-casework-validation-path", "$.display/summary"),
            ("registry-casework-validation-reason", "schema-mismatch"),
        ],
        concat!(
            "{\"type\":\"https://id.registrystack.org/problems/registry-casework/",
            "request/invalid\",\"title\":\"Invalid request\",",
            "\"status\":400,\"detail\":\"The Casework request is invalid.\",",
            "\"code\":\"request.invalid\",",
            "\"traceId\":\"0123456789abcdef0123456789abcdef\"}"
        ),
    )
}

fn problem_json(code: &str, status: u16) -> String {
    let path = code.replace('.', "/");
    let (title, detail) = (code, "Safe detail.");
    format!(
        "{{\"type\":\"https://id.registrystack.org/problems/registry-casework/{path}\",\"title\":\"{title}\",\"status\":{status},\"detail\":\"{detail}\",\"code\":\"{code}\",\"traceId\":\"0123456789abcdef0123456789abcdef\"}}"
    )
}

async fn unknown_problem_response() -> impl IntoResponse {
    (
        StatusCode::CONFLICT,
        [
            ("content-type", "application/problem+json"),
            ("traceparent", TRACEPARENT),
        ],
        direct_response_additions()["problem"].to_string(),
    )
}

fn current_source_policy() -> ReviewContextPolicy {
    ReviewContextPolicy::CurrentSource {
        provider: "registry".into(),
        contract: registry_casework_client::ReviewContextContract {
            id: "registry-context".into(),
            revision: ContentDigest::for_bytes(b"contract"),
            schema_digest: ContentDigest::for_bytes(b"schema"),
        },
    }
}
fn fixture_closure(policy: ReviewPolicy) -> registry_casework_client::ReviewPolicyClosure {
    let provider = matches!(policy.context, ReviewContextPolicy::CurrentSource { .. });
    let queues: serde_json::Map<_, _> = policy
        .stages
        .iter()
        .map(|s| (s.queue.clone(), json!({"label":"Reviews"})))
        .collect();
    let providers = if provider {
        json!({"registry":{"capabilities":["human-display","service-status"],"sourceNamespace":"registry","deploymentRef":"registry-context","serviceProfiles":{"service-status":"status"}}})
    } else {
        json!({})
    };
    let mut policy_body = serde_json::to_value(&policy).expect("policy serializes");
    policy_body
        .as_object_mut()
        .expect("policy object")
        .remove("id");
    let project: registry_casework_core::CaseworkProject = serde_json::from_value(json!({
        "apiVersion":"id.registrystack.org/formats/casework/project/v1", "kind":"CaseworkProject", "project":{"id":"client-fixture","version":"1"},
        "accessProfiles":{"supervisor":{"actsAs":"supervisor","principalClaim":"sub","requiredScopes":["casework:supervisor"]},"administrator":{"actsAs":"administrator","principalClaim":"sub","requiredScopes":["casework:admin"]},"staff":{"actsAs":"staff","principalClaim":"sub","requiredScopes":["casework:staff"]},"requester":{"actsAs":"requester","principalClaim":"sub","requiredScopes":["casework:request"]}},
        "queues":queues, "reviewPolicies":{policy.id.clone(): policy_body}, "contextProviders":providers,
        "trustedProducers":{"requester":{"profile":"requester","issuer":"https://issuer.example","subject":"producer","trustedInitiatorIssuer":"https://issuer.example","trustedInitiatorPrincipalClaim":"sub","sourceNamespaces":["registry"],"reviewPolicies":[policy.id],"retention":{"receiptRetentionDays":30}}}
    })).expect("fixture project");
    assert!(
        project.check().is_ok(),
        "fixture findings: {:?}",
        project.findings()
    );
    policy.compile(&project).expect("compiled fixture policy")
}
fn enrich_tasks(value: &mut Value) {
    match value {
        Value::Object(object) => {
            if object.contains_key("taskId")
                && object.contains_key("stageIndex")
                && object.contains_key("state")
                && object.contains_key("eligibleProfiles")
            {
                object.insert(
                    "subject".into(),
                    json!({
                        "source":"registry", "type":"record", "id":"record-1", "version":"1",
                        "digest":ContentDigest::for_bytes(b"record-1"), "futureSubjectMember":true
                    }),
                );
                object.insert("requesterReference".into(), json!("record-1"));
                object.insert("receivedAt".into(), json!("2026-10-14T00:00:00Z"));
                object.insert("createdAt".into(), json!("2026-10-14T00:00:00Z"));
                object.entry("deadlineAt").or_insert(Value::Null);
                object.insert("futureTaskMember".into(), json!({"safeToIgnore": true}));
                if let Some(Value::Object(state)) = object.get_mut("state") {
                    if let Some(Value::Object(held)) = state.get_mut("held") {
                        held.insert("futureHeldMember".into(), json!(true));
                        if let Some(Value::Object(holder)) = held.get_mut("holder") {
                            holder.insert("futureHolderMember".into(), json!(true));
                        }
                    }
                    state.insert("futureStateMember".into(), json!(true));
                }
            }
            for value in object.values_mut() {
                enrich_tasks(value);
            }
        }
        Value::Array(values) => {
            for value in values {
                enrich_tasks(value);
            }
        }
        _ => {}
    }
}

/// The single approval outcome every fixture approval policy declares.
fn approval_outcomes() -> Vec<ReviewOutcomePolicy> {
    vec![ReviewOutcomePolicy {
        id: "approved".to_owned(),
        label: "Approve".to_owned(),
        settlement: ReviewOutcomeSettlement::Approved,
        reason_required: false,
        public_reason: ReviewPublicReasonRule::Optional,
        maximum_public_reason_length: None,
        result_required: false,
    }]
}

fn asked_body(task_id: Uuid, revision: i64, marker: Option<&str>, ask_state: &str) -> Value {
    let request_id = Uuid::from_u128(9);
    let mut task = json!({
        "taskId": task_id,
        "requestId": request_id,
        "stageIndex": 0,
        "stageId": "review",
        "queue": "reviews",
        "revision": revision,
        "eligibleProfiles": ["staff"],
        "state": {"held": {"holder": {"issuer": "https://issuer.example.test", "subject": "someone"}}},
        "heldByCaller": true,
    });
    if let Some(marker) = marker {
        task["marker"] = json!(marker);
    }
    let mut body = json!({
        "task": task,
        "ask": {
            "askId": Uuid::from_u128(11),
            "requestId": request_id,
            "subject": {
                "source":"registry", "type":"record", "id":"record-1", "version":"1",
                "digest":ContentDigest::for_bytes(b"record-1")
            },
            "text": "Send the signed form.",
            "wants": [{"kind": "answer", "futureWantMember": true}],
            "askedAt": "2026-10-14T00:00:00.000000Z",
            "state": ask_state,
            "futureAskMember": true,
        },
    });
    enrich_tasks(&mut body);
    body
}

async fn ask_over(
    body: Value,
    task_id: Uuid,
    ask: &registry_casework_client::ReviewTaskAskRequest,
) -> Result<
    registry_casework_client::CaseworkComplete<registry_casework_client::ReviewTaskAsked>,
    CaseworkClientError,
> {
    let app = Router::new()
        .route(
            "/v1/review-tasks/{task}/asks",
            post(task_context_fixture_response),
        )
        .with_state(body.to_string());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let outcome = client
        .ask_applicant(CaseworkAuth::new(&token, "staff"), task_id, 2, "ask-1", ask)
        .await;
    server.abort();
    outcome
}

fn the_ask() -> registry_casework_client::ReviewTaskAskRequest {
    registry_casework_client::ReviewTaskAskRequest {
        text: "Send the signed form.".to_owned(),
        wants: vec![registry_casework_client::ReviewAskWant::Answer {}],
    }
}

#[tokio::test]
async fn ask_applicant_returns_the_waiting_task_and_the_open_ask() {
    let task_id = Uuid::from_u128(7);
    let asked = ask_over(
        asked_body(task_id, 3, Some("waiting"), "open"),
        task_id,
        &the_ask(),
    )
    .await
    .expect("a conforming ask response")
    .value;
    assert_eq!(
        asked.task.marker,
        Some(registry_casework_client::ReviewTaskMarker::Waiting)
    );
    assert_eq!(
        asked.ask.state,
        registry_casework_client::ReviewAskState::Open
    );
}

#[tokio::test]
async fn ask_applicant_refuses_a_response_that_breaks_its_postconditions() {
    let task_id = Uuid::from_u128(7);
    let refused = |outcome: Result<_, CaseworkClientError>| {
        matches!(
            outcome,
            Err(CaseworkClientError::Protocol {
                status: 200,
                failure: CaseworkProtocolFailure::Body,
                ..
            })
        )
    };
    // The task carries no waiting marker.
    assert!(refused(
        ask_over(asked_body(task_id, 3, None, "open"), task_id, &the_ask()).await
    ));
    // The revision did not advance by one.
    assert!(refused(
        ask_over(
            asked_body(task_id, 4, Some("waiting"), "open"),
            task_id,
            &the_ask()
        )
        .await
    ));
    // The ask is not open.
    assert!(refused(
        ask_over(
            asked_body(task_id, 3, Some("waiting"), "answered"),
            task_id,
            &the_ask()
        )
        .await
    ));
    // The response is for another task.
    assert!(refused(
        ask_over(
            asked_body(Uuid::from_u128(8), 3, Some("waiting"), "open"),
            task_id,
            &the_ask()
        )
        .await
    ));
}

#[tokio::test]
async fn ask_applicant_refuses_an_invalid_ask_before_sending() {
    let task_id = Uuid::from_u128(7);
    let mut ask = the_ask();
    ask.text = String::new();
    assert!(matches!(
        ask_over(
            asked_body(task_id, 3, Some("waiting"), "open"),
            task_id,
            &ask
        )
        .await,
        Err(CaseworkClientError::InvalidRequest { .. })
    ));
}

#[tokio::test]
async fn review_task_context_carries_the_asks_and_tasks_the_marker() {
    let mut body = context_body(
        ReviewContextPolicy::Submitted,
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {"summary": {"type": "string"}}
        }),
        json!({"mode": "submitted", "snapshot": {"summary": "Frozen review"}}),
    );
    body["asks"] = direct_response_additions()["asks"].clone();
    let context = serve_context(body.clone())
        .await
        .expect("context with asks")
        .value;
    assert_eq!(context.asks.len(), 1);
    assert_eq!(
        context.asks[0].state,
        registry_casework_client::ReviewAskState::Answered
    );
    assert_eq!(
        context.asks[0].wants,
        vec![
            registry_casework_client::ReviewAskWant::Answer {},
            registry_casework_client::ReviewAskWant::Document {},
        ]
    );
    let answer = context.asks[0].answer.as_ref().expect("source answer");
    assert_eq!(answer.text.as_deref(), Some("Synthetic answer"));
    let document = &answer.documents[0];
    assert_eq!(document.id, "document-1");
    assert_eq!(document.byte_size, 42);
    assert_eq!(
        document.download.as_ref().expect("download").path,
        "/documents/document-1"
    );

    for (pointer, invalid_value) in [
        ("/asks/0/wants/0/kind", json!("future-want")),
        ("/asks/0/answer/documents/0/byteSize", json!("42")),
        ("/asks/0/answer/documents/0/download/path", Value::Null),
    ] {
        let mut invalid = body.clone();
        *invalid.pointer_mut(pointer).expect("known fixture field") = invalid_value;
        assert!(matches!(
            serve_context_rejection(invalid).await,
            CaseworkClientError::Protocol {
                status: 200,
                failure: CaseworkProtocolFailure::Body,
                ..
            }
        ));
    }
}

fn applicant_form_fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/applicant-form-response.json")).unwrap()
}

fn applicant_form_json(template: &Value, raw_wants: &str) -> String {
    template.to_string().replace(r#""__WANTS__""#, raw_wants)
}

#[tokio::test]
async fn applicant_forms_survive_reviewer_http_response_projection() {
    let fixture = applicant_form_fixture();
    let wants = fixture["validWants"].as_str().unwrap();
    let request: registry_casework_client::ReviewTaskAskRequest =
        serde_json::from_value(fixture["askRequest"].clone()).unwrap();
    let body = serde_json::from_str(&applicant_form_json(&fixture["askResponse"], wants)).unwrap();
    let task_id = Uuid::from_u128(7);
    let asked = ask_over(body, task_id, &request)
        .await
        .expect("form ask")
        .value;
    assert_eq!(asked.ask.ask_id, Uuid::from_u128(11));
    assert_eq!(asked.ask.wants, request.wants);

    let context_body = applicant_form_json(&fixture["contextResponse"], wants);
    let context = serve_context_json(context_body, task_id)
        .await
        .expect("reviewer context with a Form answer")
        .value;
    assert_eq!(context.additional_forms["extra-details"], "Extra details");
    assert_eq!(
        context.messages.as_ref(),
        Some(&fixture["contextResponse"]["messages"])
    );
    let ask = &context.asks[0];
    assert_eq!(ask.ask_id, asked.ask.ask_id);
    assert_eq!(ask.task_id, asked.task.task_id);
    assert_eq!(ask.wants, request.wants);
    let answer = ask.answer.as_ref().expect("answer");
    assert_eq!(answer.answered_at, ask.answered_at.unwrap());
    assert_eq!(answer.form_entries.len(), 2);
    assert_eq!(answer.form_entries[0].id, Uuid::from_u128(21));
    assert_eq!(
        serde_json::to_value(&answer.form_entries[0].input).unwrap(),
        fixture["contextResponse"]["asks"][0]["answer"]["formEntries"][0]["input"]
    );
    assert_eq!(answer.form_entries[1].id, Uuid::from_u128(22));
    assert!(answer.form_entries[1].contract_changed);
    assert!(answer.form_entries[1].input.is_none());
    let document = &answer.documents[0];
    assert_eq!(document.id, "attachment-1");
    assert_eq!(document.sha256, "a".repeat(64));
    let download = document.download.as_ref().expect("download");
    assert_eq!(download.method, "GET");
    assert_eq!(download.operation, "attachmentDownload");
    assert_eq!(download.access_profile, "reviewer");
    assert_eq!(download.path, "/v1/attachments/attachment-1");
}

#[tokio::test]
async fn ask_applicant_refuses_wants_different_from_the_submitted_ask() {
    let fixture = applicant_form_fixture();
    let request = serde_json::from_value(fixture["askRequest"].clone()).unwrap();
    let mut unexpected = Vec::new();
    for (name, wants) in fixture["mismatchedWants"].as_object().unwrap() {
        let body = serde_json::from_str(&applicant_form_json(
            &fixture["askResponse"],
            wants.as_str().unwrap(),
        ))
        .unwrap();
        if !matches!(
            ask_over(body, Uuid::from_u128(7), &request).await,
            Err(CaseworkClientError::Protocol {
                status: 200,
                failure: CaseworkProtocolFailure::Body,
                ..
            })
        ) {
            unexpected.push(name);
        }
    }
    assert!(
        unexpected.is_empty(),
        "expected body refusals for {unexpected:?}"
    );
}

#[tokio::test]
async fn applicant_form_context_enforces_provider_entry_invariants() {
    let fixture = applicant_form_fixture();
    let template = &fixture["contextResponse"];
    let wants = fixture["validWants"].as_str().unwrap();
    let entry = &template["asks"][0]["answer"]["formEntries"][0];
    let entries: Vec<_> = (0..33)
        .map(|index| {
            let mut entry = entry.clone();
            entry["id"] = json!(Uuid::from_u128(100 + index));
            entry
        })
        .collect();
    let mut cases = fixture["invalidFormEntries"].as_object().unwrap().clone();
    cases.insert("over-limit".into(), json!(entries));
    let task_id = Uuid::from_u128(7);
    let mut body = template.clone();
    body["asks"][0]["answer"]["formEntries"] = json!(entries[..32]);
    let response = serve_context_json(applicant_form_json(&body, wants), task_id)
        .await
        .expect("32 valid entries")
        .value;
    assert_eq!(
        response.asks[0].answer.as_ref().unwrap().form_entries.len(),
        32
    );

    let mut unexpected = Vec::new();
    for (name, entries) in cases {
        body["asks"][0]["answer"]["formEntries"] = entries;
        if !matches!(
            serve_context_json(applicant_form_json(&body, wants), task_id).await,
            Err(CaseworkClientError::Protocol {
                status: 200,
                failure: CaseworkProtocolFailure::Body,
                ..
            })
        ) {
            unexpected.push(name);
        }
    }
    assert!(
        unexpected.is_empty(),
        "expected body refusals for {unexpected:?}"
    );
}

#[tokio::test]
async fn applicant_form_context_refuses_invalid_wants_and_binding_drift() {
    let fixture = applicant_form_fixture();
    let template = &fixture["contextResponse"];
    let task_id = Uuid::from_u128(7);
    for (name, invalid) in fixture["invalidWants"].as_object().unwrap() {
        assert!(
            matches!(
                serve_context_json(
                    applicant_form_json(template, invalid.as_str().unwrap()),
                    task_id
                )
                .await,
                Err(CaseworkClientError::Protocol {
                    failure: CaseworkProtocolFailure::Body,
                    ..
                })
            ),
            "{name}"
        );
    }
    let body: Value = serde_json::from_str(&applicant_form_json(
        template,
        fixture["validWants"].as_str().unwrap(),
    ))
    .unwrap();
    for (pointer, invalid) in [
        ("/asks/0/state", json!({"answered":null})),
        (
            "/asks/0/answer/formEntries/0",
            json!([Uuid::from_u128(21), "2026-10-14T01:00:00Z", {}]),
        ),
        ("/asks/0/answer/formEntries/0/input", json!([])),
        (
            "/asks/0/answer/documents/0/download",
            json!([
                "GET",
                "attachmentDownload",
                "reviewer",
                "/v1/attachments/attachment-1"
            ]),
        ),
    ] {
        let mut malformed = body.clone();
        *malformed
            .pointer_mut(pointer)
            .expect("context fixture member") = invalid;
        assert!(
            matches!(
                serve_context_json(malformed.to_string(), task_id).await,
                Err(CaseworkClientError::Protocol {
                    failure: CaseworkProtocolFailure::Body,
                    ..
                })
            ),
            "{pointer}"
        );
    }
    for pointer in [
        "/taskId",
        "/context/projection/binding/digest",
        "/policy/digest",
        "/policyClosure/identity/digest",
    ] {
        let mut drift = body.clone();
        let member = drift.pointer_mut(pointer).expect("binding fixture");
        *member = if pointer == "/taskId" {
            json!(Uuid::from_u128(42))
        } else {
            json!(ContentDigest::for_bytes(b"drift"))
        };
        assert!(
            matches!(
                serve_context_json(drift.to_string(), task_id).await,
                Err(CaseworkClientError::Protocol {
                    failure: CaseworkProtocolFailure::Body,
                    ..
                })
            ),
            "{pointer}"
        );
    }
}

#[tokio::test]
async fn omitted_profile_sends_no_access_profile_query_or_header() {
    let observations = Arc::new(Mutex::new(Vec::<(String, HeaderMap)>::new()));
    let app = Router::new()
        .route("/v1/directory/absences", get(capture_absences))
        .with_state(observations.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let address = listener.local_addr().expect("fixture address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve fixture");
    });

    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("fixture URL"),
    ))
    .expect("client");
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    client
        .absences(CaseworkAuth::without_profile(&token))
        .await
        .expect("absences without profile");

    let observations = observations.lock().expect("observations");
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].0, "/v1/directory/absences");
    assert!(observations[0].1.get("registry-casework-profile").is_none());
    assert!(observations[0].1.get("registry-review-profile").is_none());
    server.abort();
}

struct FixtureServer {
    client: CaseworkClient,
    server: tokio::task::JoinHandle<()>,
}

impl FixtureServer {
    async fn start(app: Router) -> Self {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind fixture");
        let address = listener.local_addr().expect("fixture address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve fixture");
        });
        let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
            Url::parse(&format!("http://{address}/")).expect("fixture URL"),
        ))
        .expect("client");
        Self { client, server }
    }
}

impl Drop for FixtureServer {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn explicit_review_task(
    task_id: Uuid,
    title: Option<&str>,
    deadline_at: Option<&str>,
    state: Value,
    held_by_caller: Option<Value>,
) -> Value {
    let mut task = json!({
        "taskId": task_id,
        "requestId": Uuid::from_u128(9),
        "subject": {
            "source": "registry",
            "type": "record",
            "id": "record-1",
            "version": "1",
            "digest": ContentDigest::for_bytes(b"record-1"),
        },
        "requesterReference": "record-1",
        "deadlineAt": deadline_at,
        "receivedAt": "2026-10-14T00:00:00Z",
        "createdAt": "2026-10-14T00:00:00Z",
        "stageIndex": 0,
        "stageId": "review",
        "queue": "reviews",
        "revision": 3,
        "eligibleProfiles": ["staff"],
        "state": state,
    });
    if let Some(title) = title {
        task["title"] = json!(title);
    }
    if let Some(held) = held_by_caller {
        task["heldByCaller"] = held;
    }
    task
}

#[tokio::test]
async fn review_task_preserves_title_and_held_by_caller_values() {
    let task_id = Uuid::from_u128(7);
    let held_self = json!({"held": {"holder": {"issuer": "https://issuer.example.test", "subject": "current-reviewer"}}});
    let held_colleague = json!({"held": {"holder": {"issuer": "https://issuer.example.test", "subject": "colleague-reviewer"}}});
    let cases = [
        (
            explicit_review_task(
                task_id,
                Some("Verify business licence"),
                Some("2026-10-20T00:00:00Z"),
                held_self,
                Some(json!(true)),
            ),
            Some("Verify business licence"),
            true,
        ),
        (
            explicit_review_task(
                task_id,
                Some("Verify business licence"),
                Some("2026-10-20T00:00:00Z"),
                held_colleague,
                Some(json!(false)),
            ),
            Some("Verify business licence"),
            false,
        ),
        (
            explicit_review_task(task_id, None, None, json!("open"), Some(json!(false))),
            None,
            false,
        ),
    ];
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    for (body, expected_title, expected_held) in cases {
        let fixture = FixtureServer::start(Router::new().route(
            "/v1/review-tasks/{task}",
            get(move || {
                let body = body.clone();
                async move { json_fixture_response(body) }
            }),
        ))
        .await;
        let returned = fixture
            .client
            .review_task(CaseworkAuth::new(&token, "staff"), task_id)
            .await
            .expect("conforming review task")
            .value;
        assert_eq!(returned.title.as_deref(), expected_title);
        assert_eq!(returned.held_by_caller, expected_held);
        let round_tripped = serde_json::to_value(&returned).expect("serialize review task");
        assert_eq!(round_tripped["heldByCaller"], json!(expected_held));
        assert_eq!(
            round_tripped.get("title").and_then(Value::as_str),
            expected_title
        );
    }
}

#[tokio::test]
async fn review_tasks_mixed_inbox_distinguishes_caller_and_colleague_holdings() {
    let caller_task_id = Uuid::from_u128(101);
    let colleague_task_id = Uuid::from_u128(102);
    let page = json!({
        "items": [
            explicit_review_task(
                caller_task_id,
                Some("Claimed by current reviewer"),
                Some("2026-10-20T00:00:00Z"),
                json!({"held": {"holder": {"issuer": "https://issuer.example.test", "subject": "current-reviewer"}}}),
                Some(json!(true)),
            ),
            explicit_review_task(
                colleague_task_id,
                Some("Claimed by colleague"),
                Some("2026-10-21T00:00:00Z"),
                json!({"held": {"holder": {"issuer": "https://issuer.example.test", "subject": "colleague-reviewer"}}}),
                Some(json!(false)),
            ),
        ],
        "status": "complete",
    });
    let fixture = FixtureServer::start(Router::new().route(
        "/v1/review-tasks",
        get(move || {
            let page = page.clone();
            async move { json_fixture_response(page) }
        }),
    ))
    .await;
    let token = BearerToken::new("one-call-secret").expect("fixture token");
    let returned = fixture
        .client
        .review_tasks(CaseworkAuth::new(&token, "staff"), &Default::default())
        .await
        .expect("mixed inbox page")
        .value;
    assert_eq!(returned.items.len(), 2);
    assert_eq!(returned.items[0].task_id, caller_task_id);
    assert_eq!(
        returned.items[0].title.as_deref(),
        Some("Claimed by current reviewer")
    );
    assert!(returned.items[0].held_by_caller);
    assert_eq!(
        returned.items[0].state,
        registry_casework_client::ReviewTaskState::Held {
            holder: IssuerPrincipal {
                issuer: "https://issuer.example.test".to_owned(),
                subject: "current-reviewer".to_owned(),
            },
        }
    );
    assert_eq!(returned.items[1].task_id, colleague_task_id);
    assert_eq!(
        returned.items[1].title.as_deref(),
        Some("Claimed by colleague")
    );
    assert!(!returned.items[1].held_by_caller);
    assert_eq!(
        returned.items[1].state,
        registry_casework_client::ReviewTaskState::Held {
            holder: IssuerPrincipal {
                issuer: "https://issuer.example.test".to_owned(),
                subject: "colleague-reviewer".to_owned(),
            },
        }
    );
}

#[tokio::test]
async fn review_task_wire_refuses_missing_held_by_caller() {
    let task_id = Uuid::from_u128(7);
    let held_state = json!({"held": {"holder": {"issuer": "https://issuer.example.test", "subject": "current-reviewer"}}});
    let missing_held = explicit_review_task(
        task_id,
        Some("Verify business licence"),
        Some("2026-10-20T00:00:00Z"),
        held_state.clone(),
        None,
    );
    let mut ask_body = asked_body(task_id, 3, Some("waiting"), "open");
    ask_body["task"]
        .as_object_mut()
        .expect("task object")
        .remove("heldByCaller");
    let single_body = missing_held.clone();
    let page_body = json!({"items": [missing_held.clone()], "status": "complete"});
    let fixture = FixtureServer::start(
        Router::new()
            .route(
                "/v1/review-tasks/{task}",
                get(move || {
                    let single_body = single_body.clone();
                    async move { json_fixture_response(single_body) }
                }),
            )
            .route(
                "/v1/review-tasks",
                get(move || {
                    let page_body = page_body.clone();
                    async move { json_fixture_response(page_body) }
                }),
            )
            .route(
                "/v1/review-tasks/{task}/asks",
                post(move || {
                    let ask_body = ask_body.clone();
                    async move { json_fixture_response(ask_body) }
                }),
            ),
    )
    .await;
    let token = BearerToken::new("one-call-secret").expect("fixture token");

    let assert_body_refusal = |label: &str, result: Result<(), CaseworkClientError>| {
        assert!(
            matches!(
                result,
                Err(CaseworkClientError::Protocol {
                    status: 200,
                    failure: CaseworkProtocolFailure::Body,
                    ..
                })
            ),
            "{label} must fail decode with a protocol body error"
        );
    };

    assert_body_refusal(
        "review_task",
        fixture
            .client
            .review_task(CaseworkAuth::new(&token, "staff"), task_id)
            .await
            .map(|_| ()),
    );
    assert_body_refusal(
        "review_tasks",
        fixture
            .client
            .review_tasks(CaseworkAuth::new(&token, "staff"), &Default::default())
            .await
            .map(|_| ()),
    );
    assert_body_refusal(
        "ask_applicant",
        fixture
            .client
            .ask_applicant(
                CaseworkAuth::new(&token, "staff"),
                task_id,
                2,
                "ask-1",
                &the_ask(),
            )
            .await
            .map(|_| ()),
    );

    let enriched = FixtureServer::start(
        Router::new()
            .route("/v1/review-tasks/{task}", get(review_task_fixture_response))
            .with_state(missing_held),
    )
    .await;
    assert_body_refusal(
        "enriched review_task without heldByCaller",
        enriched
            .client
            .review_task(CaseworkAuth::new(&token, "staff"), task_id)
            .await
            .map(|_| ()),
    );

    for (label, invalid_value) in [
        ("null heldByCaller", Value::Null),
        ("string heldByCaller", json!("true")),
    ] {
        let invalid_body = explicit_review_task(
            task_id,
            Some("Verify business licence"),
            None,
            held_state.clone(),
            Some(invalid_value),
        );
        let invalid = FixtureServer::start(Router::new().route(
            "/v1/review-tasks/{task}",
            get(move || {
                let invalid_body = invalid_body.clone();
                async move { json_fixture_response(invalid_body) }
            }),
        ))
        .await;
        assert_body_refusal(
            label,
            invalid
                .client
                .review_task(CaseworkAuth::new(&token, "staff"), task_id)
                .await
                .map(|_| ()),
        );
    }
}

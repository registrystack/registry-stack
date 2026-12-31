// SPDX-License-Identifier: Apache-2.0
//! A step without a filed record asks the office about the run itself.
use super::*;
use registry_platform_httputil::{client::StaticToken, PeerPolicy};

fn policy() -> ReviewPolicyClosure {
    let mut project = registry_platform_yaml::Reader::new("casework.yaml")
        .scan(include_bytes!(
            "../../../../../products/casework/examples/standalone-decision/casework.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    let definition = &mut project["reviewPolicies"]["decision"];
    definition["purpose"] = json!("approval");
    for (outcome, settlement) in [("confirmed", "approved"), ("rejected", "changes-requested")] {
        definition["outcomes"][outcome]["settlement"] = json!(settlement);
    }
    let mut policy = definition.clone();
    policy["id"] = json!("decision");
    let policy: registry_casework_client::ReviewPolicy = serde_json::from_value(policy).unwrap();
    policy
        .compile(&serde_json::from_value(project).unwrap())
        .unwrap()
}

fn office(policy: &ReviewPolicyClosure) -> Office {
    let binding = policy.binding();
    let config = json!({
        "producerId":"requester","source":"standalone",
        "policy":binding,
        "display":{"summary":"reason","reference":"order"},
        "outcomes":{"confirmed":{"code":"approved","settlement":"approved"}},
        "publicReason":"message"
    });
    let mut config: Config = serde_json::from_value(config).unwrap();
    config.outcomes.insert(
        "rejected".parse().unwrap(),
        HumanOutcome {
            settlement: Settlement::ChangesRequested,
            code: Settlement::RETURN_CODE.parse().unwrap(),
        },
    );
    let operation: Operation = serde_json::from_value(json!({
        "activity":"request-decision","recipient":"office","purpose":"refund",
        "settings":{"policy":"decision","version":"1"},
        "inputs":{"reason":{"type":"string","maximumLength":160,"basis":"proposed"},
            "order":{"type":"string","maximumLength":120,"basis":"proposed"}},
        "outputs":{"status":{"type":"code","basis":"confirmed",
                "codes":["approved","changes-requested","superseded","cancelled"]},
            "message":{"type":"string","maximumLength":2000,"basis":"confirmed",
                "optional":true,"on":["approved","changes-requested"]}},
        "origins":{},
        "recovery":{"method":"lookup","protection":"business-key","maximumAttempts":3,
            "retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":86400,
            "settlement":"by-key","reconciliationIntervalSeconds":30}
    }))
    .unwrap();
    config.check_operation(&operation).unwrap();
    config.check_case(&operation).unwrap();
    Office {
        group: None,
        config,
        client: CaseworkClient::new(CaseworkClientConfig::new(
            "https://office.example.test".parse().unwrap(),
            PeerPolicy::AcceptDevelopmentPeer,
        ))
        .unwrap(),
        token: Arc::new(StaticToken::new("synthetic").unwrap()),
        profile: "requester".into(),
        binding: Binding {
            destination: "casework.support".into(),
            audience: "urn:example:office".into(),
            role: "refund-worker".into(),
            kind: registry_flow::Kind::Review,
            owner_expiry: false,
            maximum_attempts: 3,
            retry_delay_seconds: 5,
            attempt_timeout_milliseconds: 3000,
            recovery_seconds: 3600,
            receipt_seconds: 86400,
            business_uniqueness: true,
        },
        operation,
        name: "offices.review".into(),
        process: "refund".into(),
        step: "ask".into(),
        deadline: None,
        fields: BTreeMap::new(),
        collections: BTreeMap::new(),
        groups: BTreeMap::new(),
    }
}

fn request(office: &Office, run: Uuid, key: &str, reason: &str) -> Invocation {
    let values = json!({"reason":reason,"order":"A-17"});
    Invocation {
        run,
        step: office.step.clone(),
        operation: office.name.clone(),
        operation_key: key.into(),
        destination: office.binding.destination.clone(),
        audience: office.binding.audience.clone(),
        service_role: office.binding.role.clone(),
        binding_revision: "binding".into(),
        call: json!({"operation":office.name,"step":office.step,"policy":"decision",
            "version":"1","values":values}),
        protected: json!({"process":"refund","procedure":"refund","step":"ask","roles":{},
            "steps":{},"occurrence":{"step":"ask"},"workId":Uuid::new_v4(),"round":1}),
        deadline_seconds: None,
    }
}

#[test]
fn a_case_of_the_run_names_nobody_who_asked() {
    let policy = policy();
    let mut office = office(&policy);
    office.check_policy(&policy).unwrap();
    let run = Uuid::new_v4();
    let first = office
        .submission(&request(&office, run, "first", "The parcel came back."))
        .unwrap();
    let case = first.request();
    assert_eq!(case.subject.source, "standalone");
    assert_eq!(case.subject.subject_type, "flow-run");
    assert_eq!(case.subject.id, run.to_string());
    assert_eq!(case.initiator, None);
    assert_eq!(case.first_submitted_at, None);
    assert_eq!(case.requester_reference, "first");
    let ReviewContext::Submitted { snapshot } = &case.context else {
        panic!("the office sees the submitted values")
    };
    assert_eq!(
        *snapshot,
        json!({"summary":"The parcel came back.","reference":"A-17"})
    );
    policy.validate_display(snapshot).unwrap();
    // A later round shows other values about the same case. The office accepts
    // it as new work of one subject, never as a changed subject.
    let second = office
        .submission(&request(&office, run, "second", "The sender sent a photo."))
        .unwrap();
    assert_eq!(second.request().subject, case.subject);
    assert_ne!(
        second.digest(&office.config).unwrap(),
        first.digest(&office.config).unwrap()
    );
    office.step = "ask_again".into();
    let other = office
        .submission(&request(&office, run, "third", "The parcel came back."))
        .unwrap();
    assert_eq!(other.request().subject, case.subject);
    let elsewhere = office
        .submission(&request(&office, Uuid::new_v4(), "fourth", "Another one."))
        .unwrap();
    assert_ne!(elsewhere.request().subject, case.subject);
    assert!(office
        .submission(&request(&office, Uuid::nil(), "fifth", "No run."))
        .is_err());
}

#[test]
fn a_policy_that_keeps_the_person_who_asked_away_needs_that_person() {
    let mut policy = policy();
    policy.stages[0].exclude_initiator = true;
    let office = office(&policy);
    assert!(matches!(office.check_policy(&policy), Err(Error::Denied)));
    let problem = office.config.preflight_problem("offices.review").unwrap();
    assert_eq!(problem.code, "flow.review.case-unavailable");
    assert!(problem.suggested_action.contains("excludeInitiator"));
    assert!(problem.suggested_action.contains("public reasons"));
}

#[test]
fn a_returned_case_is_an_ordinary_outcome_of_the_run() {
    let policy = policy();
    let office = office(&policy);
    assert!(!office.config.formal_return());
    let request = request(&office, Uuid::new_v4(), "first", "The parcel came back.");
    let body = office.submission(&request).unwrap();
    let receipt = acceptance(&office.config, &body);
    let result = ReviewResult {
        request_id: receipt.accepted.request_id,
        result_id: Uuid::new_v4(),
        status: ReviewResultStatus::ChangesRequested,
        subject: receipt.accepted.subject.clone(),
        policy: receipt.accepted.policy.clone(),
        submission_digest: receipt.accepted.submission_digest.clone(),
        outcome: Some("rejected".into()),
        public_reason: Some("Add a photo.".into()),
        result: None,
        completed_at: receipt.created_at + chrono::TimeDelta::seconds(45),
        available_until: receipt.recovery_deadline,
    };
    dispatch::verify_release(&policy, &receipt, &result).unwrap();
    assert_eq!(
        office
            .config
            .project(&result, &office.operation.outputs)
            .unwrap(),
        json!({"status":"changes-requested","message":"Add a photo."})
    );
}

#[test]
fn a_filed_record_is_configured_completely_or_not_at_all() {
    let policy = policy();
    let office = office(&policy);
    for field in [
        "subject",
        "subjectType",
        "initiatorIssuer",
        "initiatorClaim",
    ] {
        let mut filed = json!({"producerId":"water","source":"waterworks","subjectType":"well",
            "policy":{"id":"sampling","version":"4","digest":ContentDigest::for_bytes(b"sampling")},
            "initiatorIssuer":"https://id.example.test","initiatorClaim":"sub",
            "subject":"sourceHandle","display":{"zone":"area"},
            "results":{"sampleDate":"collected","quality":"finding"},
            "outcomes":{"sampled":{"code":"ready","settlement":"answered"},
                "unreachable":{"code":"blocked","settlement":"answered"}},
            "outcome":"response","completedAt":"answeredAt"});
        filed.as_object_mut().unwrap().remove(field).unwrap();
        let config: Config = serde_json::from_value(filed).unwrap();
        assert!(config.check_operation(&operation()).is_err(), "{field}");
    }
    // The step says who filed a record, and the settings do not, or the reverse.
    let mut named = office.operation.clone();
    named.initiator =
        serde_json::from_value(json!({"group":"filing","field":"initiator"})).unwrap();
    assert!(office.config.check_case(&named).is_err());
    assert!(configuration().check_case(&operation()).is_err());
    // Casework checks an earlier answer against the filed record.
    let mut answers = office.config.clone();
    answers.answers = serde_json::from_value(json!({"check":"finding"})).unwrap();
    assert!(answers.check_operation(&office.operation).is_err());
}

#[test]
fn only_caseworks_own_answer_about_a_work_id_lets_a_question_go_again() {
    use dispatch::may_send_again;
    use registry_casework_client::CaseworkProtocolFailure;
    let problem = |status, code| CaseworkClientError::Problem {
        status,
        code,
        problem_type: None,
        detail: None,
        trace_id: None,
        validation: None,
    };
    let absent = problem(404, CaseworkProblemCode::RequestNotFound);
    let office = office(&policy());
    let body = office
        .submission(&request(&office, Uuid::new_v4(), "first", "It came back."))
        .unwrap();
    assert!(may_send_again(&body, &absent));
    for other in [
        problem(403, CaseworkProblemCode::AuthenticationRefused),
        problem(410, CaseworkProblemCode::IdempotencyExpired),
        // The page of a proxy, or an answer that never came.
        CaseworkClientError::Protocol {
            status: 404,
            failure: CaseworkProtocolFailure::MediaType,
            trace_id: None,
        },
        CaseworkClientError::Transport {
            kind: TransportKind::Timeout,
        },
    ] {
        assert!(!may_send_again(&body, &other), "{other}");
    }
    // Casework can forget a request without a work ID.
    let Body::Work(work) = body else {
        panic!("a run of this format has a work ID")
    };
    let timed = Body::Timed(TimedReviewCreateRequest {
        request: work.request.clone(),
        expires_after_seconds: 3600,
    });
    for legacy in [timed, Body::Ordinary(work.request)] {
        assert!(!may_send_again(&legacy, &absent));
    }
}

// SPDX-License-Identifier: Apache-2.0
//! A step without a filed record asks the office about the run itself.
use super::*;
use registry_platform_httputil::{client::StaticToken, PeerPolicy};
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn policy() -> ReviewPolicyClosure {
    changed_policy(|_| ())
}

/// The policy after its office changed the definition.
fn changed_policy(change: impl FnOnce(&mut Value)) -> ReviewPolicyClosure {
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
    change(definition);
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
        prior: false,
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

/// Status, body, and whether the answer names what the office supports.
type Answer = (u16, Value, bool);

/// Let the office answer a close and these paths. It ends each connection
/// about another path without an answer, and lists what it was asked.
async fn answering(
    office: &mut Office,
    key: &str,
    answers: Vec<(String, Answer)>,
) -> Arc<Mutex<Vec<String>>> {
    use registry_review_protocol::{
        review_submission_key_digest, REVIEW_CLOSE_CONTRACT, REVIEW_CLOSE_HEADER,
        REVIEW_EXPIRY_CONTRACT, REVIEW_EXPIRY_HEADER, REVIEW_SUBMISSION_CLOSE_PATH,
        REVIEW_SUBMISSION_DIGEST_HEADER, REVIEW_WORK_CONTRACT, REVIEW_WORK_HEADER,
    };
    let answers: BTreeMap<_, _> = answers.into_iter().collect();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}/", listener.local_addr().unwrap());
    office.client = CaseworkClient::new(CaseworkClientConfig::new(
        origin.parse().unwrap(),
        PeerPolicy::AcceptDevelopmentPeer,
    ))
    .unwrap();
    let producer = office.config.producer_id.as_str().to_owned();
    let key_digest = review_submission_key_digest(&producer, key);
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            let head = String::from_utf8(head).unwrap();
            let header = |name: &str| {
                head.lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(key, _)| key.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value.trim().to_owned())
            };
            let length = header("content-length").map_or(0, |n| n.parse().unwrap());
            stream.read_exact(&mut vec![0; length]).await.unwrap();
            // The access profile stands in the query.
            let target = head.split_whitespace().nth(1).unwrap();
            let path = target.split('?').next().unwrap().to_owned();
            let answer = answers.get(&path).cloned().or_else(|| {
                (path == REVIEW_SUBMISSION_CLOSE_PATH).then(|| {
                    let digest = header(REVIEW_SUBMISSION_DIGEST_HEADER).unwrap();
                    let body = json!({"disposition":"prevented","keyDigest":key_digest,
                        "submissionDigest":digest});
                    (200, body, true)
                })
            });
            seen.lock().unwrap().push(path);
            let Some((status, body, supports)) = answer else {
                continue;
            };
            let body = body.to_string();
            let media = if status < 400 { "json" } else { "problem+json" };
            let support = if supports {
                format!(
                    "{REVIEW_CLOSE_HEADER}: {REVIEW_CLOSE_CONTRACT}\r\n\
                     {REVIEW_WORK_HEADER}: {REVIEW_WORK_CONTRACT}\r\n\
                     {REVIEW_EXPIRY_HEADER}: {REVIEW_EXPIRY_CONTRACT}\r\n"
                )
            } else {
                String::new()
            };
            let reply = format!(
                "HTTP/1.1 {status} Answer\r\ncontent-type: application/{media}\r\n\
                 content-length: {}\r\nregistry-review-producer: {producer}\r\n{support}\
                 traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\
                 connection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    asked
}

#[tokio::test]
async fn a_close_uses_the_policy_that_the_question_was_sent_with() {
    let policy = policy();
    let mut office = office(&policy);
    let asked = answering(&mut office, "first", vec![]).await;
    let mut sent = request(&office, Uuid::new_v4(), "first", "It came back.");
    // Without the kept policy the present one is needed, and it is gone.
    assert!(!matches!(
        office.observe(&sent, Mode::Close, None).await,
        Observation::Closed { .. }
    ));
    asked.lock().unwrap().clear();
    sent.protected["prepared"] = json!({"policy": policy});
    let closed = office.observe(&sent, Mode::Close, None).await;
    let Observation::Closed { evidence } = closed else {
        panic!("the office closed the key")
    };
    assert_eq!(evidence["prevented"], true);
    assert_eq!(
        *asked.lock().unwrap(),
        [registry_review_protocol::REVIEW_SUBMISSION_CLOSE_PATH]
    );
}

const POLICY: &str = "/v1/review-policies/decision";

fn problem(code: CaseworkProblemCode, status: u16) -> Answer {
    let code = code.code().to_owned();
    let kind = code.replace('.', "/");
    let body = json!({
        "type":format!("https://id.registrystack.org/problems/registry-casework/{kind}"),
        "title":"Refused","status":status,"detail":"The office refused the request.",
        "code":code,"traceId":"4bf92f3577b34da6a3ce929d0e0e4736"});
    (status, body, true)
}

/// What the office says after it replaced or removed the policy.
fn replaced() -> Vec<(&'static str, Answer)> {
    let next = json!(changed_policy(|definition| {
        definition["version"] = json!("2");
        definition["outcomes"]["confirmed"]["label"] = json!("Approve the refund");
    }));
    vec![
        ("replaced", (200, next.clone(), true)),
        ("replaced by one that supports less", (200, next, false)),
        (
            "removed",
            problem(CaseworkProblemCode::RequestNotFound, 404),
        ),
    ]
}

/// The office approves the question that this receipt is about.
fn approval(receipt: &ReviewAcceptance) -> ReviewResult {
    ReviewResult {
        request_id: receipt.accepted.request_id,
        result_id: Uuid::new_v4(),
        status: ReviewResultStatus::Approved,
        subject: receipt.accepted.subject.clone(),
        policy: receipt.accepted.policy.clone(),
        submission_digest: receipt.accepted.submission_digest.clone(),
        outcome: Some("confirmed".into()),
        public_reason: Some("Paid back.".into()),
        result: None,
        completed_at: receipt.created_at + chrono::TimeDelta::seconds(45),
        available_until: receipt.recovery_deadline,
    }
}

#[tokio::test]
async fn a_question_without_a_kept_policy_is_read_and_closed_after_the_policy_changed() {
    use registry_review_protocol::{
        review_result_path, review_submission_key_digest, REVIEW_SUBMISSION_ACCEPTANCE_PATH,
        REVIEW_SUBMISSION_CLOSE_PATH, REVIEW_WORK_SUBMISSION_PATH,
    };
    for (case, present) in replaced() {
        let mut office = office(&policy());
        let sent = request(&office, Uuid::new_v4(), "first", "It came back.");
        let body = office.submission(&sent).unwrap();
        let receipt = acceptance(&office.config, &body);
        let result = approval(&receipt);
        let path = review_result_path(receipt.accepted.request_id);
        let known = |result: &ReviewResult| {
            vec![
                (POLICY.into(), present.clone()),
                (
                    REVIEW_SUBMISSION_ACCEPTANCE_PATH.into(),
                    (200, json!(receipt), true),
                ),
                (path.clone(), (200, json!(result), true)),
            ]
        };
        let asked = answering(&mut office, "first", known(&result)).await;
        office.access(&sent).await.unwrap();
        // The answer to the send was lost, so Flow asks for the receipt.
        let found = office.observe(&sent, Mode::Lookup, None).await;
        let Observation::Accepted(accepted) = found else {
            panic!("{case}: the office has the question")
        };
        let answered = office.observe(&sent, Mode::Lookup, Some(&accepted)).await;
        let Observation::Confirmed { output, .. } = answered else {
            panic!("{case}: the office approved it")
        };
        assert_eq!(output, json!({"status":"approved","message":"Paid back."}));
        // A question that never arrived ends as well.
        let closed = office.observe(&sent, Mode::Close, None).await;
        let Observation::Closed { evidence } = closed else {
            panic!("{case}: the office closed the key")
        };
        assert_eq!(evidence["prevented"], true);

        // Nothing is sent, also not a second time.
        assert!(matches!(office.prepare(&sent).await, Err(Error::Denied)));
        assert!(matches!(
            office.observe(&sent, Mode::Dispatch, None).await,
            Observation::Refused
        ));
        assert!(!asked
            .lock()
            .unwrap()
            .contains(&REVIEW_WORK_SUBMISSION_PATH.to_owned()));

        // An open question is withdrawn.
        let mut withdrawn = result.clone();
        withdrawn.status = ReviewResultStatus::Cancelled;
        (withdrawn.outcome, withdrawn.public_reason) = (None, None);
        let mut ended = receipt.clone();
        ended.available_until = Some(withdrawn.available_until);
        let mut answers = known(&withdrawn);
        let key = review_submission_key_digest(office.config.producer_id.as_str(), "first");
        let reply = json!({"disposition":"cancelled","keyDigest":key,
            "submissionDigest":receipt.accepted.submission_digest,
            "acceptance":ended,"result":withdrawn});
        answers.push((REVIEW_SUBMISSION_CLOSE_PATH.into(), (200, reply, true)));
        answering(&mut office, "first", answers).await;
        let closed = office.observe(&sent, Mode::Close, Some(&accepted)).await;
        assert!(matches!(closed, Observation::Closed { .. }), "{case}");

        // The answer must still be one that this version of the step declares.
        type RefusedResult = (&'static str, fn(&mut ReviewResult));
        let refused: [RefusedResult; 4] = [
            ("another outcome", |r| r.outcome = Some("postponed".into())),
            ("another settlement", |r| {
                r.outcome = Some("rejected".into())
            }),
            ("a form", |r| r.result = Some(json!({"amount":12}))),
            ("another policy", |r| r.policy.version = "2".into()),
        ];
        for (what, change) in refused {
            let mut other = result.clone();
            change(&mut other);
            answering(&mut office, "first", known(&other)).await;
            let seen = office.observe(&sent, Mode::Lookup, Some(&accepted)).await;
            assert!(
                !matches!(seen, Observation::Confirmed { .. }),
                "{case}: {what}"
            );
        }
    }
}

#[tokio::test]
async fn only_an_earlier_installation_starts_without_its_policy() {
    let mut office = office(&policy());
    for (case, present) in replaced() {
        answering(&mut office, "first", vec![(POLICY.into(), present)]).await;
        office.prior = true;
        office.preflight().await.unwrap();
        office.prior = false;
        assert!(
            matches!(office.preflight().await, Err(Error::Denied)),
            "{case}"
        );
        let finding = office.preflight_finding().await.unwrap();
        assert_eq!(finding.code, "flow.review.policy-replaced", "{case}");
    }
    // Any other answer says nothing about the policy.
    let unclear = [
        problem(CaseworkProblemCode::AuthenticationRefused, 401),
        problem(CaseworkProblemCode::ServiceUnavailable, 503),
        (404, json!({"message":"no such page"}), false),
        (200, json!({"message":"hello"}), true),
        // The pinned policy at an office that cannot do what the step needs.
        (200, json!(policy()), false),
    ];
    let sent = request(&office, Uuid::new_v4(), "first", "It came back.");
    for prior in [true, false] {
        office.prior = prior;
        for present in unclear.clone() {
            let case = format!("{prior} {}", present.0);
            answering(&mut office, "first", vec![(POLICY.into(), present)]).await;
            assert!(office.preflight().await.is_err(), "{case}");
            assert!(office.preflight_finding().await.is_none(), "{case}");
            assert!(office.access(&sent).await.is_err(), "{case}");
        }
        // No answer at all.
        answering(&mut office, "first", vec![]).await;
        assert!(office.preflight().await.is_err());
        let present = (200, json!(policy()), true);
        answering(&mut office, "first", vec![(POLICY.into(), present)]).await;
        office.preflight().await.unwrap();
        assert!(office.preflight_finding().await.is_none());
    }
}

/// The register of the office is away for a while. Casework reads the register
/// before it opens a case, and says itself that it could not.
#[tokio::test]
async fn a_question_waits_while_the_register_of_its_office_is_away() {
    use registry_review_protocol::{
        REVIEW_SUBMISSION_ACCEPTANCE_PATH, REVIEW_WORK_SUBMISSION_PATH,
    };
    let policy = policy();
    let mut office = office(&policy);
    let sent = request(&office, Uuid::new_v4(), "first", "It came back.");
    let receipt = acceptance(&office.config, &office.submission(&sent).unwrap());
    let absent = || problem(CaseworkProblemCode::RequestNotFound, 404);
    let office_says = |create: Answer, lookup: Answer| {
        vec![
            (POLICY.into(), (200, json!(policy), true)),
            (REVIEW_WORK_SUBMISSION_PATH.into(), create),
            (REVIEW_SUBMISSION_ACCEPTANCE_PATH.into(), lookup),
        ]
    };
    let away = || problem(CaseworkProblemCode::SourceUnavailable, 503);
    let asked = answering(&mut office, "first", office_says(away(), absent())).await;
    for _ in 0..office.binding.maximum_attempts + 2 {
        assert!(matches!(
            office.observe(&sent, Mode::Dispatch, None).await,
            Observation::NotDispatched
        ));
    }
    assert!(asked
        .lock()
        .unwrap()
        .contains(&REVIEW_WORK_SUBMISSION_PATH.to_owned()));

    // Any other failure leaves open whether the office has the question, and
    // no failure of a lookup says anything about it.
    let (_, mut page, _) = away();
    page["code"] = json!("proxy.unavailable");
    for other in [
        problem(CaseworkProblemCode::ServiceUnavailable, 503),
        problem(CaseworkProblemCode::SourceBadGateway, 502),
        (503, page, true),
        (503, json!("<html>503</html>"), true),
    ] {
        answering(&mut office, "first", office_says(other.clone(), away())).await;
        for mode in [Mode::Dispatch, Mode::Lookup] {
            let seen = office.observe(&sent, mode, None).await;
            assert!(matches!(seen, Observation::Unknown), "{mode:?}: {other:?}");
        }
    }

    // The register is back, and the same question opens the one case.
    let opened = (201, json!(receipt), true);
    let asked = answering(&mut office, "first", office_says(opened, absent())).await;
    let seen = office.observe(&sent, Mode::Dispatch, None).await;
    assert!(matches!(seen, Observation::Accepted(_)));
    let opened = asked.lock().unwrap();
    let opened = opened.iter().filter(|p| *p == REVIEW_WORK_SUBMISSION_PATH);
    assert_eq!(opened.count(), 1);
}

/// Turn `sent` into a question that this office took and approved, before it
/// replaced the policy. The office closes only the key `closes`.
pub(crate) async fn approved_under_a_replaced_policy(
    sent: &mut Invocation,
    closes: &str,
) -> (Arc<dyn Owner>, Arc<Mutex<Vec<String>>>) {
    use registry_review_protocol::{review_result_path, REVIEW_SUBMISSION_ACCEPTANCE_PATH};
    let mut office = office(&policy());
    office.name = sent.operation.clone();
    office.process = "notify".into();
    office.step = sent.protected["step"].as_str().unwrap().into();
    office.binding.destination = sent.destination.clone();
    office.binding.audience = sent.audience.clone();
    office.binding.role = sent.service_role.clone();
    office.operation.settings = serde_json::from_value(json!({"projection":"receipt"})).unwrap();
    let text = office.operation.inputs["reason"].clone();
    office.operation.inputs = BTreeMap::from([("record".to_owned(), text)]);
    let config = json!({"producerId":"requester","source":"standalone",
        "policy":policy().binding(),
        "display":{"summary":"record","reference":"record"},
        "outcomes":{"confirmed":{"code":"approved","settlement":"approved"}},
        "publicReason":"message"});
    office.config = serde_json::from_value(config).unwrap();
    sent.protected["workId"] = json!(Uuid::new_v4());
    sent.protected["round"] = json!(1);
    let mut local = sent.clone();
    local.step = office.step.clone();
    let receipt = acceptance(&office.config, &office.submission(&local).unwrap());
    let (_, present) = replaced().remove(0);
    let answers = vec![
        (POLICY.into(), present),
        (
            REVIEW_SUBMISSION_ACCEPTANCE_PATH.into(),
            (200, json!(receipt), true),
        ),
        (
            review_result_path(receipt.accepted.request_id),
            (200, json!(approval(&receipt)), true),
        ),
    ];
    let asked = answering(&mut office, closes, answers).await;
    (Arc::new(office), asked)
}

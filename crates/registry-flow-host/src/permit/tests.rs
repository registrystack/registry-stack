// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_breg_client::BaseRegistryClientError;
use registry_platform_httputil::client::{BearerToken, OAuthErrorCode, TokenError, TokenProvider};
use registry_review_protocol::{ContentDigest, PolicyBinding};
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

#[path = "limits_tests.rs"]
mod limits;

#[path = "answer_tests.rs"]
mod answers;

#[tokio::test]
async fn lost_acceptance_needs_current_authority_and_close_cannot_start_work() {
    struct Revoked;
    #[async_trait::async_trait]
    impl TokenProvider for Revoked {
        async fn bearer_token(&self) -> std::result::Result<BearerToken, TokenError> {
            Err(TokenError::Refused {
                code: OAuthErrorCode::InvalidClient,
            })
        }
    }
    let mut config = installation();
    config.office_token = Arc::new(Revoked);
    let owner = PermitOwner::install(config).unwrap();
    let mut request = review(&owner);
    for deadline in [None, Some(2_592_000)] {
        request.deadline_seconds = deadline;
        assert!(matches!(
            owner.observe(&request, Mode::Lookup, None).await,
            Observation::Denied
        ));
        assert!(matches!(
            owner.observe(&request, Mode::Close, None).await,
            Observation::Unknown
        ));
    }
}

#[test]
fn a_limit_or_an_absent_issuer_only_means_later() {
    let limit = || BaseRegistryClientError::GatewayAnswer { status: 429 };
    let away = || BaseRegistryClientError::Token(TokenError::Protocol { status: 401 });
    for error in [limit(), away()] {
        assert_eq!(breg_error(error), Error::Unavailable);
    }
    for error in [limit(), away()] {
        assert!(matches!(
            failure(&error, Mode::Lookup),
            Observation::Pending
        ));
    }
    let first = failure(&limit(), Mode::Dispatch);
    assert!(matches!(first, Observation::Unknown));
    let first = failure(&away(), Mode::Dispatch);
    assert!(matches!(first, Observation::NotDispatched));
}

struct NoAuthority;

#[async_trait::async_trait]
impl TokenProvider for NoAuthority {
    async fn bearer_token(&self) -> std::result::Result<BearerToken, TokenError> {
        panic!("this request must fail before credential acquisition")
    }
}

fn installation() -> PermitInstallation {
    PermitInstallation {
        register_url: "http://127.0.0.1:38001/".parse().unwrap(),
        office_url: "http://127.0.0.1:38002/".parse().unwrap(),
        read_profile: "permit_review".into(),
        issue_profile: "permit_issuer".into(),
        producer_profile: "producer".into(),
        producer_id: "registry".into(),
        source: "events".into(),
        record_type: "application".into(),
        record_route: "applications".into(),
        policy: PolicyBinding {
            id: "street_event".into(),
            version: "1".into(),
            digest: ContentDigest::for_bytes(b"test policy"),
        },
        initiator_issuer: "https://issuer.example.test".into(),
        initiator_claim: "sub".into(),
        read_token: Arc::new(NoAuthority),
        issue_token: Arc::new(NoAuthority),
        office_token: Arc::new(NoAuthority),
    }
}

fn read() -> Invocation {
    Invocation {
        run: Uuid::new_v4(),
        step: "load".into(),
        operation: "register.read".into(),
        operation_key: Uuid::new_v4().to_string(),
        destination: "events".into(),
        audience: "urn:events".into(),
        service_role: "permit-worker".into(),
        binding_revision: "installed-1".into(),
        call: json!({"step":"load","operation":"register.read","projection":"permit_review",
                     "values":{"recordId":Uuid::new_v4(),"revision":2}}),
        protected: json!({"steps":{}}),
        deadline_seconds: None,
    }
}

#[tokio::test]
async fn read_has_no_prepared_mutation_and_cannot_override_the_projection_or_target() {
    let owner = PermitOwner::install(installation()).unwrap();
    let mut request = read();
    assert_eq!(owner.prepare(&request).await.unwrap(), None);
    request.call["projection"] = json!("all_fields");
    assert!(!owner.permits(&request).await);
    request.call["projection"] = json!("permit_review");
    request.call["url"] = json!("https://unrelated.example.test");
    assert!(!owner.permits(&request).await);
    assert!(matches!(
        owner.observe(&request, Mode::Dispatch, None).await,
        Observation::Invalid
    ));
}

#[tokio::test]
async fn neither_dispatch_nor_lookup_can_generate_a_missing_prepared_action() {
    let owner = PermitOwner::install(installation()).unwrap();
    let mut request = read();
    request.operation = "register.action".into();
    request.call = json!({"step":"load","operation":"register.action","action":"issue_permit",
        "values":{"application":"unverified", "approval":"unverified", "band":"lower"}});
    for mode in [Mode::Dispatch, Mode::Lookup] {
        assert!(matches!(
            owner.observe(&request, mode, None).await,
            Observation::Invalid
        ));
    }
}

#[test]
fn an_unbound_initiator_claim_cannot_be_installed() {
    let mut config = installation();
    config.initiator_claim.clear();
    assert!(PermitOwner::install(config).is_err());
}

use registry_breg_client::RegistryRecordSingleResponse;

fn submission(request: &Invocation) -> RegistryRecordSingleResponse {
    let raw = json!({
        "meta":{"registryId":"events","recordTypeId":"application","datasetId":"events"},
        "data":{"recordId":request.call["values"]["recordId"],"revisionId":"2",
            "domainData":{"status":"submitted","venue":"East Hall","day":"2027-05-04","socialLevel":3,
                "submitterIssuer":"https://issuer.example.test","submitterClaim":"sub",
                "submitterSubject":"clerk-1","firstSubmittedAt":"2026-12-01T10:15:00Z"}}
    });
    use registry_breg_client::{RegistryRecordRepresentation, RegistryRecordResponse};
    match RegistryRecordResponse::from_value(raw, RegistryRecordRepresentation::Json).unwrap() {
        RegistryRecordResponse::Single(record) => record,
        _ => panic!("a single record is required"),
    }
}

fn projected(request: &Invocation, record: RegistryRecordSingleResponse) -> Result<Observation> {
    let owner = PermitOwner::install(installation()).unwrap();
    let input = serde_json::from_value(request.call["values"].clone())?;
    owner.project(request, &input, record)
}

#[test]
fn the_read_pins_the_revision_and_a_verified_clerk_and_discloses_only_the_projection() {
    let r = read();
    let good = submission(&r);
    let Observation::Confirmed {
        output, evidence, ..
    } = projected(&r, good.clone()).unwrap()
    else {
        panic!("matching submission should be current")
    };
    assert_eq!(output["status"], "current");
    assert_eq!(output["socialLevel"], 3);
    assert_eq!(output["venue"], "East Hall");
    assert!(!output.to_string().contains("clerk-1"));
    assert_eq!(evidence["initiator"]["subject"], "clerk-1");
    assert_eq!(evidence["subject"]["id"], r.call["values"]["recordId"]);
    assert_eq!(evidence["subject"]["version"], "2");
    assert!(evidence.get("socialLevel").is_none());
    for name in [
        "submitterIssuer",
        "submitterClaim",
        "submitterSubject",
        "firstSubmittedAt",
    ] {
        let mut missing = good.clone();
        missing.data.domain_data.remove(name);
        assert!(projected(&r, missing).is_err());
    }
    for (field, value) in [
        ("submitterIssuer", json!("https://stranger.example.test")),
        ("submitterClaim", json!("name")),
        ("submitterSubject", json!("")),
        ("socialLevel", json!("3")),
        ("socialLevel", json!(100)),
        ("submitterSubject", Value::Null),
        ("unrelated", json!("do not expose")),
    ] {
        let mut wrong = good.clone();
        wrong.data.domain_data.insert(field.into(), value);
        assert!(projected(&r, wrong).is_err(), "{field}");
    }
}

#[test]
fn only_an_authoritative_replacement_is_superseded() {
    let r = read();
    let mut later = submission(&r);
    later.data.revision_id = "3".into();
    assert!(projected(&r, later.clone()).is_err());
    later
        .data
        .domain_data
        .insert("replacesRevision".into(), json!(2));
    let Observation::Confirmed { output, .. } = projected(&r, later.clone()).unwrap() else {
        panic!("the submitted revision replaced this one")
    };
    assert_eq!(output, json!({"status":"superseded"}));
    later
        .data
        .domain_data
        .insert("status".into(), json!("issued"));
    assert!(projected(&r, later).is_err());
    let mut wrong = submission(&r);
    wrong.data.record_id = Uuid::new_v4().to_string();
    assert!(projected(&r, wrong).is_err());
}

use registry_review_protocol::{
    submission_digest, ReviewAcceptance, ReviewRequestAccepted, ReviewResult, ReviewResultStatus,
};

fn review(owner: &PermitOwner) -> Invocation {
    let mut r = read();
    let Observation::Confirmed {
        output, evidence, ..
    } = owner
        .project(
            &r,
            &serde_json::from_value(r.call["values"].clone()).unwrap(),
            submission(&r),
        )
        .unwrap()
    else {
        panic!("expected projection")
    };
    r.protected = json!({"steps":{"load":{"operation":r.operation,"evidence":evidence,"acceptance":null}},
                         "initiator":output["initiator"]});
    r.step = "assess".into();
    r.operation = "offices.review".into();
    r.operation_key = Uuid::new_v4().to_string();
    r.destination = "municipal".into();
    r.audience = "urn:municipal".into();
    r.call = json!({"step":r.step,"operation":r.operation,"policy":owner.config.policy.id,
        "values":{"subject":output["application"],"venue":output["venue"],"day":output["day"],"band":"higher"}});
    r
}

#[tokio::test]
async fn identical_review_calls_use_the_admitted_process_and_its_own_origin() {
    let base = registry_flow_core::load("../../products/flow/examples/permit").unwrap();
    let mut files = base.sources().clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    let manifest = String::from_utf8(files["flow.yaml"].clone()).unwrap();
    let (_, body) = manifest.split_once("processes:\n").unwrap();
    let (definition, _) = body.split_once("decisions:").unwrap();
    let extra = definition
        .replace("permit_issue", "other")
        .replace("issue.bpmn", "other.bpmn");
    files.insert(
        "flow.yaml".into(),
        manifest
            .replace("decisions:", &format!("{extra}decisions:"))
            .into_bytes(),
    );
    // Both processes ask for the same review. Each owns its own register action.
    let provider = files
        .get_mut("contracts/providers/breg.events.json")
        .unwrap();
    let mut register: Value = serde_json::from_slice(provider).unwrap();
    let actions = register["operations"]["action"].as_array_mut().unwrap();
    let mut other = actions[0].clone();
    other["settings"]["action"] = json!("issue_other_permit");
    actions.push(other);
    *provider = serde_json::to_vec(&register).unwrap();
    let second = String::from_utf8(files["processes/issue.bpmn"].clone())
        .unwrap()
        .replace("permit_issue", "other")
        .replace("issue_permit", "issue_other_permit")
        .replace(r#""read""#, r#""fetch""#)
        .replace("read.", "fetch.");
    files.insert("processes/other.bpmn".into(), second.into_bytes());
    let project = registry_flow_core::load_sources(files).unwrap();
    let owner = PermitOwner::install(installation()).unwrap();
    let select = |r: &Invocation| crate::selection::select(&project.plan, r);
    for (process, step) in [("permit_issue", "read"), ("other", "fetch")] {
        let mut r = read();
        r.step = step.into();
        r.call["step"] = json!(step);
        let Observation::Confirmed {
            output, evidence, ..
        } = projected(&r, submission(&r)).unwrap()
        else {
            panic!()
        };
        r.protected["steps"][step] =
            json!({"operation":r.operation,"output":output,"evidence":evidence,"acceptance":null});
        let first = &r.protected["steps"][step]["output"];
        r.step = "review".into();
        r.operation = "offices.review".into();
        r.call = json!({"step":r.step,"operation":r.operation,"policy":"street_event",
        "values":{"subject":first["application"],"venue":first["venue"],"day":first["day"],"band":"higher"}});
        r.protected["initiator"] = first["initiator"].clone();
        r.protected["process"] = json!(process);
        let selected = select(&r).unwrap();
        owner.prepare(&selected).await.unwrap();
        let mut wrong = read();
        wrong.step = "second".into();
        wrong.call["step"] = json!("second");
        let Observation::Confirmed {
            output, evidence, ..
        } = projected(&wrong, submission(&wrong)).unwrap()
        else {
            panic!()
        };
        let mut swapped = r.clone();
        swapped.protected["steps"][step] = json!({"operation":wrong.operation,"output":output,"evidence":evidence,"acceptance":null});
        assert!(owner.prepare(&select(&swapped).unwrap()).await.is_err());
        r.protected["process"] = json!(if process == "other" {
            "permit_issue"
        } else {
            "other"
        });
        assert!(select(&r).is_err());
        r.protected["process"] = json!(process);
        r.protected["steps"][step]["operation"] = json!("offices.review");
        assert!(select(&r).is_err());
        r.protected["steps"].as_object_mut().unwrap().remove(step);
        assert!(select(&r).is_err());
    }
}

fn round(owner: &PermitOwner, request: &Invocation) -> round::Round {
    let call::Call::Review(input) = owner.call(request).unwrap() else {
        panic!()
    };
    let (_, create) = owner.review_submission(request, &input).unwrap();
    let created_at: chrono::DateTime<chrono::Utc> = "2026-12-01T10:16:00Z".parse().unwrap();
    let digest = match request.deadline_seconds {
        None => submission_digest(&owner.config.producer_id, &owner.config.source, &create),
        Some(seconds) => registry_review_protocol::timed_submission_digest(
            &owner.config.producer_id,
            &owner.config.source,
            &registry_review_protocol::TimedReviewCreateRequest {
                request: create.clone(),
                expires_after_seconds: seconds.try_into().unwrap(),
            },
        ),
    }
    .unwrap();
    let accepted = ReviewAcceptance {
        accepted: ReviewRequestAccepted {
            request_id: Uuid::new_v4(),
            subject: create.subject.clone(),
            policy: owner.config.policy.clone(),
            submission_digest: digest,
        },
        created_at,
        due_at: request
            .deadline_seconds
            .map(|s| created_at + chrono::TimeDelta::seconds(s)),
        recovery_deadline: "2027-02-28T10:16:00Z".parse().unwrap(),
        available_until: None,
    };
    owner
        .round(
            request,
            round::Body::new(create, request.deadline_seconds).unwrap(),
            accepted,
        )
        .unwrap()
}

fn approval(round: &round::Round) -> ReviewResult {
    let binding = &round.receipt.accepted;
    ReviewResult {
        request_id: binding.request_id,
        result_id: Uuid::new_v4(),
        subject: binding.subject.clone(),
        policy: binding.policy.clone(),
        submission_digest: binding.submission_digest.clone(),
        status: ReviewResultStatus::Approved,
        outcome: Some("approved".into()),
        public_reason: None,
        result: None,
        completed_at: "2026-12-01T10:17:00Z".parse().unwrap(),
        available_until: "2027-03-01T10:17:00Z".parse().unwrap(),
    }
}

#[tokio::test]
async fn the_office_receives_the_checked_band_and_verified_identity_but_never_the_level() {
    let owner = PermitOwner::install(installation()).unwrap();
    let r = review(&owner);
    let binding = round(&owner, &r);
    let body = serde_json::to_value(&binding.submission).unwrap();
    assert_eq!(
        body["context"]["snapshot"],
        json!({"venue":"East Hall","day":"2027-05-04","band":"higher"})
    );
    assert_eq!(body["initiator"]["subject"], "clerk-1");
    assert!(!body.to_string().contains("socialLevel"));
    for field in ["subject", "venue", "day"] {
        let mut wrong = r.clone();
        wrong.call["values"][field] = json!("substituted");
        assert!(!owner.permits(&wrong).await);
    }
    let mut wrong = r.clone();
    wrong.protected["initiator"] = json!("another-clerk");
    assert!(matches!(
        owner.observe(&wrong, Mode::Dispatch, None).await,
        Observation::Invalid
    ));
    let mut wrong = r.clone();
    wrong.service_role = "other-worker".into();
    assert!(!owner.permits(&wrong).await);
}

#[tokio::test]
async fn a_terminal_observation_must_belong_to_the_accepted_round() {
    let owner = PermitOwner::install(installation()).unwrap();
    let r = review(&owner);
    let binding = round(&owner, &r);
    let approved = approval(&binding);
    for field in [
        "requestId",
        "subject",
        "policy",
        "submissionDigest",
        "completedAt",
        "outcome",
    ] {
        let mut wrong = approved.clone();
        match field {
            "requestId" => wrong.request_id = Uuid::new_v4(),
            "subject" => wrong.subject.version = "3".into(),
            "policy" => wrong.policy.version = "2".into(),
            "submissionDigest" => wrong.submission_digest = ContentDigest::for_bytes(b"other"),
            "completedAt" => wrong.completed_at = "2026-10-01T10:17:00Z".parse().unwrap(),
            _ => wrong.outcome = Some("answered".into()),
        }
        assert!(binding.terminal(wrong, None).is_err(), "{field}");
    }
    let mut cancelled = approved.clone();
    cancelled.status = ReviewResultStatus::Cancelled;
    cancelled.outcome = None;
    assert!(binding.terminal(cancelled, None).is_err());
    let mut refusal = approved.clone();
    refusal.status = ReviewResultStatus::Rejected;
    refusal.outcome = Some("rejected".into());
    refusal.public_reason = Some("Other event".into());
    let Observation::Confirmed { output, .. } = binding.terminal(refusal, None).unwrap() else {
        panic!("expected a rejection")
    };
    assert_eq!(output["status"], "rejected");
    assert_eq!(output["publicReason"], "Other event");
    assert!(output.get("receipt").is_none());
    let Observation::Confirmed { output, .. } = binding.terminal(approved.clone(), None).unwrap()
    else {
        panic!("expected approval")
    };
    assert_eq!(output["receipt"], approved.result_id.to_string());
}

fn issue(owner: &PermitOwner) -> Invocation {
    issue_with_deadline(owner, None)
}

fn issue_with_deadline(owner: &PermitOwner, seconds: Option<i64>) -> Invocation {
    let mut request = review(owner);
    request.deadline_seconds = seconds;
    let binding = round(owner, &request);
    let Observation::Confirmed {
        output, evidence, ..
    } = binding.terminal(approval(&binding), None).unwrap()
    else {
        panic!("approved")
    };
    request.protected["steps"]["assess"] = json!({"operation":"offices.review",
        "acceptance":binding.acceptance().unwrap(),"evidence":evidence});
    request
        .protected
        .as_object_mut()
        .unwrap()
        .remove("initiator");
    request.operation = "register.action".into();
    request.deadline_seconds = None;
    request.step = "publish".into();
    request.destination = "events".into();
    request.audience = "urn:events".into();
    request.operation_key = Uuid::new_v4().to_string();
    request.call = json!({"step":"publish","operation":"register.action","action":"issue_permit","values":{
        "application":request.call["values"]["subject"],"approval":output["receipt"],"band":"higher"
    }});
    request
}

#[tokio::test]
async fn the_action_consumes_the_exact_accepted_submission_and_matched_approval() {
    let owner = PermitOwner::install(installation()).unwrap();
    let request = issue(&owner);
    let call::Call::Issue(input) = owner.call(&request).unwrap() else {
        panic!()
    };
    let command = owner.command(&request, &input).unwrap();
    assert_eq!(command.inputs["band"], "higher");
    let original = &request.protected["steps"]["assess"]["evidence"]["round"]["submission"];
    let actual: Value =
        serde_json::from_str(command.inputs["approvalSubmission"].as_str().unwrap()).unwrap();
    assert_eq!(actual, *original);
    assert_eq!(
        command.inputs["approvalResultId"],
        request.call["values"]["approval"]
    );
    assert_eq!(command.inputs["applicationId"], original["subject"]["id"]);
    for field in ["band", "approval", "application"] {
        let mut changed = request.clone();
        changed.call["values"][field] = json!("substituted");
        assert!(owner.prepare(&changed).await.is_err());
    }
    for path in [
        "/steps/assess/evidence/round/submission/context/snapshot/band",
        "/steps/assess/evidence/round/submission/initiator/subject",
        "/steps/assess/evidence/result/requestId",
        "/steps/assess/evidence/result/resultId",
        "/steps/assess/evidence/result/subject/version",
        "/steps/assess/evidence/result/outcome",
        "/steps/assess/evidence/result/policy/version",
        "/steps/assess/acceptance/binding/receipt/accepted/requestId",
        "/steps/load/evidence/subject/version",
        "/steps/load/evidence/initiator/issuer",
    ] {
        let mut changed = request.clone();
        *changed.protected.pointer_mut(path).unwrap() = json!("wrong");
        assert!(owner.prepare(&changed).await.is_err(), "{path}");
    }
    let mut swapped = request.clone();
    swapped.protected["steps"]["assess"] = issue(&owner).protected["steps"]["assess"].clone();
    assert!(owner.prepare(&swapped).await.is_err());
    let mut other_run = request.clone();
    other_run.run = Uuid::new_v4();
    assert!(owner.prepare(&other_run).await.is_err());
}

#[tokio::test]
async fn valid_approval_is_insufficient_without_its_own_durable_action_reservation() {
    let owner = PermitOwner::install(installation()).unwrap();
    let mut request = issue(&owner);
    for mode in [Mode::Dispatch, Mode::Lookup] {
        assert!(matches!(
            owner.observe(&request, mode, None).await,
            Observation::Invalid
        ));
    }
    request.protected["prepared"] =
        json!({"action":"{}","scope":owner.scope(&request,&request.step).unwrap()});
    assert!(matches!(
        owner.observe(&request, Mode::Dispatch, None).await,
        Observation::Invalid
    ));
}

#[test]
fn only_a_failed_connection_can_rearm_dispatch_and_never_a_lookup() {
    use registry_breg_client::{BaseRegistryClientError as Failure, TransportKind};
    let connection = Failure::Transport {
        kind: TransportKind::Connect,
    };
    let timeout = Failure::Transport {
        kind: TransportKind::Timeout,
    };
    assert!(matches!(
        action::failure(&connection, Mode::Dispatch),
        Observation::NotDispatched
    ));
    assert!(matches!(
        action::failure(&timeout, Mode::Dispatch),
        Observation::Unknown
    ));
    for error in [connection, timeout] {
        assert!(matches!(
            action::failure(&error, Mode::Lookup),
            Observation::Pending
        ));
    }
}

#[test]
fn the_complete_public_reason_uses_the_protocol_utf8_limit() {
    let owner = PermitOwner::install(installation()).unwrap();
    let r = review(&owner);
    let binding = round(&owner, &r);
    let mut refusal = approval(&binding);
    refusal.status = ReviewResultStatus::Rejected;
    refusal.outcome = Some("rejected".into());
    let text = "é".repeat(registry_review_protocol::MAXIMUM_PUBLIC_REASON_BYTES / 2);
    refusal.public_reason = Some(text.clone());
    let Observation::Confirmed { output, .. } = binding.terminal(refusal.clone(), None).unwrap()
    else {
        panic!("valid refusal")
    };
    assert_eq!(output["publicReason"], text);
    refusal.public_reason = Some(text + "x");
    assert!(binding.terminal(refusal, None).is_err());
}

#[tokio::test]
async fn only_a_bound_provider_expiry_is_a_timer_outcome() {
    use registry_review_protocol::{TimedReviewResult, TimedReviewResultStatus};
    let owner = PermitOwner::install(installation()).unwrap();
    let mut r = review(&owner);
    for invalid in [0, -1, i64::from(u32::MAX) + 1] {
        r.deadline_seconds = Some(invalid);
        assert!(owner.prepare(&r).await.is_err());
    }
    r.deadline_seconds = Some(120);
    assert_eq!(owner.prepare(&r).await.unwrap(), None);
    let mut binding = round(&owner, &r);
    let due = binding.receipt.due_at.unwrap();
    let mut approved = approval(&binding);
    assert!(matches!(
        binding.terminal(approved.clone(), None).unwrap(),
        Observation::Confirmed { .. }
    ));
    approved.completed_at = due;
    assert!(binding.terminal(approved.clone(), None).is_err());
    let mut expired: TimedReviewResult =
        serde_json::from_value(serde_json::to_value(approved).unwrap()).unwrap();
    expired.outcome = None;
    expired.status = TimedReviewResultStatus::Expired;
    let Observation::Expired {
        expired_at,
        evidence,
    } = binding.terminal(expired.clone(), None).unwrap()
    else {
        panic!("expected a provider expiry")
    };
    assert_eq!(expired_at, due);
    assert_eq!(evidence["result"]["status"], "expired");
    expired.completed_at -= chrono::TimeDelta::microseconds(1);
    assert!(binding.terminal(expired.clone(), None).is_err());
    expired.completed_at = due;
    expired.request_id = Uuid::new_v4();
    assert!(binding.terminal(expired.clone(), None).is_err());
    let untimed = round(&owner, &review(&owner));
    assert!(untimed.terminal(expired, None).is_err());
    binding.receipt.due_at = Some(due + chrono::TimeDelta::seconds(1));
    assert!(binding.check(&owner.config).is_err());
}

#[test]
fn the_action_supplies_the_whole_timed_submission_and_refuses_a_changed_interval() {
    let owner = PermitOwner::install(installation()).unwrap();
    let mut r = issue_with_deadline(&owner, Some(120));
    let Call::Issue(input) = owner.call(&r).unwrap() else {
        panic!()
    };
    let command = owner.command(&r, &input).unwrap();
    let actual: Value =
        serde_json::from_str(command.inputs["approvalSubmission"].as_str().unwrap()).unwrap();
    let original = &r.protected["steps"]["assess"]["evidence"]["round"]["submission"];
    assert_eq!(actual, *original);
    assert_eq!(actual["expiresAfterSeconds"], 120);
    assert_eq!(actual["request"]["initiator"]["subject"], "clerk-1");
    r.protected["steps"]["assess"]["evidence"]["round"]["submission"]["expiresAfterSeconds"] =
        json!(121);
    r.protected["steps"]["assess"]["acceptance"]["binding"]["submission"]["expiresAfterSeconds"] =
        json!(121);
    assert!(owner.command(&r, &input).is_err());
}

#[test]
fn unset_optional_fields_are_omitted_from_the_checked_projection() {
    let request = read();
    let mut record = submission(&request);
    record
        .data
        .domain_data
        .insert("replacesRevision".into(), Value::Null);
    let Observation::Confirmed { output, .. } = projected(&request, record.clone()).unwrap() else {
        panic!()
    };
    assert_eq!(output["status"], "current");
    assert_eq!(output["socialLevel"], 3);
    record
        .data
        .domain_data
        .insert("socialLevel".into(), Value::Null);
    let Observation::Confirmed { output, .. } = projected(&request, record.clone()).unwrap() else {
        panic!()
    };
    assert!(output.get("socialLevel").is_none());
    record
        .data
        .domain_data
        .insert("submitterClaim".into(), Value::Null);
    assert!(projected(&request, record).is_err());
}

fn answer_pin(id: &str) -> AnswerPin {
    pin_with_outputs(id, |_| {})
}

fn pin_with_outputs(id: &str, change: impl FnOnce(&mut Value)) -> AnswerPin {
    let bytes = include_bytes!(
        "../../../../products/flow/examples/permit-resources/contracts/providers/casework.municipal.json"
    );
    let mut provider: Value = serde_json::from_slice(bytes).unwrap();
    let variants = provider["operations"]["ask"].as_array_mut().unwrap();
    let index = variants
        .iter()
        .position(|op| op["settings"]["policy"] == id)
        .unwrap();
    change(&mut variants[index]["outputs"]);
    let bytes = serde_json::to_vec(&provider).unwrap();
    let export = registry_flow_core::verify_provider(
        &bytes,
        "casework.municipal",
        &registry_platform_config::sha256_uri(&bytes),
    )
    .unwrap();
    let op = &export.operations["ask"][index];
    AnswerPin::new(
        PolicyBinding {
            id: id.into(),
            version: op.settings["version"].clone(),
            digest: ContentDigest::for_bytes(id.as_bytes()),
        },
        op.settings["office"].clone(),
        &op.outputs,
        Arc::new(NoAuthority),
    )
    .unwrap()
}

fn with_fire() -> (PermitOwner, Invocation) {
    with_fire_pin(answer_pin("fire_safety"))
}

fn with_fire_pin(pin: AnswerPin) -> (PermitOwner, Invocation) {
    let mut owner = PermitOwner::install(installation()).unwrap();
    let mut req = review(&owner);
    req.step = "assessment".into();
    req.operation = "offices.ask".into();
    req.deadline_seconds = Some(259200);
    let mut values = req.call["values"].clone();
    values.as_object_mut().unwrap().remove("band");
    req.call = json!({"step":req.step,"operation":req.operation,"office":"fire",
                      "policy":"fire_safety","values":values});
    owner.install_answers(vec![pin]).unwrap();
    (owner, req)
}

#[tokio::test]
async fn an_office_only_receives_confirmed_display_fields_for_its_own_submission() {
    let (owner, request) = with_fire();
    assert_eq!(owner.prepare(&request).await.unwrap(), None);
    let call::Call::Ask(fields) = owner.call(&request).unwrap() else {
        panic!()
    };
    let (original, create) = owner.question(&request, &fields).unwrap();
    assert!(create.work.is_none());
    let mut later = request.clone();
    later.protected["process"] = json!("application");
    later.protected["repeated"] = json!([later.step]);
    let (_, repeated) = owner.question(&later, &fields).unwrap();
    let work = repeated.work.unwrap();
    assert_eq!(
        (work.procedure.as_str(), work.step.as_str(), work.round),
        ("application", later.step.as_str(), 1)
    );
    assert_eq!(create.subject, original.subject);
    assert_eq!(create.initiator, Some(original.initiator));
    assert_eq!(
        create.context,
        registry_review_protocol::ReviewContext::Submitted {
            snapshot: json!({"venue":original.venue,"day":original.day})
        }
    );
    for (key, value) in [("office", "other"), ("policy", "street_event")] {
        let mut wrong = request.clone();
        wrong.call[key] = json!(value);
        assert!(owner.prepare(&wrong).await.is_err());
    }
    for (key, value) in [
        ("subject", "another"),
        ("venue", "anywhere"),
        ("day", "2027-08-03"),
        ("attendance", "240"),
    ] {
        let mut wrong = request.clone();
        wrong.call["values"][key] = json!(value);
        assert!(owner.prepare(&wrong).await.is_err(), "{key}");
    }
    let mut wrong = request.clone();
    wrong.protected["initiator"] = json!("unverified");
    assert!(owner.prepare(&wrong).await.is_err());
}

#[tokio::test]
async fn the_answer_never_becomes_approval_or_an_unrequested_projection() {
    let (owner, req) = with_fire();
    let call::Call::Ask(fields) = owner.call(&req).unwrap() else {
        panic!()
    };
    let (_, create) = owner.question(&req, &fields).unwrap();
    let body = round::Body::new(create, req.deadline_seconds).unwrap();
    let created_at = "2026-12-01T10:16:00Z".parse().unwrap();
    let pin = owner.answer(&req).unwrap();
    let accepted = ReviewAcceptance {
        accepted: ReviewRequestAccepted {
            request_id: Uuid::new_v4(),
            subject: body.request().subject.clone(),
            policy: pin.policy.clone(),
            submission_digest: body.digest(&owner.config).unwrap(),
        },
        created_at,
        due_at: Some(created_at + chrono::TimeDelta::days(3)),
        recovery_deadline: "2027-02-28T10:16:00Z".parse().unwrap(),
        available_until: None,
    };
    let round = owner.round(&req, body, accepted).unwrap();
    assert!(round.check(&owner.config).is_err());
    let mut result = approval(&round);
    assert!(round.terminal_for(result.clone(), None, Some(pin)).is_err());
    result.status = ReviewResultStatus::Answered;
    result.outcome = Some("found".into());
    result.result =
        Some(json!({"access":"clear","capacity":240,"conditions":"Keep the east exit open"}));
    assert!(round.terminal(result.clone(), None).is_err());
    let Observation::Confirmed { output, .. } =
        round.terminal_for(result.clone(), None, Some(pin)).unwrap()
    else {
        panic!()
    };
    let subject = &req.call["values"]["subject"];
    let project = registry_flow_core::load("../../products/flow/examples/office").unwrap();
    let replay = |answer: &Value| {
        project.plan.advance(
            "inspection",
            &req.call["values"],
            &std::collections::BTreeMap::from([("fire".into(), answer.clone())]),
        )
    };
    assert_eq!(replay(&output).unwrap().end.as_deref(), Some("clear"));
    assert_eq!(
        output,
        json!({"status":"answered","subject":subject,"access":"clear","capacity":240,"conditions":"Keep the east exit open"})
    );
    let mut unable = result.clone();
    unable.outcome = Some("unable".into());
    unable.result.as_mut().unwrap()["capacity"] = json!(10001);
    unable.check().unwrap();
    assert!(round.terminal_for(unable, None, Some(pin)).is_err());
    let mut explained = result.clone();
    explained.public_reason = Some("Checked on site".into());
    let Observation::Confirmed {
        output: projected,
        evidence,
        ..
    } = round.terminal_for(explained, None, Some(pin)).unwrap()
    else {
        panic!()
    };
    assert_eq!(projected, output);
    assert_eq!(evidence["result"]["publicReason"], "Checked on site");
    result.result.as_mut().unwrap()["approval"] = json!(true);
    assert!(round.terminal_for(result.clone(), None, Some(pin)).is_err());
    result.outcome = Some("unable".into());
    assert!(round.terminal_for(result.clone(), None, Some(pin)).is_err());
    result.result = None;
    let Observation::Confirmed { output, .. } =
        round.terminal_for(result.clone(), None, Some(pin)).unwrap()
    else {
        panic!()
    };
    assert_eq!(output, json!({"status":"unable","subject":subject}));
    assert_eq!(replay(&output).unwrap().end.as_deref(), Some("unavailable"));
    assert!(replay(&json!({"status":"unable","subject":"another"})).is_err());
    assert!(replay(&json!({"status":"unable"})).is_err());
    result.subject.id = Uuid::new_v4().to_string();
    assert!(round.terminal_for(result, None, Some(pin)).is_err());
}

#[tokio::test]
async fn permit_policy_outage_preserves_unavailability_for_initial_and_recovery_checks() {
    use registry_platform_httputil::client::StaticToken;
    use std::io::{BufRead, BufReader, Write};

    for deadline in [None, Some(2_592_000)] {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut config = installation();
        config.office_token = Arc::new(StaticToken::new("fixture").unwrap());
        config.office_url = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let owner =
            PermitOwner::install_with_peer_policy(config, PeerPolicy::AcceptDevelopmentPeer)
                .unwrap();
        let mut request = review(&owner);
        request.deadline_seconds = deadline;
        assert_eq!(owner.prepare(&request).await.unwrap(), None);
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            let mut lines = BufReader::new(&peer).lines().map(|line| line.unwrap());
            assert!(lines.next().unwrap().starts_with("GET "));
            for _ in lines.take_while(|line| !line.is_empty()) {}
            write!(peer, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        let result = owner.access(&request).await;
        assert_eq!(result, Err(Error::Unavailable));
        server.join().unwrap();
    }
}

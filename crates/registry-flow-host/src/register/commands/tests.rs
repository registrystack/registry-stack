// SPDX-License-Identifier: Apache-2.0
mod live;
use super::*;
use registry_breg_client::{BRegProposal, BRegProposalSubmission};
use registry_flow_core::proposal::{ApplicationMode, Until, Wait};
use registry_platform_httputil::client::{BearerToken, OAuthErrorCode, TokenError, TokenProvider};
use uuid::Uuid;
use wait::{classify, Resolution};

const ID: &str = "c302d6ac-1300-4b19-8f4c-9bb4a78133d6";
const ASK: &str = "2dbf4a49-061a-4b95-85a3-434cc527e971";

fn effect() -> ContentDigest {
    ContentDigest::for_bytes(b"frozen")
}

fn selection() -> Wait {
    serde_json::from_value(json!({"until":"resolution","applicationMode":"manual",
        "reconciliationIntervalSeconds":5,"maximumProposalWaitSeconds":90}))
    .unwrap()
}

fn handle() -> Handle {
    Handle {
        id: ID.into(),
        revision: 3,
        version: 1,
        effect: Some(effect()),
    }
}

fn current() -> Value {
    json!({"id":ID,"actionId":"amend","actionRevision": ContentDigest::for_bytes(b"definition"),
        "submissionVersion":1,"revision":3,"state":"submitted","effectDigest":effect(),
        "applicationStatus":{"mode":"manual","state":"pending"},"links":{}})
}

fn submission() -> Value {
    json!({"id":ID,"actionId":"amend","submissionVersion":1,"current":true,
        "effectDigest":effect(),"review":null,"application":{"state":"pending","mode":"manual"}})
}

fn classify_pair(wait: Wait, current: Value, submission: Value) -> Result<Resolution> {
    let c: BRegProposal = serde_json::from_value(current)?;
    let s: BRegProposalSubmission = serde_json::from_value(submission)?;
    classify(wait, &handle(), &c, &s)
}

fn available(operation: &str) -> Value {
    json!({"method":"POST","path":format!("/v1/proposals/{ID}/{operation}"),
        "operation":operation,"ifMatch":"\"3\"","accessProfile":"staff",
        "availability":{"available":true,"observedRevision":3}})
}

struct Issuer(TokenError);

#[async_trait::async_trait]
impl TokenProvider for Issuer {
    async fn bearer_token(&self) -> std::result::Result<BearerToken, TokenError> {
        Err(self.0)
    }
}

#[tokio::test]
async fn a_refused_token_denies_a_proposal_command_at_once() {
    let recovery = json!({"method":"read","protection":"none","maximumAttempts":1,
        "retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":3600});
    let commands = |failure| Commands {
        config: serde_json::from_value(json!({
            "source":"ledger","registryRevision":ContentDigest::for_bytes(b"register"),
            "action":"amend","definitionRevision":ContentDigest::for_bytes(b"definition"),
            "version":"1","operation":"wait","maximumBytes":65536
        }))
        .unwrap(),
        process: "filing".into(),
        step: "wait".into(),
        operation: "ledger.wait".into(),
        export: serde_json::from_value(json!({
            "activity":"await-proposal","recipient":"ledger","purpose":"filing",
            "settings":{"action":"amend","version":"1"},"inputs":{},"outputs":{},"origins":{},
            "wait":selection(),"recovery":recovery
        }))
        .unwrap(),
        binding: Binding {
            destination: "ledger".into(),
            audience: "ledger".into(),
            role: "staff".into(),
            kind: registry_flow::Kind::Read,
            owner_expiry: false,
            maximum_attempts: 1,
            retry_delay_seconds: 5,
            attempt_timeout_milliseconds: 3000,
            recovery_seconds: 3600,
            receipt_seconds: 3600,
            business_uniqueness: false,
        },
        profile: "staff".into(),
        client: BaseRegistryClient::new(BaseRegistryClientConfig::new(
            "https://ledger.example.test".parse().unwrap(),
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
        ))
        .unwrap(),
        token: Arc::new(Issuer(failure)),
        producer: None,
        deadline: None,
    };
    let code = OAuthErrorCode::InvalidClient;
    let refused = commands(TokenError::Refused { code }).preflight().await;
    assert_eq!(refused.err(), Some(Error::Denied));
    for status in [400, 401, 403, 429, 502, 503, 504] {
        let absent = commands(TokenError::Protocol { status }).preflight().await;
        assert_eq!(absent.err(), Some(Error::Unavailable));
    }
}

#[test]
fn no_implicit_approval_or_apply_and_no_result_from_a_changed_revision() {
    let wait = selection();
    let mut c = current();
    assert_eq!(
        classify_pair(wait, c.clone(), submission()).unwrap(),
        Resolution::Pending
    );
    c["revision"] = json!(4);
    assert_eq!(
        classify_pair(wait, c.clone(), submission()).unwrap(),
        Resolution::Pending
    );
    c["links"]["apply"] = available("apply");
    assert_ne!(
        classify_pair(wait, c.clone(), submission()).ok(),
        Some(Resolution::Done("ready-to-apply", None))
    );
    c["links"]["apply"]["availability"]["observedRevision"] = json!(4);
    assert_eq!(
        classify_pair(wait, c.clone(), submission()).unwrap(),
        Resolution::Done("ready-to-apply", None)
    );
    assert_eq!(
        classify_pair(
            Wait {
                until: Until::Settlement,
                ..wait
            },
            c.clone(),
            submission()
        )
        .unwrap(),
        Resolution::Pending
    );
    let mut s = submission();
    c["applicationStatus"]["mode"] = json!("automatic");
    s["application"]["mode"] = json!("automatic");
    assert_eq!(
        classify_pair(
            Wait {
                application_mode: ApplicationMode::Automatic,
                ..wait
            },
            c.clone(),
            s.clone()
        )
        .unwrap(),
        Resolution::Pending
    );
    assert!(classify_pair(wait, c, s).is_err());
}

#[test]
fn earlier_decision_survives_revision_and_stale_or_crossed_submissions_fail_closed() {
    let wait = selection();
    let mut c = current();
    c["submissionVersion"] = json!(2);
    c["revision"] = json!(5);
    c["effectDigest"] = json!(ContentDigest::for_bytes(b"successor"));
    let mut s = submission();
    assert!(classify_pair(wait, c.clone(), s.clone()).is_err());
    s["current"] = json!(false);
    s["application"] = Value::Null;
    assert_eq!(
        classify_pair(wait, c.clone(), s.clone()).unwrap(),
        Resolution::Done("superseded", None)
    );
    s["review"] = json!({"state":"changes-requested","resultId":ASK});
    assert_eq!(
        classify_pair(wait, c.clone(), s.clone()).unwrap(),
        Resolution::Done("changes-requested", None)
    );
    for (field, wrong) in [
        ("submissionVersion", json!(2)),
        ("id", json!(ASK)),
        ("actionId", json!("other")),
        ("effectDigest", c["effectDigest"].clone()),
        ("actingFor", json!(ASK)),
    ] {
        let mut bad = s.clone();
        bad[field] = wrong;
        assert!(classify_pair(wait, c.clone(), bad).is_err(), "{field}");
    }
    c["submissionVersion"] = json!(1);
    assert!(classify_pair(wait, c, s).is_err());
}

#[test]
fn ask_selection_is_singular_and_never_grants_write_access() {
    let wait = selection();
    let mut c = current();
    let ask = json!({"id":ASK,"state":"open","text":"private","askedAt":"2026-01-01T00:00:00Z",
        "links":{},"wants":[]});
    c["asks"] = json!([ask]);
    assert_eq!(
        classify_pair(wait, c.clone(), submission()).unwrap(),
        Resolution::Pending
    );
    let wait = Wait {
        until: Until::AskOrResolution,
        ..wait
    };
    assert_eq!(
        classify_pair(wait, c.clone(), submission()).unwrap(),
        Resolution::Done("ask-open", Some(ASK.into()))
    );
    c["asks"].as_array_mut().unwrap().push(ask);
    c["asks"][1]["id"] = json!(Uuid::new_v4());
    assert!(classify_pair(wait, c, submission()).is_err());
}

#[test]
fn application_receipt_must_match_and_holds_are_not_outcomes() {
    let wait = selection();
    let mut c = current();
    let mut s = submission();
    c["state"] = json!("applied");
    c["revision"] = json!(4);
    c["applicationStatus"]["state"] = json!("applied");
    c["application"] =
        json!({"applicationId":ASK,"submissionVersion":1,"effectDigest":effect(),"resultLinks":[]});
    s["application"] = json!({"state":"applied","applicationId":ID});
    assert!(classify_pair(wait, c.clone(), s.clone()).is_err());
    s["application"]["applicationId"] = json!(ASK);
    assert_eq!(
        classify_pair(wait, c, s).unwrap(),
        Resolution::Done("applied", None)
    );
    let mut c = current();
    let mut s = submission();
    c["applicationStatus"] =
        json!({"state":"blocked","mode":"manual","reason":"dependency-outage","recovery":"retry"});
    s["application"] = c["applicationStatus"].clone();
    assert_eq!(
        classify_pair(wait, c.clone(), s.clone()).unwrap(),
        Resolution::Blocked
    );
    c["applicationStatus"] = json!({"state":"blocked","mode":"manual","reason":"application-refused","recovery":"revise"});
    s["application"] = c["applicationStatus"].clone();
    assert_eq!(
        classify_pair(wait, c.clone(), s.clone()).unwrap(),
        Resolution::Done("needs-resubmission", None)
    );
    c["handoffRefusal"] = json!({"code":"review.refused"});
    s["handoffRefusal"] = c["handoffRefusal"].clone();
    assert_eq!(
        classify_pair(wait, c, s).unwrap(),
        Resolution::HandoffRefused
    );
}

#[test]
fn only_legal_exact_next_revision_and_submission_are_receipts() {
    use registry_breg_client::BRegProposalState::*;
    use registry_flow_core::proposal::Verb::*;
    for (verb, prior, next, version) in [
        (Edit, Draft, Draft, 1),
        (Submit, Draft, Submitted, 1),
        (Add, Submitted, Submitted, 1),
        (Answer, Submitted, Submitted, 1),
        (Message, Submitted, Submitted, 1),
        (Revise, Submitted, Draft, 2),
        (Rebase, Submitted, Draft, 2),
        (Rebase, Draft, Draft, 1),
        (Retry, Submitted, Submitted, 1),
        (Cancel, Draft, Cancelled, 1),
        (Cancel, Submitted, Cancelled, 1),
        (Apply, Submitted, Applied, 1),
    ] {
        assert_eq!(write::transition(verb, prior, 1), Some((next, version)));
        for state in [Applied, Rejected, Cancelled] {
            assert_eq!(write::transition(verb, state, 1), None);
        }
    }
    assert!(write::transition(Revise, Submitted, u32::MAX).is_none());
    assert!(write::transition(Apply, Draft, 1).is_none());
    assert!(write::transition(Submit, Submitted, 1).is_none());
    assert!(write::transition(Start, Draft, 1).is_none());
}

fn parsed(value: Value) -> BRegProposal {
    serde_json::from_value(value).unwrap()
}

#[test]
fn no_success_from_successor_of_a_different_command_or_an_unfrozen_submission() {
    use registry_breg_client::BRegProposalState::*;
    let before = Handle {
        revision: 2,
        effect: None,
        ..handle()
    };
    let exact = Some((&before, Draft));
    assert!(write::successor(Verb::Submit, exact, &parsed(current())).is_ok());
    for (field, v) in [
        ("revision", json!(2)),
        ("revision", json!(4)),
        ("submissionVersion", json!(2)),
        ("state", json!("draft")),
        ("id", json!(ASK)),
        ("effectDigest", Value::Null),
    ] {
        let mut next = current();
        next[field] = v;
        assert!(
            write::successor(Verb::Submit, exact, &parsed(next)).is_err(),
            "{field}"
        );
    }
    let mut created = current();
    created["state"] = json!("draft");
    created["revision"] = json!(1);
    created["effectDigest"] = Value::Null;
    assert!(write::successor(Verb::Start, None, &parsed(created.clone())).is_ok());
    created["submissionVersion"] = json!(2);
    assert!(write::successor(Verb::Start, None, &parsed(created)).is_err());
    let mut changed = current();
    changed["revision"] = json!(4);
    changed["effectDigest"] = json!(ContentDigest::for_bytes(b"other"));
    for verb in [Verb::Retry, Verb::Message, Verb::Add, Verb::Answer] {
        assert!(
            write::successor(verb, Some((&handle(), Submitted)), &parsed(changed.clone())).is_err()
        );
    }
}

#[test]
fn exact_promoted_link_and_pinned_target_are_mandatory() {
    let mut c = current();
    let command =
        |name: &str| serde_json::from_value::<proposal::Command>(json!({"command":name})).unwrap();
    let apply = command("apply");
    let answer = command("answer");
    assert!(write::authorize(&apply, &handle(), &parsed(c.clone()), &Value::Null).is_err());
    c["links"]["apply"] = available("apply");
    assert!(write::authorize(&apply, &handle(), &parsed(c.clone()), &Value::Null).is_ok());
    let bad = Handle {
        revision: 2,
        ..handle()
    };
    assert!(write::authorize(&apply, &bad, &parsed(c.clone()), &Value::Null).is_err());
    let bad = Handle {
        effect: Some(ContentDigest::for_bytes(b"different")),
        ..handle()
    };
    assert!(write::authorize(&apply, &bad, &parsed(c.clone()), &Value::Null).is_err());
    c["applicationStatus"]["mode"] = json!("automatic");
    assert!(write::authorize(&apply, &handle(), &parsed(c.clone()), &Value::Null).is_err());
    c["asks"] = json!([{"id":ASK,"state":"open","text":"private","askedAt":"2026-01-01T00:00:00Z",
        "links":{"answer":available("answer")},"wants":[]}]);
    let values = json!({"askId":ASK,"text":"private answer"});
    assert!(write::authorize(&answer, &handle(), &parsed(c.clone()), &values).is_ok());
    assert!(
        write::authorize(&answer, &handle(), &parsed(c.clone()), &json!({"askId":ID})).is_err()
    );
    c["asks"][0]["links"]["answer"]["availability"]["available"] = json!(false);
    assert!(write::authorize(&answer, &handle(), &parsed(c), &values).is_err());
}

#[test]
fn terminal_and_historical_results_must_belong_to_the_requested_version() {
    for state in ["cancelled", "rejected"] {
        let mut item = current();
        let mut retained = submission();
        item["state"] = json!(state);
        item["applicationStatus"]["state"] = json!(state);
        assert!(classify_pair(selection(), item.clone(), retained.clone()).is_err());
        retained["application"]["state"] = json!(state);
        assert_eq!(
            classify_pair(selection(), item.clone(), retained.clone()).unwrap(),
            Resolution::Done(state, None)
        );
        item["revision"] = json!(8);
        item["state"] = json!("draft");
        item["submissionVersion"] = json!(2);
        retained["current"] = json!(false);
        assert_eq!(
            classify_pair(selection(), item, retained).unwrap(),
            Resolution::Done(state, None)
        );
    }
}

#[test]
fn a_service_label_cannot_promote_a_party_to_staff_or_staff_to_filer() {
    let mut entry = current();
    entry["links"]["retry"] = available("retry");
    entry["partyRole"] = json!("owner");
    let retry = serde_json::from_value(json!({"command":"retry"})).unwrap();
    assert!(matches!(
        write::authorize(&retry, &handle(), &parsed(entry.clone()), &Value::Null),
        Err(Error::Denied)
    ));
    entry["partyRole"] = Value::Null;
    entry["effectDigest"] = Value::Null;
    entry["state"] = json!("draft");
    entry["links"]["submit"] = available("submit");
    let submit = serde_json::from_value(json!({"command":"submit"})).unwrap();
    let draft = Handle {
        effect: None,
        ..handle()
    };
    assert!(matches!(
        write::authorize(&submit, &draft, &parsed(entry), &Value::Null),
        Err(Error::Denied)
    ));
}
#[test]
fn ambiguous_problems_never_become_a_business_result() {
    use registry_breg_client::BRegProblemCode::*;
    for code in [
        IdempotencyConflict,
        IdempotencyExpired,
        ActionReceiptAbsent,
        ResourceNotFound,
        ProfileNotAuthorized,
        AuthenticationRefused,
        ProposalSubmissionExpired,
        ServiceUnavailable,
    ] {
        assert!(Refusal::candidate(code).is_none());
    }
    assert!(matches!(
        Refusal::candidate(PreconditionFailed),
        Some(Refusal::Conflict)
    ));
    assert!(matches!(
        Refusal::candidate(ProposalRejected),
        Some(Refusal::Refused)
    ));
}

#[test]
fn the_owner_must_confirm_the_disposition_for_this_version() {
    let choice = Wait {
        until: Until::AskOrResolution,
        ..selection()
    };
    let selected = |name| Resolution::Done(name, None);
    use registry_breg_client::BRegProposalDisposition::*;
    let resolve = |candidate, status, ask| wait::reconcile(choice, candidate, status, ask);
    let ask = || Resolution::Done("ask-open", Some(ASK.into()));
    assert!(resolve(ask(), OpenAsk, Some(ID)).is_err());
    assert_eq!(resolve(ask(), OpenAsk, Some(ASK)).unwrap(), ask());
    assert_eq!(resolve(ask(), Pending, None).unwrap(), Resolution::Pending);
    assert!(resolve(selected("applied"), Pending, None).is_err());
    assert!(resolve(selected("ready-to-apply"), Applied, None).is_err());
    assert_eq!(
        resolve(selected("changes-requested"), ChangesRequested, None).unwrap(),
        selected("changes-requested")
    );
    assert_eq!(
        resolve(Resolution::Pending, Blocked, None).unwrap(),
        Resolution::Blocked
    );
    assert_eq!(
        resolve(Resolution::HandoffRefused, Blocked, None).unwrap(),
        Resolution::HandoffRefused
    );
    assert_eq!(
        resolve(selected("ready-to-apply"), NeedsResubmission, None).unwrap(),
        selected("needs-resubmission")
    );
    assert_eq!(
        resolve(selected("ready-to-apply"), Pending, None).unwrap(),
        Resolution::Pending
    );
    assert_eq!(
        wait::reconcile(
            Wait {
                until: Until::Settlement,
                ..choice
            },
            Resolution::Pending,
            ReadyToApply,
            None
        )
        .unwrap(),
        Resolution::Pending
    );
    assert!(wait::reconcile(
        Wait {
            application_mode: ApplicationMode::Automatic,
            ..choice
        },
        Resolution::Pending,
        ReadyToApply,
        None
    )
    .is_err());
}

#[test]
fn the_public_reason_comes_from_the_decision_and_only_if_the_contract_lists_it() {
    use registry_breg_client::BRegProposalObservation;
    use registry_flow_core::{
        proposal::{PUBLIC_REASON, PUBLIC_REASON_BYTES},
        Fields,
    };
    assert_eq!(
        PUBLIC_REASON_BYTES as usize,
        registry_review_protocol::MAXIMUM_PUBLIC_REASON_BYTES
    );
    let mut outputs: Fields = serde_json::from_value(json!({
        "status":{"type":"code","codes":["applied","rejected"],"basis":"confirmed"},
        "publicReason":{"type":"string","maximumLength":2000,"maximumUtf8Bytes":2000,
            "optional":true,"on":["rejected","changes-requested"],"basis":"confirmed"}
    }))
    .unwrap();
    let observed = |decision: Value| -> BRegProposalObservation {
        let mut value = json!({"id":ID,"actionId":"amend","actionRevision":effect(),
            "effectDigest":effect(),"submissionVersion":1,"revision":3,"disposition":"rejected"});
        value["decision"] = decision;
        serde_json::from_value(value).unwrap()
    };
    let decided = json!({"status":"rejected","decidedAt":"2027-04-04T09:00:00Z"});
    let mut explained = decided.clone();
    let longest = "é".repeat(PUBLIC_REASON_BYTES as usize / 2);
    explained["publicReason"] = json!(longest);
    let proof = observed(explained);
    let text = wait::public_reason(&outputs, &proof).unwrap();
    assert_eq!(text, longest);
    assert!(validate(&outputs, &json!({"status":"rejected","publicReason":text})).is_ok());
    // A refusal without a reason is still a refusal.
    assert_eq!(wait::public_reason(&outputs, &observed(decided)), None);
    assert!(validate(&outputs, &json!({"status":"rejected"})).is_ok());
    assert_eq!(wait::public_reason(&outputs, &observed(Value::Null)), None);
    // A run stores no words that its author did not ask for.
    outputs.remove(PUBLIC_REASON);
    assert_eq!(wait::public_reason(&outputs, &proof), None);
}

#[test]
fn an_approval_that_nobody_used_in_time_asks_for_a_new_submission() {
    let mut expired = submission();
    expired["review"] = json!({"state":"expired","resultId":ASK});
    let candidate = classify_pair(selection(), current(), expired).unwrap();
    assert_eq!(candidate, Resolution::Blocked);
    assert_eq!(
        wait::reconcile(
            selection(),
            candidate,
            registry_breg_client::BRegProposalDisposition::NeedsResubmission,
            None
        )
        .unwrap(),
        Resolution::Done("needs-resubmission", None)
    );
}

#[test]
fn the_locked_owner_revision_and_exact_submission_gate_manual_apply() {
    use registry_breg_client::BRegProposalObservation;
    let item = parsed(current());
    let mut observation = json!({"id":ID,"actionId":"amend","actionRevision": item.action_revision(),
        "effectDigest":effect(),"submissionVersion":1,"revision":3,"disposition":"ready-to-apply"});
    let check = |value: Value| {
        let proof: BRegProposalObservation = serde_json::from_value(value).unwrap();
        wait::check_observation(&handle(), &item, &proof)
    };
    assert!(check(observation.clone()).is_ok());
    for (field, wrong) in [
        ("id", json!(ASK)),
        ("actionId", json!("other")),
        ("actionRevision", json!(effect())),
        ("effectDigest", json!(item.action_revision())),
        ("submissionVersion", json!(2)),
        ("revision", json!(4)),
    ] {
        let prior = observation[field].take();
        observation[field] = wrong;
        assert!(check(observation.clone()).is_err(), "{field}");
        observation[field] = prior;
    }
}

#[test]
fn an_older_submission_does_not_keep_a_recovery_action_for_the_new_draft() {
    let mut new = current();
    new["state"] = json!("draft");
    new["submissionVersion"] = json!(2);
    new["revision"] = json!(5);
    new["effectDigest"] = Value::Null;
    let mut prior = submission();
    prior["current"] = json!(false);
    prior["application"] = json!({"state":"blocked","mode":"manual","reason":"application-refused","recovery":"revise"});
    let candidate = classify_pair(selection(), new, prior).unwrap();
    let result = wait::reconcile(
        selection(),
        candidate,
        registry_breg_client::BRegProposalDisposition::Superseded,
        None,
    );
    assert_eq!(result.ok(), Some(Resolution::Done("superseded", None)));
}

fn start(account: Arc<crate::caller::tokens::Account>) -> Commands {
    Commands {
        config: serde_json::from_value(json!({
            "source":"ledger","registryRevision":ContentDigest::for_bytes(b"register"),
            "action":"amend","definitionRevision":ContentDigest::for_bytes(b"definition"),
            "version":"1","operation":"start","maximumBytes":65536
        }))
        .unwrap(),
        process: "filing".into(),
        step: "start".into(),
        operation: "ledger.start".into(),
        export: serde_json::from_value(json!({
            "activity":"proposal-operation","recipient":"ledger","purpose":"filing",
            "settings":{"action":"amend","version":"1"},"inputs":{"name":{"type":"reference"}},
            "outputs":{},"origins":{},"proposal":{"command":"start","inputs":{"name":"name"}},
            "recovery":{"method":"lookup","protection":"business-key","settlement":"by-key",
                "maximumAttempts":1,"retryDelaySeconds":5,"windowSeconds":3600,
                "evidenceSeconds":3600}
        }))
        .unwrap(),
        binding: Binding {
            destination: "ledger".into(),
            audience: "ledger".into(),
            role: "staff".into(),
            kind: registry_flow::Kind::Other,
            owner_expiry: false,
            maximum_attempts: 1,
            retry_delay_seconds: 5,
            attempt_timeout_milliseconds: 3000,
            recovery_seconds: 3600,
            receipt_seconds: 3600,
            business_uniqueness: true,
        },
        profile: "staff".into(),
        client: BaseRegistryClient::new(BaseRegistryClientConfig::new(
            "http://127.0.0.1:9".parse().unwrap(),
            registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer,
        ))
        .unwrap(),
        token: account,
        producer: None,
        deadline: None,
    }
}

// No register listens at the address of this installation, so an answer here
// was given without asking it.
#[tokio::test]
async fn no_answer_of_another_account_counts_for_a_reserved_command() {
    use crate::caller::tokens::{Account, FLOW, OTHER, RENEWED};
    let account = Account::new(FLOW);
    let owner = start(account.clone());
    let mut request = Invocation {
        run: Uuid::from_u128(1),
        step: "start".into(),
        operation: "ledger.start".into(),
        operation_key: Uuid::from_u128(2).to_string(),
        destination: "ledger".into(),
        audience: "ledger".into(),
        service_role: "staff".into(),
        binding_revision: "1".into(),
        call: json!({"action":"amend","version":"1","step":"start","operation":"ledger.start",
            "values":{"name":"North"}}),
        protected: json!({"process":"filing"}),
        deadline_seconds: None,
    };
    let caller = Caller::current(&owner.token).await.unwrap();
    request.protected["prepared"] = owner
        .reserved(&request, "{}", caller.id().unwrap())
        .unwrap();
    for (token, other) in [
        (OTHER, true),
        ("opaque", true),
        (FLOW, false),
        (RENEWED, false),
    ] {
        account.replace(token);
        // The attempt gives the reason, so the check before it does not refuse.
        assert_eq!(owner.access(&request).await.is_ok(), other);
        for mode in [Mode::Dispatch, Mode::Lookup, Mode::Close] {
            let answer = owner.observe(&request, mode, None).await;
            assert_eq!(matches!(answer, Observation::OtherAccount), other);
        }
    }
    // Any other difference is no change of the account.
    account.replace(OTHER);
    request.call["values"]["name"] = json!("South");
    assert!(matches!(owner.access(&request).await, Err(Error::Invalid)));
}

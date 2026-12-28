// SPDX-License-Identifier: Apache-2.0
use super::*;

#[path = "supersession_tests.rs"]
mod supersession;

fn office_owner() -> PermitOwner {
    let mut c = installation();
    c.policy.version = "2".into();
    c.read_profile = "permit_review_attendance".into();
    let mut owner = PermitOwner::install(c).unwrap();
    owner
        .install_answers(vec![answer_pin("public_places"), answer_pin("fire_safety")])
        .unwrap();
    owner
}

fn project(owner: &PermitOwner, r: &Invocation, attendance: Value) -> Result<Observation> {
    let call::Call::Read(input) = owner.call(r)? else {
        panic!()
    };
    let mut record = submission(r);
    record
        .data
        .domain_data
        .insert("attendance".into(), attendance);
    if r.call["projection"] == call::ATTENDANCE {
        record
            .data
            .domain_data
            .insert("replacesRevision".into(), Value::Null);
    }
    owner.project(r, &input, record)
}

fn admitted() -> Invocation {
    let mut r = read();
    r.call["projection"] = json!(call::CURRENT);
    r.protected["producer"] = json!({
        "source":"urn:breg:events","eventId":"submitted-2","eventType":"application_submitted",
        "schema":"urn:breg:event-schema:events:application:application_submitted:sha256:7fe44e0714de1ae5bab6c3752aac45a67dc92c6fa14222baa7f8940092e62041",
        "objectType":"application","revision":2,"digest":"protected","reference":"opaque",
        "predecessor":"firstSubmission"
    });
    r
}

#[test]
fn a_reduced_read_requires_the_verified_lineage_of_this_submission() {
    let owner = office_owner();
    let mut r = admitted();
    for (key, wrong) in [
        ("predecessor", json!("absent")),
        ("predecessor", json!({"revision":0})),
        ("predecessor", json!({"revision":2})),
        ("eventType", json!("application_changed")),
        ("objectType", json!("permit")),
        ("revision", json!(3)),
        ("actionId", json!("submit")),
    ] {
        let mut altered = r.clone();
        altered.protected["producer"][key] = wrong;
        assert!(project(&owner, &altered, json!(240)).is_err(), "{key}");
    }
    r.protected["producer"]
        .as_object_mut()
        .unwrap()
        .remove("predecessor");
    assert!(project(&owner, &r, json!(240)).is_err());
    r.protected["producer"]["predecessor"] = json!({"revision":1});
    let Observation::Confirmed {
        output, evidence, ..
    } = project(&owner, &r, json!(240)).unwrap()
    else {
        panic!()
    };
    assert!(output.get("predecessor").is_none());
    assert_eq!(evidence["predecessor"], json!({"revision":1}));
    r.protected["steps"]["load"] =
        json!({"operation":"register.read","evidence":evidence,"output":output});
    r.step = "review".into();
    let reference = output["application"].as_str().unwrap();
    assert!(owner.submission(&r, reference).is_ok());
    r.protected["producer"]["predecessor"] = json!("firstSubmission");
    assert!(owner.submission(&r, reference).is_err());
}

#[test]
fn a_full_read_must_agree_with_authenticated_lineage_on_the_same_revision() {
    let owner = office_owner();
    let mut r = admitted();
    r.call["projection"] = json!(call::ATTENDANCE);
    let call::Call::Read(input) = owner.call(&r).unwrap() else {
        panic!()
    };
    let mut record = submission(&r);
    record
        .data
        .domain_data
        .insert("attendance".into(), json!(240));
    assert!(owner.project(&r, &input, record.clone()).is_err());
    record
        .data
        .domain_data
        .insert("replacesRevision".into(), json!(1));
    assert!(owner.project(&r, &input, record.clone()).is_err());
    r.protected["producer"]["predecessor"] = json!({"revision":1});
    assert!(owner.project(&r, &input, record.clone()).is_ok());
    record
        .data
        .domain_data
        .insert("replacesRevision".into(), Value::Null);
    assert!(owner.project(&r, &input, record).is_err());
}

#[test]
fn both_declared_projections_bind_attendance_into_the_original_subject() {
    let owner = office_owner();
    let mut r = admitted();
    for name in ["permit_review_attendance", "permit_review_current"] {
        r.call["projection"] = json!(name);
        let Observation::Confirmed {
            output, evidence, ..
        } = project(&owner, &r, json!(240)).unwrap()
        else {
            panic!()
        };
        assert_eq!(output["attendance"], 240);
        assert_eq!(evidence["attendance"], 240);
        let digest = call::digest(
            &json!({"recordId":r.call["values"]["recordId"],"revision":2,
            "venue":"East Hall","day":"2027-05-04","attendance":240}),
        )
        .unwrap();
        assert_eq!(evidence["subject"]["digest"], digest.as_str());
        for value in [json!(0), json!(10001), json!("240"), Value::Null] {
            assert!(project(&owner, &r, value).is_err());
        }
        assert!(PermitOwner::install(installation())
            .unwrap()
            .call(&r)
            .is_err());
    }
    r.call["projection"] = json!("permit_review");
    assert!(owner.call(&r).is_err());
    assert!(project(
        &PermitOwner::install(installation()).unwrap(),
        &r,
        json!(240)
    )
    .is_err());
}

fn answered(
    owner: &PermitOwner,
    r: &mut Invocation,
    office: &str,
    policy: &str,
    step: &str,
    days: i64,
    values: Value,
) {
    let mut q = r.clone();
    q.step = step.into();
    q.operation = "offices.ask".into();
    q.operation_key = Uuid::new_v4().to_string();
    q.deadline_seconds = Some(days * 86400);
    let fields = &r.call["values"];
    q.call = json!({"step":q.step,"operation":q.operation,"office":office,"version":"1",
          "policy":policy,"values":{"subject":fields["subject"],"venue":fields["venue"],"day":fields["day"]}});
    let call::Call::Ask(question) = owner.call(&q).unwrap() else {
        panic!()
    };
    let (_, create) = owner.question(&q, &question).unwrap();
    let body = round::Body::new(create, q.deadline_seconds).unwrap();
    let policy = owner.policy(&q).unwrap();
    let created_at = "2026-12-01T10:16:00Z".parse().unwrap();
    let receipt = ReviewAcceptance {
        accepted: ReviewRequestAccepted {
            request_id: Uuid::new_v4(),
            subject: body.request().subject.clone(),
            policy: policy.clone(),
            submission_digest: body.digest(&owner.config).unwrap(),
        },
        created_at,
        due_at: Some(created_at + chrono::TimeDelta::days(days)),
        recovery_deadline: "2027-02-28T10:16:00Z".parse().unwrap(),
        available_until: None,
    };
    let round = owner.round(&q, body, receipt).unwrap();
    let mut result = approval(&round);
    result.status = ReviewResultStatus::Answered;
    result.outcome = Some("found".into());
    result.result = Some(values);
    let (output, evidence) = confirm_answer(&round, owner.answer(&q).unwrap(), &result);
    r.protected["steps"][&q.step] = json!({"operation":q.operation,"evidence":evidence,
        "output":output,"acceptance":round.acceptance().unwrap()});
}

fn confirm_answer(round: &round::Round, pin: &AnswerPin, result: &ReviewResult) -> (Value, Value) {
    let Observation::Confirmed {
        output, evidence, ..
    } = round.terminal_for(result.clone(), None, Some(pin)).unwrap()
    else {
        panic!()
    };
    assert_eq!(evidence["result"], json!(result));
    (output, evidence)
}

fn review_request(owner: &PermitOwner, attendance: i64, read: &str, review: &str) -> Invocation {
    let mut r = admitted();
    r.step = read.into();
    r.call["step"] = json!(read);
    r.call["projection"] = json!("permit_review_current");
    let Observation::Confirmed {
        output, evidence, ..
    } = project(owner, &r, json!(attendance)).unwrap()
    else {
        panic!()
    };
    r.protected = json!({"producer":r.protected["producer"],"steps":{(read):{"operation":"register.read","evidence":evidence,"output":output}},
        "initiator":output["initiator"]});
    r.step = review.into();
    r.operation = "offices.review".into();
    r.operation_key = Uuid::new_v4().to_string();
    r.call = json!({"step":r.step,"operation":r.operation,"version":"2","policy":"street_event","values":{
        "subject":output["application"],"day":output["day"],"venue":output["venue"],"band":"higher",
        "attendance":attendance,"site":"free","access":"clear","capacity":240,"conditions":"Keep the east exit open"}});
    r
}

fn decision(owner: &PermitOwner, attendance: i64) -> Invocation {
    let mut r = review_request(owner, attendance, "load", "assess");
    answered(
        owner,
        &mut r,
        "places",
        "public_places",
        "question_places",
        3,
        json!({"site":"free"}),
    );
    answered(
        owner,
        &mut r,
        "fire",
        "fire_safety",
        "question_fire",
        3,
        json!({"access":"clear","capacity":240,"conditions":"Keep the east exit open"}),
    );
    r
}

#[tokio::test]
async fn only_the_mapped_office_round_reaches_the_review_submission() {
    let owner = office_owner();
    let plan = plan::tests::hosted_offices();
    let mut r = review_request(&owner, 240, "read", "review");
    r.protected["process"] = json!("request");
    r.protected["repeated"] = json!(["second"]);
    answered(
        &owner,
        &mut r,
        "places",
        "public_places",
        "places",
        2,
        json!({"site":"free"}),
    );
    for step in ["fire", "second"] {
        answered(
            &owner,
            &mut r,
            "fire",
            "fire_safety",
            step,
            3,
            json!({"access":"clear","capacity":240,"conditions":"Keep the east exit open"}),
        );
    }
    let select = |r: &Invocation| crate::selection::select(&plan, r);
    let selected = select(&r).unwrap();
    assert!(selected.protected["steps"].get("second").is_none());
    owner.prepare(&selected).await.unwrap();
    let body = json!(round(&owner, &selected).submission);
    let fire = &body["context"]["snapshot"]["answers"]["fire_safety"];
    for key in ["requestId", "resultId", "submissionDigest"] {
        assert_eq!(
            fire[key],
            r.protected["steps"]["fire"]["evidence"]["result"][key]
        );
        assert_ne!(
            fire[key],
            r.protected["steps"]["second"]["evidence"]["result"][key]
        );
    }
    r.protected["steps"]["fire"] = r.protected["steps"]["second"].clone();
    // Even an identical answer with the right deadline belongs to its own step.
    assert!(owner.prepare(&select(&r).unwrap()).await.is_err());
    // A receipt with the wrong deadline fails before reaching the owner.
    answered(
        &owner,
        &mut r,
        "fire",
        "fire_safety",
        "second",
        4,
        json!({"access":"clear","capacity":240,"conditions":"Keep the east exit open"}),
    );
    r.protected["steps"]["fire"] = r.protected["steps"]["second"].clone();
    assert!(select(&r).is_err());
}

fn action(owner: &PermitOwner, attendance: i64) -> Invocation {
    let mut r = decision(owner, attendance);
    let decision = round(owner, &r);
    let Observation::Confirmed {
        output, evidence, ..
    } = decision.terminal(approval(&decision), None).unwrap()
    else {
        panic!()
    };
    r.protected["steps"]["assess"] = json!({"operation":"offices.review","acceptance":decision.acceptance().unwrap(),"output":output,"evidence":evidence});
    r.protected.as_object_mut().unwrap().remove("initiator");
    r.operation = "register.action".into();
    r.step = "issue".into();
    r.operation_key = Uuid::new_v4().to_string();
    r.call = json!({"step":r.step,"operation":r.operation,"action":"issue_permit","values":{
       "application":r.call["values"]["subject"],"approval":output["receipt"],"band":"higher",
       "site":"free","access":"clear","capacity":240,"conditions":"Keep the east exit open"}});
    r
}

#[tokio::test]
async fn unable_keeps_optional_facts_in_evidence_only() {
    let owner = office_owner();
    let mut r = decision(&owner, 240);
    let prior = &r.protected["steps"]["question_fire"];
    let mut answer: action::Decision = serde_json::from_value(prior["evidence"].clone()).unwrap();
    let pin = &owner.answers[&answer.result.policy.id];
    answer.result.outcome = Some("unable".into());
    let first = confirm_answer(&answer.round, pin, &answer.result);
    assert_eq!(confirm_answer(&answer.round, pin, &answer.result), first);
    let (output, evidence) = first;
    assert_eq!(
        output,
        json!({"status":"unable","subject":prior["output"]["subject"]})
    );
    // Neither a stale positive projection nor the real output can satisfy the review.
    r.protected["steps"]["question_fire"]["evidence"] = evidence;
    assert!(owner.prepare(&r).await.is_err());
    r.protected["steps"]["question_fire"]["output"] = output;
    assert!(owner.prepare(&r).await.is_err());
    answer.result.subject.id = Uuid::new_v4().to_string();
    assert!(answer
        .round
        .terminal_for(answer.result, None, Some(pin))
        .is_err());
}

#[tokio::test]
async fn an_optional_public_reason_does_not_change_the_reviewed_facts() {
    let owner = office_owner();
    let mut r = decision(&owner, 240);
    let original = json!(round(&owner, &r).submission);
    let prior = &mut r.protected["steps"]["question_fire"];
    let mut answer: action::Decision = serde_json::from_value(prior["evidence"].clone()).unwrap();
    let pin = &owner.answers[&answer.result.policy.id];
    answer.result.public_reason = Some("Checked on site".into());
    let (output, evidence) = confirm_answer(&answer.round, pin, &answer.result);
    assert_eq!(output, prior["output"]);
    prior["evidence"] = evidence;
    owner.prepare(&r).await.unwrap();
    assert_eq!(json!(round(&owner, &r).submission), original);
    answer.result.result = None;
    assert!(answer
        .round
        .terminal_for(answer.result, None, Some(pin))
        .is_err());
    r.protected["steps"]["question_fire"]["evidence"]["result"]["publicReason"] = json!(" ");
    assert!(owner.prepare(&r).await.is_err());
}

#[tokio::test]
async fn the_answer_must_match_the_replayed_work_identity() {
    let owner = office_owner();
    let mut r = decision(&owner, 240);
    r.protected["process"] = json!("request");
    r.protected["repeated"] = json!(["question_fire"]);
    assert!(owner.prepare(&r).await.is_err());
    answered(
        &owner,
        &mut r,
        "fire",
        "fire_safety",
        "question_fire",
        3,
        json!({"access":"clear","capacity":240,"conditions":"Keep the east exit open"}),
    );
    owner.prepare(&r).await.unwrap();
    r.protected["process"] = json!("another");
    assert!(owner.prepare(&r).await.is_err());
    r.protected["repeated"] = json!([]);
    assert!(owner.prepare(&r).await.is_err());
}

#[tokio::test]
async fn officer_display_requires_two_confirmed_same_subject_answers() {
    let owner = office_owner();
    let r = decision(&owner, 240);
    owner.prepare(&r).await.unwrap();
    let binding = round(&owner, &r);
    let body = serde_json::to_value(&binding.submission).unwrap();
    let submitted = &body["context"]["snapshot"];
    assert_eq!(submitted["display"]["attendance"], 240);
    assert_eq!(
        submitted["display"]["conditions"],
        "Keep the east exit open"
    );
    for (office, policy) in [("places", "public_places"), ("fire", "fire_safety")] {
        let key = format!("question_{office}");
        let prior = &r.protected["steps"][&key];
        assert_eq!(prior["output"]["subject"], r.call["values"]["subject"]);
        assert_eq!(
            submitted["answers"][policy]["resultId"],
            prior["evidence"]["result"]["resultId"]
        );
        let mut wrong = r.clone();
        wrong.protected["steps"]
            .as_object_mut()
            .unwrap()
            .remove(&key);
        assert!(owner.prepare(&wrong).await.is_err());
        wrong.protected["steps"][&key] = decision(&owner, 240).protected["steps"][&key].clone();
        assert!(owner.prepare(&wrong).await.is_err());
    }
    for (field, value) in [
        ("site", json!("occupied")),
        ("access", json!("blocked")),
        ("capacity", json!(241)),
        ("conditions", json!("new")),
        ("attendance", json!(200)),
    ] {
        let mut wrong = r.clone();
        wrong.call["values"][field] = value;
        assert!(owner.prepare(&wrong).await.is_err(), "{field}");
    }
}

#[test]
fn the_exact_reviewed_limits_reach_registration_and_excess_attendance_never_issues() {
    let owner = office_owner();
    let check = |r: &Invocation| {
        let call::Call::Issue(input) = owner.call(r)? else {
            panic!()
        };
        owner.command(r, &input)
    };
    let r = action(&owner, 240);
    let command = check(&r).unwrap();
    for name in ["site", "access", "capacity", "conditions"] {
        assert_eq!(command.inputs[name], r.call["values"][name]);
    }
    let mut explained = r.clone();
    let answer = &mut explained.protected["steps"]["question_fire"]["evidence"]["result"];
    answer["publicReason"] = json!("Checked on site");
    let answer_id = answer["resultId"].clone();
    assert_eq!(check(&explained).unwrap().inputs, command.inputs);
    explained.call["values"]["approval"] = answer_id;
    assert!(check(&explained).is_err());
    assert!(check(&action(&owner, 500)).is_err());
    let mut wrong = r.clone();
    wrong.call["values"]["conditions"] = json!("new");
    assert!(check(&wrong).is_err());
    wrong = r.clone();
    wrong.protected["steps"]["question_fire"]["evidence"]["result"]["result"]["capacity"] =
        json!(999);
    assert!(check(&wrong).is_err());
}

fn registered(r: &Invocation) -> (Value, Value) {
    let id = Uuid::new_v4();
    let original = &r.protected["steps"]["load"]["evidence"]["subject"]["id"];
    let receipt = json!({"action":"issue_permit","applicationId":Uuid::new_v4(),"results":{
       "application":{"recordType":"application","recordId":original,"revision":3},
       "permit":{"recordType":"permit","recordId":id,"revision":1}}});
    let document = json!({"meta":{"registryId":"events","datasetId":"events","recordTypeId":"permit"},
        "data":{"recordId":id,"revisionId":"1","mutationKind":"create","createdAt":"2026-12-01T10:20:01Z",
            "domainData":{"applicationId":original,"band":"higher","access":"clear","site":"free",
            "capacity":240,"conditions":"Keep the east exit open"},"createdBy":"restricted"}});
    (receipt, document)
}

#[test]
fn publication_uses_the_committed_revision_and_never_an_unbound_time_or_swapped_document() {
    let owner = office_owner();
    let mut r = action(&owner, 240);
    let (receipt, document) = registered(&r);
    let call::Call::Issue(input) = owner.call(&r).unwrap() else {
        panic!()
    };
    let command = owner.command(&r, &input).unwrap();
    for (path, value) in [
        ("/data/revisionId", json!("2")),
        ("/data/recordId", json!(Uuid::new_v4())),
        ("/data/createdAt", Value::Null),
        ("/data/domainData/conditions", json!("no conditions")),
        ("/data/domainData/capacity", json!(241)),
        ("/data/domainData/applicationId", json!(Uuid::new_v4())),
        ("/data/domainData/band", json!("lower")),
        ("/meta/registryId", json!("another")),
    ] {
        let mut wrong = document.clone();
        *wrong.pointer_mut(path).unwrap() = value;
        assert!(
            owner.creation(&r, &command, &receipt, &wrong).is_err(),
            "{path}"
        );
    }
    let Observation::Confirmed {
        output, evidence, ..
    } = owner.creation(&r, &command, &receipt, &document).unwrap()
    else {
        panic!()
    };
    assert_eq!(output["issuedAt"], "2026-12-01T10:20:01Z");
    assert!(!evidence.to_string().contains("restricted"));
    r.protected["steps"]["issue"] =
        json!({"operation":r.operation,"output":output,"evidence":evidence});
    r.step = "make_pdf".into();
    r.operation = "renderer.render".into();
    let publication = owner.publication(&r).unwrap();
    let committed = publication.committed.unwrap();
    assert_eq!(committed.permit, output["permit"]);
    assert_eq!(committed.capacity, 240);
    assert_eq!(committed.conditions, "Keep the east exit open");
    for (path, value) in [
        (
            "/steps/issue/evidence/receipt/results/permit/recordId",
            json!(Uuid::new_v4()),
        ),
        (
            "/steps/issue/output/issuedAt",
            json!("2026-12-01T10:20:05Z"),
        ),
        ("/steps/issue/evidence/fields/conditions", json!("new")),
        ("/steps/question_fire/output/capacity", json!(500)),
        (
            "/steps/assess/evidence/result/resultId",
            json!(Uuid::new_v4()),
        ),
    ] {
        let mut wrong = r.clone();
        *wrong.protected.pointer_mut(path).unwrap() = value;
        assert!(owner.publication(&wrong).is_err(), "{path}");
    }
}

#[test]
fn refusal_preserves_the_public_reason_and_excludes_any_issuance() {
    let owner = office_owner();
    let mut r = decision(&owner, 500);
    let decision = round(&owner, &r);
    let mut response = approval(&decision);
    response.status = ReviewResultStatus::Rejected;
    response.outcome = Some("rejected".into());
    response.public_reason = Some("The site cannot hold that many people".into());
    let Observation::Confirmed {
        output, evidence, ..
    } = decision.terminal(response, None).unwrap()
    else {
        panic!()
    };
    r.protected["steps"]["assess"] = json!({"operation":"offices.review","acceptance":decision.acceptance().unwrap(),"output":output,"evidence":evidence});
    r.step = "explain".into();
    r.operation = "notices.send".into();
    let evidence = owner.publication(&r).unwrap();
    assert!(evidence.committed.is_none());
    assert_eq!(
        evidence.review.public_reason.as_deref(),
        Some("The site cannot hold that many people")
    );
    r.protected["steps"]["issue"] = json!({"operation":"register.action"});
    assert!(owner.publication(&r).is_err());
}

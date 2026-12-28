// SPDX-License-Identifier: Apache-2.0
//! Supplementary answers and material corrections stay under owner control.
use super::*;

async fn setup() -> Fixture {
    let mut f = Fixture::new().await;
    let mut value = serde_json::to_value(&f.project).unwrap();
    value["accessProfiles"]["initiator"] =
        json!({"principalClaim":"sub","requiredScopes":["casework:respond"],"actsAs":"requester"});
    for (_, producer) in value["trustedProducers"].as_object_mut().unwrap() {
        producer["trustedInitiatorIssuer"] = json!(f.idp.issuer());
        producer["trustedInitiatorPrincipalClaim"] = json!("sub");
        producer["initiatorProfile"] = json!("initiator");
    }
    let policy = &mut value["reviewPolicies"]["certify-seed-lots"];
    policy["stages"][0]["excludeInitiator"] = json!(true);
    policy["displaySchema"]["x-registry-office"] = json!({"procedure":"certify","step":"decide","corrections":true,
    "questions":{
       "comment":{"stage":"decide","prompt":"Do you have any extra details?","optional":true,"input":{"type":"text","maximumLength":80}},
       "place":{"stage":"decide","prompt":"Where was the report signed?","input":{"type":"text","maximumLength":30}},
       "extra":{"stage":"decide","prompt":"Add an optional cover page.","optional":true,"input":{"type":"file","maximumBytes":256,"mediaTypes":["application/pdf"]}},
       "attachment":{"stage":"decide","prompt":"Upload the laboratory note.","input":{"type":"file","maximumBytes":256,"mediaTypes":["application/pdf"]}}
    }});
    f.project = CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
    f.project.check().unwrap();
    f.restart().await;
    f
}

fn submission(f: &Fixture, round: u32, version: u32) -> Value {
    let pin = f
        .project
        .compile_policy("certify-seed-lots")
        .unwrap()
        .binding();
    let mut filing = subject("case-1");
    filing["version"] = json!(version.to_string());
    filing["digest"] = json!(digest(format!("case-{version}").as_bytes()));
    json!({"policy":pin,"subject":filing,"requesterReference":format!("certify-{round}"),
        "work":{"procedure":"certify","step":"decide","round":round},
        "initiator":{"issuer":f.idp.issuer(),"principalClaim":"sub","subject":"applicant"},
        "firstSubmittedAt":"2026-01-03T08:14:22Z","context":{"mode":"submitted","snapshot":{"lot":format!("lot-{version}")}}})
}
async fn task_for(f: &Fixture, request: Uuid) -> Uuid {
    f.db.query_one(
        "SELECT task_id FROM casework_review_tasks WHERE request_id=$1",
        &[&request],
    )
    .await
    .unwrap()
    .get(0)
}
async fn submit_timed(f: &Fixture) -> Uuid {
    let accepted = f
        .send(
            "requester",
            "/v1/review-requests/timed",
            None,
            json!({"request":submission(f,1,1),"expiresAfterSeconds":3600}),
        )
        .await
        .ok()
        .json();
    serde_json::from_value(accepted["accepted"]["requestId"].clone()).unwrap()
}
async fn create(f: &Fixture) -> (Uuid, Uuid) {
    let id = submit_timed(f).await;
    let task = task_for(f, id).await;
    f.claim("officer", task).await;
    (id, task)
}
fn approval() -> Value {
    json!({"decision":{"type":"approve","outcome":"certified"}})
}
async fn decide(f: &Fixture, task: Uuid) -> Answer {
    f.send(
        "officer",
        &format!("/v1/review-tasks/{task}/decisions"),
        Some(f.revision(task).await),
        approval(),
    )
    .await
}

#[tokio::test]
async fn office_configuration_requires_exact_authorities_and_closed_choices() {
    let f = setup().await;
    let pin = f.project.compile_policy("certify-seed-lots").unwrap();
    assert_eq!(json!(pin.format), "registry-casework-review-policy/v5");
    let mut model = f.project.clone();
    model.trusted_producers[0].initiator_profile = None;
    assert!(model.check().is_err());
    for (path, bad) in [
        ("/questions/attachment/input/maximumBytes", json!(0)),
        ("/questions/place/stage", json!("absent")),
        ("/questions/place/input/maximumLength", json!(3000)),
        ("/questions/place/input/type", json!("unknown")),
    ] {
        let mut model = f.project.clone();
        let office = &mut model
            .review_policies
            .iter_mut()
            .find(|p| p.id == "certify-seed-lots")
            .unwrap()
            .display_schema["x-registry-office"];
        *office.pointer_mut(path).unwrap() = bad;
        assert!(model.check().is_err());
    }
    let mut bad = submission(&f, 1, 1);
    bad["work"]["step"] = json!("unrelated");
    assert!(f
        .send("requester", "/v1/review-requests", None, bad)
        .await
        .status
        .is_client_error());
}

#[tokio::test]
async fn additional_questions_keep_one_assignment_and_one_timer_under_direct_human_authority() {
    let mut f = setup().await;
    let (id, task) = create(&f).await;
    let task_path = format!("/v1/review-tasks/{task}/follow-ups");
    let request_path = format!("/v1/review-requests/{id}/follow-ups");
    let receipt = format!("/v1/review-requests/{id}/acceptance");
    let accepted = f.get("requester", &receipt).await.ok().json();
    let revision = f.revision(task).await;
    for (actor, prompt) in [
        ("second-officer", json!({"question":"comment"})),
        ("officer", json!({"question":"lot"})),
        (
            "officer",
            json!({"question":"comment","prompt":"Disclose private data"}),
        ),
    ] {
        assert!(f
            .send(actor, &task_path, Some(revision), prompt)
            .await
            .status
            .is_client_error());
    }
    for (key, reply) in [
        ("comment", json!({"type":"decline"})),
        ("place", json!({"type":"text","text":"Local office"})),
    ] {
        let prompt = f
            .send(
                "officer",
                &task_path,
                Some(f.revision(task).await),
                json!({"question":key}),
            )
            .await
            .ok()
            .json();
        assert_eq!(prompt["requestId"], json!(id));
        assert_eq!(prompt["question"], key);
        let token = prompt["followupId"].as_str().unwrap();
        let path = format!("{request_path}/{token}/reply");
        let page = f.get("applicant", &request_path).await.ok().json();
        assert!(page["items"].as_array().unwrap().contains(&prompt));
        assert!(!page.to_string().contains("lot-1"));
        for actor in ["stranger", "requester", "officer", "other-requester"] {
            assert!(f.get(actor, &request_path).await.status.is_client_error());
            assert!(f
                .send(actor, &path, None, reply.clone())
                .await
                .status
                .is_client_error());
        }
        for response in [
            json!({"type":"decline","lot":"changed"}),
            json!({"type":"text","text":"answer","lot":"changed"}),
            json!({"type":"text","text":"x".repeat(90)}),
        ] {
            assert!(f
                .send("applicant", &path, None, response)
                .await
                .status
                .is_client_error());
        }
        if key == "place" {
            assert!(f
                .send("applicant", &path, None, json!({"type":"decline"}))
                .await
                .status
                .is_client_error());
            assert!(decide(&f, task).await.status.is_client_error());
        }
        let response = f
            .send("applicant", &path, None, reply.clone())
            .await
            .ok()
            .json();
        assert_eq!(response["reply"], reply);
        f.restart().await;
        assert!(f.get("officer", &task_path).await.ok().json()["items"]
            .as_array()
            .unwrap()
            .contains(&response));
        assert!(f
            .get("second-officer", &task_path)
            .await
            .status
            .is_client_error());
        assert_eq!(f.get("requester", &receipt).await.ok().json(), accepted);
    }
    assert_eq!(task_for(&f, id).await, task);
    let shown = f
        .get("officer", &format!("/v1/review-tasks/{task}/context"))
        .await
        .ok()
        .json();
    assert_eq!(shown["context"]["snapshot"], json!({"lot":"lot-1"}));
    decide(&f, task).await.ok();
    assert!(f
        .get("applicant", &request_path)
        .await
        .status
        .is_client_error());
    let result_path = format!("/v1/review-requests/{id}/result");
    let result = f.get("requester", &result_path).await.ok().json();
    assert_eq!(result["status"], "approved");
    assert!(!result.to_string().contains("Local office"));
    f.expire(id).await;
    let expired = f.get("requester", &result_path).await;
    assert_eq!(expired.status, StatusCode::GONE);
    assert!(expired.body.is_empty());
    f.service.erase_expired_reviews().await.unwrap();
    let remaining: i64=f.db.query_one(
       "SELECT (SELECT COUNT(*) FROM casework_review_followups WHERE request_id=$1) +
               (SELECT COUNT(*) FROM casework_idempotency WHERE review_request_id=$1 AND response IS NOT NULL)",
       &[&id]).await.unwrap().get(0);
    assert_eq!(remaining, 0);
}

async fn advisory(reviewers: u16) -> Fixture {
    let mut f = setup().await;
    let policy = f
        .project
        .review_policies
        .iter_mut()
        .find(|p| p.id == "certify-seed-lots")
        .unwrap();
    let mut final_stage = policy.stages[0].clone();
    final_stage.id = "final".into();
    policy.stages.push(final_stage);
    policy.stages[0].negative_decisions =
        registry_casework_core::ReviewNegativeDecisionMode::Advise;
    policy.stages[0].required_approvals = reviewers;
    f.restart().await;
    f
}

async fn ask(f: &Fixture, task: Uuid, question: &str) -> Uuid {
    let prompt = f
        .send(
            "officer",
            &format!("/v1/review-tasks/{task}/follow-ups"),
            Some(f.revision(task).await),
            json!({"question":question}),
        )
        .await
        .ok()
        .json();
    serde_json::from_value(prompt["followupId"].clone()).unwrap()
}

async fn reject(f: &Fixture, actor: &str, task: Uuid) -> Answer {
    f.send(
        actor,
        &format!("/v1/review-tasks/{task}/decisions"),
        Some(f.revision(task).await),
        json!({"decision":{"type":"reject","outcome":"refused",
            "reason":"Check the signature","publicReason":"Signature unclear"}}),
    )
    .await
}

#[tokio::test]
async fn advisory_rejection_keeps_the_required_reply_open_until_the_applicant_answers() {
    let f = advisory(1).await;
    let (id, task) = create(&f).await;
    let prompt = ask(&f, task, "place").await;
    ask(&f, task, "comment").await;
    let revision = f.revision(task).await;
    reject(&f, "officer", task)
        .await
        .refused(409, "review.ask-answer-required");
    assert_eq!(f.revision(task).await, revision);
    assert_eq!(task_for(&f, id).await, task);
    f.send(
        "applicant",
        &format!("/v1/review-requests/{id}/follow-ups/{prompt}/reply"),
        None,
        json!({"type":"text","text":"Local office"}),
    )
    .await
    .ok();
    // The optional comment can remain unanswered.
    reject(&f, "officer", task).await.ok();
    let next: Uuid =
        f.db.query_one(
            "SELECT task_id FROM casework_review_tasks WHERE request_id=$1 AND stage_index=1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    f.claim("second-officer", next).await;
    f.send(
        "second-officer",
        &format!("/v1/review-tasks/{next}/decisions"),
        Some(f.revision(next).await),
        approval(),
    )
    .await
    .ok();
    let result = f
        .get("requester", &format!("/v1/review-requests/{id}/result"))
        .await
        .ok()
        .json();
    assert_eq!(result["status"], "approved");
}

#[tokio::test]
async fn terminal_rejection_can_close_a_review_with_a_required_reply_pending() {
    let f = setup().await;
    let (id, task) = create(&f).await;
    ask(&f, task, "place").await;
    reject(&f, "officer", task).await.ok();
    let result = f
        .get("requester", &format!("/v1/review-requests/{id}/result"))
        .await
        .ok()
        .json();
    assert_eq!(result["status"], "rejected");
}

#[tokio::test]
async fn advisory_decision_must_keep_its_own_task_available_for_a_required_reply() {
    let f = advisory(2).await;
    let id = submit_timed(&f).await;
    let tasks =
        f.db.query(
            "SELECT task_id FROM casework_review_tasks WHERE request_id=$1 ORDER BY slot",
            &[&id],
        )
        .await
        .unwrap();
    let (first, second) = (tasks[0].get(0), tasks[1].get(0));
    f.claim("officer", first).await;
    f.claim("second-officer", second).await;
    ask(&f, first, "place").await;
    reject(&f, "officer", first)
        .await
        .refused(409, "review.ask-answer-required");
    reject(&f, "second-officer", second).await.ok();
}

#[tokio::test]
async fn applicant_upload_stays_private_until_offered_then_closes_with_the_request() {
    let mut f = setup().await;
    let (id, task) = create(&f).await;
    let prompts = format!("/v1/review-tasks/{task}/follow-ups");
    let opened = f
        .send(
            "officer",
            &prompts,
            Some(f.revision(task).await),
            json!({"question":"attachment"}),
        )
        .await
        .ok()
        .json();
    let token = opened["followupId"].as_str().unwrap();
    let uploaded = format!("/v1/review-requests/{id}/follow-ups/{token}/file");
    let accept = format!("/v1/review-requests/{id}/follow-ups/{token}/reply");
    let held = format!("{prompts}/{token}/file");
    async fn upload(f: &Fixture, who: &str, path: &str, bytes: &[u8]) -> Answer {
        f.call(
            who,
            "PUT",
            path,
            &[
                ("content-type", "application/pdf".into()),
                ("content-length", bytes.len().to_string()),
                ("registry-content-digest", digest(bytes)),
            ],
            Body::from(bytes.to_vec()),
        )
        .await
    }
    assert!(upload(&f, "stranger", &uploaded, REPORT)
        .await
        .status
        .is_client_error());
    assert!(upload(&f, "applicant", &uploaded, &[1; 257])
        .await
        .status
        .is_client_error());
    let stale = upload(&f, "applicant", &uploaded, OTHER_REPORT)
        .await
        .ok()
        .json()["file"]
        .clone();
    let version = upload(&f, "applicant", &uploaded, REPORT).await.ok().json()["file"].clone();
    assert_ne!(version, stale);
    assert_eq!(
        upload(&f, "applicant", &uploaded, REPORT).await.ok().json()["file"],
        version
    );
    let select = [(
        "registry-review-file-version",
        version["versionId"].as_str().unwrap().into(),
    )];
    for path in [&held, &content_path(task)] {
        assert!(f
            .call("officer", "GET", path, &select, Body::empty())
            .await
            .status
            .is_client_error());
    }
    let body = |file: &Value| json!({"type":"file","file":file});
    assert!(f
        .send("applicant", &accept, None, body(&stale))
        .await
        .status
        .is_client_error());
    let answer = f
        .send("applicant", &accept, None, body(&version))
        .await
        .ok()
        .json();
    f.restart().await;
    assert!(f.get("officer", &prompts).await.ok().json()["items"]
        .as_array()
        .unwrap()
        .contains(&answer));
    assert!(upload(&f, "applicant", &uploaded, OTHER_REPORT)
        .await
        .status
        .is_client_error());
    assert_eq!(
        f.call("officer", "GET", &held, &select, Body::empty())
            .await
            .ok()
            .body,
        REPORT
    );
    assert!(f
        .call("second-officer", "GET", &held, &select, Body::empty())
        .await
        .status
        .is_client_error());
    f.release("officer", task).await;
    assert!(f
        .call("officer", "GET", &held, &select, Body::empty())
        .await
        .status
        .is_client_error());
    f.claim("officer", task).await;
    decide(&f, task).await.ok();
    assert!(f
        .call("officer", "GET", &held, &select, Body::empty())
        .await
        .status
        .is_client_error());
    assert!(f
        .call("requester", "GET", &result_path(id), &select, Body::empty())
        .await
        .status
        .is_client_error());
    assert_eq!(f.files().await.0, 0);
}

#[tokio::test]
async fn one_exact_material_successor_wins_and_replay_cannot_reopen_or_fork_it() {
    let f = setup().await;
    let (id, task) = create(&f).await;
    let path = format!("/v1/review-requests/{id}");
    let target = format!("{path}/successors");
    decide(&f, task).await.ok();
    let original = f
        .get("requester", &format!("{path}/result"))
        .await
        .ok()
        .json();
    let previous =
        json!({"resultId":original["resultId"],"submissionDigest":original["submissionDigest"]});
    let next = |version| json!({"previous":previous,"request":submission(&f,2,version),"expiresAfterSeconds":3600});
    assert!(f
        .send(
            "requester",
            "/v1/review-requests",
            None,
            submission(&f, 2, 2)
        )
        .await
        .status
        .is_client_error());
    for (field, wrong) in [
        ("/previous/resultId", json!(Uuid::new_v4())),
        ("/previous/submissionDigest", json!(digest(b"wrong"))),
        ("/request/work/round", json!(3)),
        ("/request/work/step", json!("different")),
        ("/request/subject/id", json!("other")),
        ("/request/initiator/subject", json!("stranger")),
        ("/request/firstSubmittedAt", json!("2025-01-03T08:18:00Z")),
        ("/expiresAfterSeconds", json!(7200)),
    ] {
        let mut bad = next(2);
        *bad.pointer_mut(field).unwrap() = wrong;
        assert!(
            f.send("requester", &target, None, bad)
                .await
                .status
                .is_client_error(),
            "{field}"
        );
    }
    assert!(f
        .send("other-requester", &target, None, next(2))
        .await
        .status
        .is_client_error());
    let send = |version| f.send("requester", &target, None, next(version));
    let (a, b) = tokio::join!(send(2), send(3));
    let (winner, loser, version) = if a.status.is_success() {
        (a, b, 2)
    } else {
        (b, a, 3)
    };
    let accepted = winner.ok().json();
    assert_eq!(loser.status, StatusCode::CONFLICT);
    assert_eq!(send(version).await.ok().json(), accepted);
    let mut switched = next(version);
    switched["previous"]["resultId"] = json!(Uuid::new_v4());
    assert_eq!(
        f.send("requester", &target, None, switched).await.status,
        StatusCode::CONFLICT
    );
    let foreign = format!("/v1/review-requests/{}/successors", Uuid::new_v4());
    assert_eq!(
        f.send("requester", &foreign, None, next(version))
            .await
            .status,
        StatusCode::CONFLICT
    );
    for changed in [submission(&f, 1, 25), submission(&f, 3, 25)] {
        assert_eq!(
            f.send("requester", "/v1/review-requests", None, changed)
                .await
                .status,
            StatusCode::CONFLICT
        );
    }
    let successor: Uuid =
        serde_json::from_value(accepted["accepted"]["requestId"].clone()).unwrap();
    assert_ne!(successor, id);
    assert_eq!(
        f.get("requester", &format!("{path}/result"))
            .await
            .ok()
            .json(),
        original
    );
    assert_eq!(
        accepted["accepted"]["subject"],
        next(version)["request"]["subject"]
    );
    let one: f64 =
        f.db.query_one(
            "SELECT count(*)::float8 FROM casework_review_requests WHERE lifecycle='reviewing'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(one, 1.0);
    assert_eq!(accepted["previous"]["requestId"], json!(id));
    assert_eq!(accepted["previous"]["resultId"], original["resultId"]);
    assert_eq!(
        accepted["previous"]["submissionDigest"],
        original["submissionDigest"]
    );
}

#[tokio::test]
async fn followup_uses_current_respondent_authority_and_original_deadline() {
    let mut f = setup().await;
    let (id, task) = create(&f).await;
    let staff = format!("/v1/review-tasks/{task}/follow-ups");
    let applicant = format!("/v1/review-requests/{id}/follow-ups");
    let prompt = f
        .send(
            "officer",
            &staff,
            Some(f.revision(task).await),
            json!({"question":"place"}),
        )
        .await
        .ok()
        .json();
    let path = format!(
        "{applicant}/{}/reply",
        prompt["followupId"].as_str().unwrap()
    );
    let reply = json!({"type":"text","text":"Local office"});
    let original = f.project.clone();
    let mut revised = serde_json::to_value(&original).unwrap();
    revised["accessProfiles"]["initiator"]["requiredScopes"] = json!(["casework:new-grant"]);
    f.project = CaseworkProject::from_slice(&serde_json::to_vec(&revised).unwrap()).unwrap();
    f.restart().await;
    assert!(f
        .get("applicant", &applicant)
        .await
        .status
        .is_client_error());
    assert!(f
        .send("applicant", &path, None, reply.clone())
        .await
        .status
        .is_client_error());
    f.project = original;
    f.restart().await;
    assert_eq!(
        f.get("applicant", &applicant).await.ok().json()["items"],
        json!([prompt])
    );
    // No wake has run. The owner checks the elapsed deadline under lock.
    f.db.execute(
        "UPDATE casework_review_requests
       SET created_at=now()-interval '3601 seconds',expires_at=now()-interval '1 second'
       WHERE request_id=$1",
        &[&id],
    )
    .await
    .unwrap();
    assert!(f
        .get("applicant", &applicant)
        .await
        .status
        .is_client_error());
    assert!(f.get("officer", &staff).await.status.is_client_error());
    assert!(f
        .send("applicant", &path, None, reply)
        .await
        .status
        .is_client_error());
    let pending: bool =
        f.db.query_one(
            "SELECT reply IS NULL FROM casework_review_followups WHERE request_id=$1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(pending);
}

#[tokio::test]
async fn declining_an_optional_file_relinquishes_the_draft_before_settlement() {
    let f = setup().await;
    let (id, task) = create(&f).await;
    let staff = format!("/v1/review-tasks/{task}/follow-ups");
    let prompt = f
        .send(
            "officer",
            &staff,
            Some(f.revision(task).await),
            json!({"question":"extra"}),
        )
        .await
        .ok()
        .json();
    let path = format!(
        "/v1/review-requests/{id}/follow-ups/{}",
        prompt["followupId"].as_str().unwrap()
    );
    f.call(
        "applicant",
        "PUT",
        &format!("{path}/file"),
        &[
            ("content-type", "application/pdf".into()),
            ("content-length", REPORT.len().to_string()),
            ("registry-content-digest", digest(REPORT)),
        ],
        Body::from(REPORT.to_vec()),
    )
    .await
    .ok();
    assert_eq!(f.files().await, (1, 0));
    f.send(
        "applicant",
        &format!("{path}/reply"),
        None,
        json!({"type":"decline"}),
    )
    .await
    .ok();
    assert_eq!(f.files().await, (0, 1));
    decide(&f, task).await.ok();
}

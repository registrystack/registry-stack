// SPDX-License-Identifier: Apache-2.0
use super::*;

#[tokio::test]
async fn answering_requires_the_human_owner_operation_and_current_row_boundary() {
    use registry_platform_oidc::ActorKind;
    let authority = Authority::start(false, true).await;
    let (fixture, _, _) = agent_answer_fixture(&authority).await;
    let id = submitted(&fixture, "answer-authority").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    let (_, headers, before) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    for (key, profile, caller, expected_status, expected_code) in [
        (
            "wrong-grant",
            "staff",
            caller_claims("author-canary", ActorKind::Human),
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        ),
        (
            "non-owner",
            "clerk",
            caller_claims("other-applicant", ActorKind::Human),
            StatusCode::NOT_FOUND,
            "resource.not-found",
        ),
        (
            "agent",
            "clerk",
            caller_claims("author-canary", ActorKind::Agent),
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        ),
    ] {
        let refused = request_as(
            &fixture,
            caller,
            "POST",
            &format!("/v1/proposals/{id}/asks/{ask}/answer?accessProfile={profile}"),
            Some(headers["etag"].to_str().unwrap()),
            Some(key),
            json!({"text":"unauthorized"}),
        )
        .await;
        assert_eq!(refused.0, expected_status, "{key}: {}", refused.2);
        assert_eq!(refused.2["code"], expected_code, "{key}");
    }
    let other = submitted(&fixture, "another-ask-owner").await;
    let other_binding = retained_binding(&fixture, other).await;
    accept(&fixture, other, &other_binding).await;
    let (foreign_ask, _) = announce(&authority, &other_binding);
    worker(&fixture, &authority).await.unwrap();
    let foreign = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/asks/{foreign_ask}/answer"),
        Some(headers["etag"].to_str().unwrap()),
        Some("foreign-ask"),
        json!({"text":"unauthorized"}),
    )
    .await;
    assert_eq!(foreign.0, StatusCode::NOT_FOUND, "{}", foreign.2);
    assert_eq!(foreign.2["code"], "resource.not-found");
    let target = Uuid::parse_str(before["input"]["target"].as_str().unwrap()).unwrap();
    let entity = &fixture.registry.entities()["target"];
    fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.\"{}\" SET \"{}\"=$2 WHERE record_id=$1",
                entity.physical_table, entity.fields["jurisdiction"].physical_name
            ),
            &[&target, &"zone-b"],
        )
        .await
        .unwrap();
    let refused = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/asks/{ask}/answer"),
        Some(headers["etag"].to_str().unwrap()),
        Some("outside-boundary"),
        json!({"text":"unauthorized"}),
    )
    .await;
    assert_eq!(refused.0, StatusCode::NOT_FOUND, "{}", refused.2);
    assert_eq!(refused.2["code"], "resource.not-found");
    let count: i64 = fixture.database.admin.query_one("SELECT count(*) FROM registry_internal.registry_proposal_review_ask_answers WHERE proposal_id=$1", &[&id]).await.unwrap().get(0);
    assert_eq!(count, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn answer_conceals_unknown_non_owner_and_out_of_boundary_proposals_identically() {
    use registry_platform_oidc::ActorKind;
    let authority = Authority::start(false, true).await;
    let (fixture, _, _) = agent_answer_fixture(&authority).await;
    let id = submitted(&fixture, "answer-oracle-owner").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    let (_, _, before) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let unknown = Uuid::new_v4();
    let non_owner = fixture
        .client_for(caller_claims("other-applicant", ActorKind::Human))
        .await;
    let owner = fixture.client_for(applicant()).await;
    let client = registry_platform_httputil::reqwest_client();
    let mut concealed_problem = None;
    for (case, base, target_id) in [
        ("unknown", &non_owner.base_url, unknown),
        ("non-owner", &non_owner.base_url, id),
    ] {
        for (probe, content_type, key, etag, body) in [
            (
                "missing-if-match",
                "application/json",
                Some("k1"),
                None,
                r#"{"text":"probe"}"#,
            ),
            (
                "wrong-content-type",
                "text/plain",
                Some("k2"),
                Some("\"dummy\""),
                r#"{"text":"probe"}"#,
            ),
            (
                "missing-key",
                "application/json",
                None,
                Some("\"dummy\""),
                r#"{"text":"probe"}"#,
            ),
            (
                "malformed-json",
                "application/json",
                Some("k3"),
                Some("\"dummy\""),
                "{bad",
            ),
            (
                "well-formed",
                "application/json",
                Some("k4"),
                Some("\"dummy\""),
                r#"{"text":"probe"}"#,
            ),
        ] {
            let mut req = client
                .post(format!(
                    "{base}/v1/proposals/{target_id}/asks/{ask}/answer?accessProfile=clerk"
                ))
                .header("traceparent", TRACE)
                .header("content-type", content_type);
            if let Some(key) = key {
                req = req.header("idempotency-key", key);
            }
            if let Some(etag) = etag {
                req = req.header("if-match", etag);
            }
            let resp = req.body(body).send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{case} / {probe}");
            let body: Value = resp.json().await.unwrap();
            assert_eq!(body["code"], "resource.not-found", "{case} / {probe}");
            match &concealed_problem {
                Some(expected) => assert_eq!(&body, expected, "{case} / {probe}"),
                None => concealed_problem = Some(body),
            }
        }
    }
    let target = Uuid::parse_str(before["input"]["target"].as_str().unwrap()).unwrap();
    let entity = &fixture.registry.entities()["target"];
    fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.\"{}\" SET \"{}\"=$2 WHERE record_id=$1",
                entity.physical_table, entity.fields["jurisdiction"].physical_name
            ),
            &[&target, &"zone-b"],
        )
        .await
        .unwrap();
    for (probe, content_type, key, etag, body) in [
        (
            "missing-if-match",
            "application/json",
            Some("b1"),
            None,
            r#"{"text":"probe"}"#,
        ),
        (
            "wrong-content-type",
            "text/plain",
            Some("b2"),
            Some("\"dummy\""),
            r#"{"text":"probe"}"#,
        ),
        (
            "well-formed",
            "application/json",
            Some("b3"),
            Some("\"dummy\""),
            r#"{"text":"probe"}"#,
        ),
    ] {
        let mut req = client
            .post(format!(
                "{}/v1/proposals/{id}/asks/{ask}/answer?accessProfile=clerk",
                owner.base_url
            ))
            .header("traceparent", TRACE)
            .header("content-type", content_type);
        if let Some(key) = key {
            req = req.header("idempotency-key", key);
        }
        if let Some(etag) = etag {
            req = req.header("if-match", etag);
        }
        let resp = req.body(body).send().await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "out-of-boundary / {probe}"
        );
        let body: Value = resp.json().await.unwrap();
        assert_eq!(
            body["code"], "resource.not-found",
            "out-of-boundary / {probe}"
        );
        assert_eq!(
            Some(&body),
            concealed_problem.as_ref(),
            "out-of-boundary / {probe}"
        );
    }
    drop((non_owner, owner));
    fixture.finish().await;
}

#[tokio::test]
async fn a_stale_task_grant_cannot_answer_even_when_its_profile_lists_answer() {
    struct Stale;
    impl registry_breg::task_grant::TaskGrantStatusChecker for Stale {
        fn check<'a>(
            &'a self,
            _: &'a registry_breg::task_grant::TaskGrantBinding,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<(), registry_breg::task_grant::TaskGrantError>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Err(registry_breg::task_grant::TaskGrantError::Refused) })
        }
    }
    let authority = Authority::start(false, true).await;
    let (fixture, idp, auth) = agent_answer_fixture_with_checker(&authority, Arc::new(Stale)).await;
    let id = submitted(&fixture, "stale-answer-grant").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    let (_, headers, _) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let mut token = agent_token(&idp.issuer(), 4, Some(id));
    token["registry_grant_bounds"] = json!({"type":"breg","permissions":[{"collection":format!("proposal:{id}"),"operations":["get","answer"]}]});
    let caller = auth.authenticate(&idp.mint_token(token)).await.unwrap();
    let refused = request_as(
        &fixture,
        caller,
        "POST",
        &format!("/v1/proposals/{id}/asks/{ask}/answer?accessProfile=task-answerer"),
        Some(headers["etag"].to_str().unwrap()),
        Some("stale-grant"),
        json!({"text":"unauthorized"}),
    )
    .await;
    assert_eq!(refused.0, StatusCode::FORBIDDEN, "{}", refused.2);
    assert_eq!(refused.2["code"], "profile.not-authorized");
    assert_eq!(fixture.database.admin.query_one("SELECT count(*) FROM registry_internal.registry_proposal_review_ask_answers WHERE proposal_id=$1", &[&id]).await.unwrap().get::<_,i64>(0), 0);
    fixture.finish().await;
}

#[tokio::test]
async fn only_an_explicit_display_read_serves_and_audits_intrinsic_answers() {
    let authority = Authority::start(false, true).await;
    let (fixture, id, _) = committed_answer(&authority, "answers-opt-in").await;
    let before = fixture.audit_capture.entries().len();
    let plain = reviewer_get(
        &fixture,
        &format!("/v1/proposals/{id}/review-context?accessProfile=reviewer"),
        "zone-a",
    )
    .await;
    assert_eq!(plain.0, StatusCode::OK);
    let value: Value = serde_json::from_slice(&plain.2).unwrap();
    assert!(
        value["context"].get("asks").is_none(),
        "preflight context must omit answers"
    );
    assert!(fixture.audit_capture.entries()[before..]
        .iter()
        .all(|entry| entry["record"].get("askFieldSetReference").is_none()));
    for query in [
        "include=progress",
        "include=answers&include=answers",
        "include=unknown",
    ] {
        let invalid = reviewer_get(
            &fixture,
            &format!("/v1/proposals/{id}/review-context?accessProfile=reviewer&{query}"),
            "zone-a",
        )
        .await;
        assert_eq!(invalid.0, StatusCode::NOT_FOUND, "{query}");
        let problem: Value = serde_json::from_slice(&invalid.2).unwrap();
        assert_eq!(problem["code"], "resource.not-found");
    }
    let before = fixture.audit_capture.entries().len();
    let shown = reviewer_get(
        &fixture,
        &format!("/v1/proposals/{id}/review-context?accessProfile=reviewer&include=answers"),
        "zone-a",
    )
    .await;
    assert_eq!(shown.0, StatusCode::OK);
    let value: Value = serde_json::from_slice(&shown.2).unwrap();
    assert!(value["context"]["asks"][0]["answer"]["text"].is_string());
    assert!(fixture.audit_capture.entries()[before..]
        .iter()
        .any(|entry| entry["record"]["askFieldSetReference"] == "proposal-review-ask"));
    fixture.finish().await;
}

#[tokio::test]
async fn a_document_ask_can_cite_an_uncited_current_file_when_the_additions_slot_is_full() {
    let authority = Authority::start(false, true).await;
    let mut source = answer_source();
    source["actions"]["correct-name"]["execution"]["proposal"]["additions"]["maximumCount"] =
        json!(1);
    let registry = compile_project(
        &parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap(),
        &[],
        CompileProfile::Authoring,
    )
    .unwrap();
    let bindings = authority.registry.clone();
    let fixture =
        client_http::ClientFixture::start_with_mutations(registry, applicant(), move |m| {
            m.with_review_result_source(bindings)
        })
        .await;
    let id = submitted(&fixture, "full-additions-ask").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let file = add_file(&fixture, id, "already-added", b"current submission file").await;
    let (ask, _) = announce(&authority, &binding);
    authority
        .state
        .asks
        .lock()
        .unwrap()
        .replies
        .get_mut(&ask)
        .unwrap()
        .1["wants"] = json!([{"kind":"document"}]);
    worker(&fixture, &authority).await.unwrap();
    let (_, headers, before) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(
        before["additions"]["other"]["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        before["additions"]["other"]["links"]["add"]["availability"]["reason"],
        "limit-reached"
    );
    let answered = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/asks/{ask}/answer"),
        Some(headers["etag"].to_str().unwrap()),
        Some("cite-existing"),
        json!({"additions":[file]}),
    )
    .await;
    assert_eq!(answered.0, StatusCode::OK, "{}", answered.2);
    assert_eq!(answered.2["asks"][0]["answer"]["additions"], json!([file]));
    assert_eq!(answered.2["effectDigest"], before["effectDigest"]);
    assert_eq!(answered.2["submissionVersion"], before["submissionVersion"]);
    fixture.finish().await;
}

#[tokio::test]
async fn a_clock_skew_delivery_refusal_keeps_its_code_and_raises_the_operator_signal() {
    let authority = Authority::start(false, true).await;
    let (fixture, _, ask) = committed_answer(&authority, "clock-skew-answer").await;
    {
        let mut state = authority.state.asks.lock().unwrap();
        state.answer_status = 422;
        state.answer_code = Some("review.ask-answer-time-invalid".into());
    }
    let logs = CapturedDiagnosticLogs::default();
    worker(&fixture, &authority)
        .with_subscriber(logs.subscriber_with_max_level(tracing::Level::DEBUG))
        .await
        .unwrap();
    let job = delivery(&fixture, ask).await;
    assert_eq!(job["state"], "refused");
    assert_eq!(job["error"], "review.ask-answer-time-invalid");
    assert!(
        logs.text().contains("review.result_lookups.unavailable"),
        "{}",
        logs.text()
    );
    worker(&fixture, &authority).await.unwrap();
    assert_eq!(authority.state.asks.lock().unwrap().deliveries.len(), 1);
    fixture.finish().await;
}

#[tokio::test]
async fn pruning_a_receipt_then_resetting_the_cursor_never_refetches_or_duplicates_its_stored_ask()
{
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "prune-ask-receipt").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (_, event) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    let before = read_applicant(&fixture, &format!("/v1/proposals/{id}")).await;
    assert_eq!(authority.state.asks.lock().unwrap().reads.len(), 1);
    assert_eq!(fixture.database.admin.query_one("SELECT recovery_days FROM registry_internal.registry_proposal_review_ask_feed_events WHERE event_id=$1", &[&event]).await.unwrap().get::<_,i32>(0), 7);
    let fresh = Uuid::new_v4();
    fixture.database.admin.execute("INSERT INTO registry_internal.registry_proposal_review_ask_feed_events(authority,event_id,review_request_id,ask_id,state,recovery_days) SELECT authority,$2,review_request_id,ask_id,state,recovery_days FROM registry_internal.registry_proposal_review_ask_feed_events WHERE event_id=$1", &[&event,&fresh]).await.unwrap();
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_ask_feed_events SET observed_at=transaction_timestamp()-interval '8 days' WHERE event_id=$1",&[&event]).await.unwrap();
    let logs = CapturedDiagnosticLogs::default();
    worker(&fixture, &authority)
        .with_subscriber(logs.subscriber_with_max_level(tracing::Level::DEBUG))
        .await
        .unwrap();
    assert_eq!(fixture.database.admin.query_one("SELECT count(*) FROM registry_internal.registry_proposal_review_ask_feed_events WHERE event_id=$1",&[&event]).await.unwrap().get::<_,i64>(0),0,"the maintenance runner prunes an eight-day receipt under this seven-day authority");
    assert!(
        logs.text().contains("\"ask_feed_events_pruned\":1"),
        "{}",
        logs.text()
    );
    assert_eq!(fixture.database.admin.query_one("SELECT count(*) FROM registry_internal.registry_proposal_review_ask_feed_events WHERE event_id=$1", &[&fresh]).await.unwrap().get::<_,i64>(0), 1, "a fresh receipt remains inside its observation recovery window");
    authority.state.asks.lock().unwrap().gone_once = true;
    worker(&fixture, &authority).await.unwrap();
    worker(&fixture, &authority).await.unwrap();
    let after = read_applicant(&fixture, &format!("/v1/proposals/{id}")).await;
    assert_eq!(after["revision"], before["revision"]);
    assert_eq!(after["asks"], before["asks"]);
    assert_eq!(
        authority.state.asks.lock().unwrap().reads.len(),
        1,
        "a pruned receipt and 410 must not fetch its stored ask again"
    );
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_asks SET last_feed_changed_at_wire=NULL,last_feed_event_id=NULL WHERE proposal_id=$1", &[&id]).await.unwrap();
    authority.state.asks.lock().unwrap().gone_once = true;
    worker(&fixture, &authority).await.unwrap();
    worker(&fixture, &authority).await.unwrap();
    assert_eq!(
        authority.state.asks.lock().unwrap().reads.len(),
        1,
        "a legacy open mirror uses its original askedAt to skip the opening event"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn same_microsecond_and_earlier_clock_ask_transitions_are_not_dropped() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "same-microsecond-ask").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;

    let same_ts = chrono::DateTime::parse_from_rfc3339("2026-11-27T10:00:00.500000Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let ask_same = Uuid::new_v4();
    let open_same = Uuid::new_v4();
    {
        let mut state = authority.state.asks.lock().unwrap();
        state.entries.push(json!({
            "eventId": open_same,
            "requestId": binding.request_id,
            "askId": ask_same,
            "changedAt": same_ts
        }));
        state.replies.insert(
            ask_same,
            (
                StatusCode::OK,
                json!({
                    "askId": ask_same,
                    "requestId": binding.request_id,
                    "subject": binding.subject,
                    "text": "Same-microsecond ask",
                    "wants": [{"kind": "answer"}],
                    "askedAt": same_ts,
                    "state": "open"
                }),
            ),
        );
    }
    worker(&fixture, &authority).await.unwrap();
    let opened = read_applicant(&fixture, &format!("/v1/proposals/{id}")).await;
    assert_eq!(opened["asks"][0]["state"], "open");

    let close_same = Uuid::new_v4();
    {
        let mut state = authority.state.asks.lock().unwrap();
        state.entries.push(json!({
            "eventId": close_same,
            "requestId": binding.request_id,
            "askId": ask_same,
            "changedAt": same_ts
        }));
        state.replies.insert(
            ask_same,
            (
                StatusCode::OK,
                json!({
                    "askId": ask_same,
                    "requestId": binding.request_id,
                    "subject": binding.subject,
                    "text": "Same-microsecond ask",
                    "wants": [{"kind": "answer"}],
                    "askedAt": same_ts,
                    "state": "closed",
                    "closedAt": same_ts
                }),
            ),
        );
    }
    worker(&fixture, &authority).await.unwrap();
    let after_same = read_applicant(&fixture, &format!("/v1/proposals/{id}")).await;
    assert_eq!(
        after_same["asks"][0]["state"], "closed",
        "same-microsecond close event must transition mirrored ask"
    );

    let skew_open_ts = chrono::DateTime::parse_from_rfc3339("2026-11-27T10:01:00.500000Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let skew_close_ts = skew_open_ts - chrono::Duration::milliseconds(50);
    let ask_skew = Uuid::new_v4();
    let open_skew = Uuid::new_v4();
    {
        let mut state = authority.state.asks.lock().unwrap();
        state.entries.push(json!({
            "eventId": open_skew,
            "requestId": binding.request_id,
            "askId": ask_skew,
            "changedAt": skew_open_ts
        }));
        state.replies.insert(
            ask_skew,
            (
                StatusCode::OK,
                json!({
                    "askId": ask_skew,
                    "requestId": binding.request_id,
                    "subject": binding.subject,
                    "text": "Clock-skew ask",
                    "wants": [{"kind": "answer"}],
                    "askedAt": skew_open_ts,
                    "state": "open"
                }),
            ),
        );
    }
    worker(&fixture, &authority).await.unwrap();
    let close_skew = Uuid::new_v4();
    {
        let mut state = authority.state.asks.lock().unwrap();
        state.entries.push(json!({
            "eventId": close_skew,
            "requestId": binding.request_id,
            "askId": ask_skew,
            "changedAt": skew_close_ts
        }));
        state.replies.insert(
            ask_skew,
            (
                StatusCode::OK,
                json!({
                    "askId": ask_skew,
                    "requestId": binding.request_id,
                    "subject": binding.subject,
                    "text": "Clock-skew ask",
                    "wants": [{"kind": "answer"}],
                    "askedAt": skew_open_ts,
                    "state": "closed",
                    "closedAt": skew_open_ts
                }),
            ),
        );
    }
    worker(&fixture, &authority).await.unwrap();
    let after_skew = read_applicant(&fixture, &format!("/v1/proposals/{id}")).await;
    let found = after_skew["asks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == ask_skew.to_string())
        .unwrap();
    assert_eq!(
        found["state"], "closed",
        "earlier-clock close event must transition mirrored ask"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn asks_order_newest_first_across_whole_second_and_fractional_timestamps() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "ask-sort-order").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;

    let whole = chrono::DateTime::parse_from_rfc3339("2026-11-27T10:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let fractional = chrono::DateTime::parse_from_rfc3339("2026-11-27T10:00:00.500000Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let older = Uuid::new_v4();
    let newer = Uuid::new_v4();
    {
        let mut state = authority.state.asks.lock().unwrap();
        for (ask, ts, text) in [
            (older, whole, "Older whole-second"),
            (newer, fractional, "Newer fractional"),
        ] {
            state.entries.push(json!({
                "eventId": Uuid::new_v4(),
                "requestId": binding.request_id,
                "askId": ask,
                "changedAt": ts
            }));
            state.replies.insert(
                ask,
                (
                    StatusCode::OK,
                    json!({
                        "askId": ask,
                        "requestId": binding.request_id,
                        "subject": binding.subject,
                        "text": text,
                        "wants": [{"kind": "answer"}],
                        "askedAt": ts,
                        "state": "open"
                    }),
                ),
            );
        }
    }
    worker(&fixture, &authority).await.unwrap();
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_asks
             SET asked_at_wire = CASE WHEN ask_id = $1 THEN '2026-11-27T10:00:00Z'
                                      ELSE '2026-11-27T10:00:00.500000Z' END
             WHERE proposal_id = $2",
            &[&older, &id],
        )
        .await
        .unwrap();
    let document = read_applicant(&fixture, &format!("/v1/proposals/{id}")).await;
    let ids: Vec<&str> = document["asks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ask| ask["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        vec![newer.to_string(), older.to_string()],
        "asks must be ordered newest-first by timestamp, not RFC 3339 text"
    );
    fixture.finish().await;
}

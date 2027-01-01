// SPDX-License-Identifier: Apache-2.0
use super::*;
#[path = "proposal_review_asks_final.rs"]
mod final_review;

#[tokio::test]
async fn storage_installs_the_ask_mirror_answers_and_feed_checkpoint() {
    let authority = Authority::start(false, true).await;
    let fixture = fixture(&authority).await;
    for table in [
        "registry_proposal_review_asks",
        "registry_proposal_review_ask_answers",
        "registry_proposal_review_ask_feed_events",
        "registry_proposal_review_ask_feed_checkpoints",
        "registry_proposal_review_ask_announcements",
    ] {
        let name = format!("registry_internal.{table}");
        let found: Option<String> = fixture
            .database
            .admin
            .query_one("SELECT to_regclass($1)::text", &[&name])
            .await
            .unwrap()
            .get(0);
        assert!(found.is_some(), "missing ask storage: {table}");
    }
    fixture.finish().await;
}

#[derive(Default)]
pub(super) struct FeedState {
    pause_feed: bool,
    feed_unavailable: bool,
    gone_once: bool,
    pause_answer: bool,
    pause_read: bool,
    answer_status: u16,
    answer_code: Option<String>,
    reads: Vec<Uuid>,
    deliveries: Vec<(String, Value)>,
    entries: Vec<Value>,
    replies: BTreeMap<Uuid, (StatusCode, Value)>,
    feed_cursors: Vec<Option<Uuid>>,
}

pub(super) async fn feed(
    State(state): State<Arc<AuthorityState>>,
    axum::extract::Query(query): axum::extract::Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    assert_eq!(headers["authorization"], format!("Bearer {OUTGOING_TOKEN}"));
    assert!(headers.get("registry-review-profile").is_none());
    assert!(headers.get("registry-casework-profile").is_none());
    assert_eq!(
        query
            .get(registry_review_protocol::ACCESS_PROFILE_QUERY_PARAM)
            .map(String::as_str),
        Some("producer")
    );
    let cursor = query.get("cursor").map(|id| Uuid::parse_str(id).unwrap());
    let pause = std::mem::take(&mut state.asks.lock().unwrap().pause_feed);
    if pause {
        state.gates[0].pause().await;
    }
    let mut asks = state.asks.lock().unwrap();
    asks.feed_cursors.push(cursor);
    if asks.feed_unavailable {
        return response(StatusCode::SERVICE_UNAVAILABLE, json!({}));
    }
    if cursor.is_some() && std::mem::take(&mut asks.gone_once) {
        return (StatusCode::GONE,[("content-type","application/problem+json"),("traceparent",TRACE)],serde_json::to_vec(&json!({"type":"https://review.example.test/problems/cursor.expired","title":"Cursor expired","status":410,"detail":"Refresh the feed","code":"cursor.expired","traceId":"0123456789abcdef0123456789abcdef"})).unwrap()).into_response();
    }
    let start = cursor
        .and_then(|cursor| {
            asks.entries
                .iter()
                .position(|item| item["eventId"] == cursor.to_string())
                .map(|index| index + 1)
        })
        .unwrap_or(0);
    let items = &asks.entries[start..];
    response(StatusCode::OK, json!({"items":items}))
}

pub(super) async fn read(
    State(state): State<Arc<AuthorityState>>,
    AxumPath((_request, ask)): AxumPath<(Uuid, Uuid)>,
    axum::extract::Query(query): axum::extract::Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    assert_eq!(headers["authorization"], format!("Bearer {OUTGOING_TOKEN}"));
    assert!(headers.get("registry-review-profile").is_none());
    assert!(headers.get("registry-casework-profile").is_none());
    assert_eq!(
        query
            .get(registry_review_protocol::ACCESS_PROFILE_QUERY_PARAM)
            .map(String::as_str),
        Some("producer")
    );
    let pause = std::mem::take(&mut state.asks.lock().unwrap().pause_read);
    if pause {
        state.gates[1].pause().await;
    }
    let mut asks = state.asks.lock().unwrap();
    asks.reads.push(ask);
    let (status, body) = asks.replies.get(&ask).unwrap();
    response(*status, body.clone())
}

fn announce(authority: &Authority, binding: &ReviewRequestAccepted) -> (Uuid, Uuid) {
    let ask = Uuid::new_v4();
    let event = Uuid::new_v4();
    let now = chrono::Utc::now();
    let mut state = authority.state.asks.lock().unwrap();
    state
        .entries
        .push(json!({"eventId":event,"requestId":binding.request_id,"askId":ask,"changedAt":now}));
    state.replies.insert(ask,(StatusCode::OK,json!({"askId":ask,"requestId":binding.request_id,"subject":binding.subject,"text":"Synthetic question, never in events","wants":[{"kind":"answer"}],"askedAt":now,"state":"open"})));
    (ask, event)
}

#[tokio::test]
async fn fix_announcement_before_acceptance_is_recovered_after_binding_without_another_event() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "parked-ask").await;
    let binding = retained_binding(&fixture, id).await;
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET state='uncertain',next_attempt_at=transaction_timestamp()+interval '1 hour' WHERE proposal_id=$1",&[&id]).await.unwrap();
    let (ask, _) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    accept(&fixture, id, &binding).await;
    worker(&fixture, &authority).await.unwrap();
    let document = read_applicant(&fixture, &format!("/v1/proposals/{id}")).await;
    assert_eq!(document["asks"][0]["id"], ask.to_string());
    assert_eq!(document["status"], "awaiting-party");
    fixture.finish().await;
}

#[tokio::test]
async fn parked_announcements_expire_without_retaining_question_text_or_extending_the_deadline() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "parked-expiry").await;
    let binding = retained_binding(&fixture, id).await;
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET state='uncertain',next_attempt_at=transaction_timestamp()+interval '1 hour' WHERE proposal_id=$1",&[&id]).await.unwrap();
    let (_, event) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    let row=fixture.database.admin.query_one("SELECT announcement,expires_at<=(SELECT recovery_deadline FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1) FROM registry_internal.registry_proposal_review_ask_announcements",&[&id]).await.unwrap();
    let announcement: Value = row.get(0);
    assert_eq!(announcement.as_object().unwrap().len(), 4);
    assert!(!announcement.to_string().contains("Synthetic question"));
    assert!(row.get::<_, bool>(1));
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_ask_announcements SET expires_at=transaction_timestamp()-interval '1 second'",&[]).await.unwrap();
    authority.state.asks.lock().unwrap().feed_unavailable = true;
    assert!(worker(&fixture, &authority).await.is_err());
    assert_eq!(
        fixture
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_proposal_review_ask_announcements",
                &[]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    let row=fixture.database.admin.query_one("SELECT state,error_code FROM registry_internal.registry_proposal_review_ask_feed_events WHERE event_id=$1",&[&event]).await.unwrap();
    assert_eq!(row.get::<_, String>(0), "unknown");
    assert_eq!(row.get::<_, String>(1), "ask-request-unknown");
    authority.state.asks.lock().unwrap().feed_unavailable = false;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    accept(&fixture, id, &binding).await;
    worker(&fixture, &authority).await.unwrap();
    assert!(read_raw(&fixture, &format!("/v1/proposals/{id}"))
        .await
        .get("asks")
        .is_none());
    fixture.finish().await;
}

#[tokio::test]
async fn fix_ask_read_credentials_back_off_without_committing_the_page() {
    for code in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
        let authority = Authority::start(false, true).await;
        let fixture = answer_fixture(&authority).await;
        let id = submitted(&fixture, "ask-auth-outage").await;
        let binding = retained_binding(&fixture, id).await;
        accept(&fixture, id, &binding).await;
        let (ask, _) = announce(&authority, &binding);
        let good = authority.state.asks.lock().unwrap().replies[&ask].clone();
        authority
            .state
            .asks
            .lock()
            .unwrap()
            .replies
            .insert(ask, (code, json!({})));
        assert!(
            worker(&fixture, &authority).await.is_err(),
            "credential failure is recoverable"
        );
        assert_eq!(fixture.database.admin.query_one("SELECT count(*) FROM registry_internal.registry_proposal_review_ask_feed_events",&[]).await.unwrap().get::<_,i64>(0),0);
        let calls = authority.state.asks.lock().unwrap().feed_cursors.len();
        let _ = worker(&fixture, &authority).await;
        assert_eq!(
            authority.state.asks.lock().unwrap().feed_cursors.len(),
            calls,
            "backoff suppresses immediate retry"
        );
        authority
            .state
            .asks
            .lock()
            .unwrap()
            .replies
            .insert(ask, good);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        worker(&fixture, &authority).await.unwrap();
        assert_eq!(
            read_applicant(&fixture, &format!("/v1/proposals/{id}")).await["asks"][0]["id"],
            ask.to_string()
        );
        fixture.finish().await;
    }
}

#[tokio::test]
async fn fix_mirror_caps_distinct_asks_and_counts_excess_announcements() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "ask-cap").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    for _ in 0..51 {
        announce(&authority, &binding);
    }
    worker(&fixture, &authority).await.unwrap();
    assert_eq!(
        read_applicant(&fixture, &format!("/v1/proposals/{id}")).await["asks"]
            .as_array()
            .unwrap()
            .len(),
        50
    );
    assert_eq!(fixture.database.admin.query_one("SELECT count(*) FROM registry_internal.registry_proposal_review_ask_feed_events WHERE error_code='ask-limit-reached'",&[]).await.unwrap().get::<_,i64>(0),1);
    fixture.finish().await;
}

#[tokio::test]
async fn fix_duplicate_accepted_request_ids_do_not_stall_the_feed() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let first = submitted(&fixture, "duplicate-request-a").await;
    let second = submitted(&fixture, "duplicate-request-b").await;
    let binding = retained_binding(&fixture, first).await;
    accept(&fixture, first, &binding).await;
    accept(&fixture, second, &binding).await;
    announce(&authority, &binding);
    assert!(
        worker(&fixture, &authority).await.is_ok(),
        "ambiguous binding must not stall other announcements"
    );
    assert_eq!(fixture.database.admin.query_one("SELECT count(*) FROM registry_internal.registry_proposal_review_ask_feed_events WHERE error_code='ask-request-ambiguous'",&[]).await.unwrap().get::<_,i64>(0),1);
    fixture.finish().await;
}

#[tokio::test]
async fn fix_terminal_ask_feed_changes_the_etag_once_without_reopening() {
    for terminal in ["closed", "expired"] {
        let authority = Authority::start(false, true).await;
        let fixture = answer_fixture(&authority).await;
        let id = submitted(&fixture, "ask-terminal").await;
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
        {
            let mut feed = authority.state.asks.lock().unwrap();
            let reply = &mut feed.replies.get_mut(&ask).unwrap().1;
            reply["state"] = json!(terminal);
            reply["closedAt"] = json!(chrono::Utc::now() + chrono::Duration::hours(2));
            if terminal == "expired" {
                reply["dueAt"] = json!(chrono::Utc::now() + chrono::Duration::hours(1));
            }
            feed.entries.push(json!({"eventId":Uuid::new_v4(),"requestId":binding.request_id,"askId":ask,"changedAt":chrono::Utc::now()}));
        }
        worker(&fixture, &authority).await.unwrap();
        let (_, after_headers, after) = request(
            &fixture,
            "GET",
            &format!("/v1/proposals/{id}"),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_ne!(headers["etag"], after_headers["etag"]);
        assert_eq!(
            after["revision"].as_u64().unwrap(),
            before["revision"].as_u64().unwrap() + 1
        );
        assert_eq!(after["asks"][0]["state"], terminal);
        {
            let mut feed = authority.state.asks.lock().unwrap();
            let reply = &mut feed.replies.get_mut(&ask).unwrap().1;
            reply["state"] = json!("open");
            reply.as_object_mut().unwrap().remove("closedAt");
            feed.entries.push(json!({"eventId":Uuid::new_v4(),"requestId":binding.request_id,"askId":ask,"changedAt":chrono::Utc::now()}));
        }
        worker(&fixture, &authority).await.unwrap();
        let replay = read_applicant(&fixture, &format!("/v1/proposals/{id}")).await;
        assert_eq!(replay["revision"], after["revision"]);
        assert_eq!(replay["asks"][0]["state"], terminal);
        fixture.finish().await;
    }
}

fn terminal_ask_reply(
    ask: Uuid,
    binding: &ReviewRequestAccepted,
    terminal: &str,
    asked_at: chrono::DateTime<chrono::Utc>,
) -> Value {
    let mut reply = json!({
        "askId": ask,
        "requestId": binding.request_id,
        "subject": binding.subject,
        "text": "Terminal before first poll",
        "wants": [{"kind": "answer"}],
        "askedAt": asked_at,
        "state": terminal,
    });
    match terminal {
        "closed" => {
            reply["closedAt"] = json!(asked_at + chrono::Duration::minutes(5));
        }
        "expired" => {
            reply["dueAt"] = json!(asked_at + chrono::Duration::minutes(2));
            reply["closedAt"] = json!(asked_at + chrono::Duration::minutes(5));
        }
        "answered" => {
            reply["answeredAt"] = json!(asked_at + chrono::Duration::minutes(5));
        }
        other => panic!("unexpected terminal ask state: {other}"),
    }
    reply
}

#[tokio::test]
async fn first_mirrored_terminal_ask_advances_proposal_revision_and_etag_once_without_asked_event()
{
    for terminal in ["closed", "expired", "answered"] {
        let authority = Authority::start(false, true).await;
        let fixture = answer_fixture(&authority).await;
        let id = submitted(&fixture, &format!("first-terminal-{terminal}")).await;
        let binding = retained_binding(&fixture, id).await;
        accept(&fixture, id, &binding).await;
        *authority.state.accepted.lock().unwrap() = Some(binding.clone());

        let (_, before_headers, before) = request(
            &fixture,
            "GET",
            &format!("/v1/proposals/{id}"),
            None,
            None,
            Value::Null,
        )
        .await;
        assert!(before.get("asks").is_none(), "{terminal}");

        let asked_at = chrono::Utc::now() - chrono::Duration::minutes(10);
        let ask = Uuid::new_v4();
        let first_event = Uuid::new_v4();
        {
            let mut feed = authority.state.asks.lock().unwrap();
            feed.entries.push(json!({
                "eventId": first_event,
                "requestId": binding.request_id,
                "askId": ask,
                "changedAt": asked_at + chrono::Duration::minutes(5),
            }));
            feed.replies.insert(
                ask,
                (
                    StatusCode::OK,
                    terminal_ask_reply(ask, &binding, terminal, asked_at),
                ),
            );
        }

        assert!(worker(&fixture, &authority).await.unwrap());
        let (_, after_headers, after) = request(
            &fixture,
            "GET",
            &format!("/v1/proposals/{id}"),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(after["asks"].as_array().unwrap().len(), 1, "{terminal}");
        assert_eq!(after["asks"][0]["id"], ask.to_string(), "{terminal}");
        assert_eq!(after["asks"][0]["state"], terminal, "{terminal}");
        assert_eq!(
            after["revision"].as_u64().unwrap(),
            before["revision"].as_u64().unwrap() + 1,
            "{terminal}: first-mirrored terminal ask must advance Proposal revision once"
        );
        assert_ne!(
            before_headers["etag"], after_headers["etag"],
            "{terminal}: first-mirrored terminal ask must advance strong ETag"
        );
        assert_eq!(after["submissionVersion"], before["submissionVersion"]);
        assert_eq!(after["effectDigest"], before["effectDigest"]);
        assert_eq!(after["state"], "submitted");
        let asked_events: i64 = fixture
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_outbox WHERE event_type='proposal.asked'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            asked_events, 0,
            "{terminal}: terminal import must not emit proposal.asked"
        );

        // Exact replay after receipt pruning and 410 cursor reset must not
        // refetch or advance the revision or ETag again.
        assert_eq!(authority.state.asks.lock().unwrap().reads.len(), 1);
        fixture
            .database
            .admin
            .execute(
                "DELETE FROM registry_internal.registry_proposal_review_ask_feed_events WHERE event_id=$1",
                &[&first_event],
            )
            .await
            .unwrap();
        authority.state.asks.lock().unwrap().gone_once = true;
        worker(&fixture, &authority).await.unwrap();
        worker(&fixture, &authority).await.unwrap();
        let (_, replay_headers, replay) = request(
            &fixture,
            "GET",
            &format!("/v1/proposals/{id}"),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(replay["revision"], after["revision"], "{terminal}");
        assert_eq!(replay_headers["etag"], after_headers["etag"], "{terminal}");
        assert_eq!(replay["asks"], after["asks"], "{terminal}");
        assert_eq!(authority.state.asks.lock().unwrap().reads.len(), 1);

        // A later duplicate or reopen observation for the same terminal ask
        // retains the mirrored terminal state without advancing revision.
        {
            let mut feed = authority.state.asks.lock().unwrap();
            let reply = &mut feed.replies.get_mut(&ask).unwrap().1;
            reply["state"] = json!("open");
            reply.as_object_mut().unwrap().remove("closedAt");
            reply.as_object_mut().unwrap().remove("answeredAt");
            feed.entries.push(json!({
                "eventId": Uuid::new_v4(),
                "requestId": binding.request_id,
                "askId": ask,
                "changedAt": chrono::Utc::now(),
            }));
        }
        worker(&fixture, &authority).await.unwrap();
        let (_, dup_headers, dup) = request(
            &fixture,
            "GET",
            &format!("/v1/proposals/{id}"),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(dup["revision"], after["revision"], "{terminal}");
        assert_eq!(dup_headers["etag"], after_headers["etag"], "{terminal}");
        assert_eq!(dup["asks"][0]["state"], terminal, "{terminal}");

        // Multiple feed entries for one newly-seen terminal ask in the same
        // page (e.g. open + close before first poll) advance revision once.
        let batch_ask = Uuid::new_v4();
        let batch_asked_at = chrono::Utc::now() - chrono::Duration::minutes(8);
        {
            let mut feed = authority.state.asks.lock().unwrap();
            feed.entries.push(json!({
                "eventId": Uuid::new_v4(),
                "requestId": binding.request_id,
                "askId": batch_ask,
                "changedAt": batch_asked_at,
            }));
            feed.entries.push(json!({
                "eventId": Uuid::new_v4(),
                "requestId": binding.request_id,
                "askId": batch_ask,
                "changedAt": batch_asked_at + chrono::Duration::minutes(5),
            }));
            feed.replies.insert(
                batch_ask,
                (
                    StatusCode::OK,
                    terminal_ask_reply(batch_ask, &binding, terminal, batch_asked_at),
                ),
            );
        }
        worker(&fixture, &authority).await.unwrap();
        let (_, batch_headers, batch) = request(
            &fixture,
            "GET",
            &format!("/v1/proposals/{id}"),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(batch["asks"].as_array().unwrap().len(), 2, "{terminal}");
        assert_eq!(
            batch["revision"].as_u64().unwrap(),
            after["revision"].as_u64().unwrap() + 1,
            "{terminal}: same-page duplicate entries for one terminal ask advance revision once"
        );
        assert_ne!(batch_headers["etag"], after_headers["etag"], "{terminal}");

        // Unrelated unknown review request does not touch this Proposal.
        let unrelated_ask = Uuid::new_v4();
        {
            let mut feed = authority.state.asks.lock().unwrap();
            feed.entries.push(json!({
                "eventId": Uuid::new_v4(),
                "requestId": Uuid::new_v4(),
                "askId": unrelated_ask,
                "changedAt": chrono::Utc::now(),
            }));
        }
        worker(&fixture, &authority).await.unwrap();
        let (_, unrelated_headers, unrelated) = request(
            &fixture,
            "GET",
            &format!("/v1/proposals/{id}"),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(unrelated["revision"], batch["revision"], "{terminal}");
        assert_eq!(
            unrelated_headers["etag"], batch_headers["etag"],
            "{terminal}"
        );

        // A terminal ask for a hidden prior submission version (after Revise)
        // must not advance the current Proposal revision or ETag.
        let revised = request(
            &fixture,
            "POST",
            &format!("/v1/proposals/{id}/revise"),
            Some(batch_headers["etag"].to_str().unwrap()),
            Some(&format!("revise-terminal-{terminal}")),
            json!({"input": batch["input"]}),
        )
        .await;
        assert_eq!(revised.0, StatusCode::OK, "{}", revised.2);
        let (_, revised_headers, revised_doc) = request(
            &fixture,
            "GET",
            &format!("/v1/proposals/{id}"),
            None,
            None,
            Value::Null,
        )
        .await;
        let hidden_ask = Uuid::new_v4();
        let hidden_asked_at = chrono::Utc::now() - chrono::Duration::minutes(6);
        {
            let mut feed = authority.state.asks.lock().unwrap();
            feed.entries.push(json!({
                "eventId": Uuid::new_v4(),
                "requestId": binding.request_id,
                "askId": hidden_ask,
                "changedAt": hidden_asked_at + chrono::Duration::minutes(5),
            }));
            feed.replies.insert(
                hidden_ask,
                (
                    StatusCode::OK,
                    terminal_ask_reply(hidden_ask, &binding, terminal, hidden_asked_at),
                ),
            );
        }
        worker(&fixture, &authority).await.unwrap();
        let (_, after_hidden_headers, after_hidden) = request(
            &fixture,
            "GET",
            &format!("/v1/proposals/{id}"),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(
            after_hidden["revision"], revised_doc["revision"],
            "{terminal}: hidden prior-version ask must not advance revision"
        );
        assert_eq!(
            after_hidden_headers["etag"], revised_headers["etag"],
            "{terminal}: hidden prior-version ask must not advance ETag"
        );
        assert!(after_hidden.get("asks").is_none(), "{terminal}");

        let final_asked_events: i64 = fixture
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_outbox WHERE event_type='proposal.asked'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(final_asked_events, 0, "{terminal}");
        fixture.finish().await;
    }
}

#[tokio::test]
async fn fix_erased_submission_does_not_retain_late_question_text() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "late-erased-ask").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_submissions SET snapshot=NULL,erased_at=transaction_timestamp() WHERE proposal_id=$1",&[&id]).await.unwrap();
    announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    assert_eq!(fixture.database.admin.query_one("SELECT count(*) FROM registry_internal.registry_proposal_review_asks WHERE proposal_id=$1",&[&id]).await.unwrap().get::<_,i64>(0),0);
    fixture.finish().await;
}

async fn worker(
    fixture: &client_http::ClientFixture,
    authority: &Authority,
) -> Result<bool, MutationError> {
    run_review_authority_once_for_test(&fixture.pool, &authority.registry, &fixture.mutations).await
}

#[tokio::test]
async fn ask_feed_allows_record_reads_while_fetching_a_page() {
    let authority = Authority::start(false, true).await;
    let fixture = single_connection_fixture(&authority).await;
    authority.state.asks.lock().unwrap().pause_feed = true;
    let worker = run_worker(&fixture, &authority);
    read_during_call(&fixture, &authority.state.gates[0]).await;
    assert!(!worker.await.unwrap().unwrap());
    fixture.finish().await;
}

#[tokio::test]
async fn ask_feed_releases_the_connection_for_each_question() {
    let authority = Authority::start(false, true).await;
    let fixture = single_connection_fixture(&authority).await;
    let id = submitted(&fixture, "ask-page").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (first, _) = announce(&authority, &binding);
    let (second, last) = announce(&authority, &binding);
    authority.state.asks.lock().unwrap().pause_read = true;
    let worker = run_worker(&fixture, &authority);
    let gate = &authority.state.gates[1];
    gate.reached().await;
    read_raw(&fixture, "/v1/records/targets?accessProfile=clerk").await;
    // Each question gets a fresh binding check before its remote read.
    let held = fixture.pool.get_for_test().await.unwrap();
    authority.state.asks.lock().unwrap().pause_read = true;
    gate.release.notify_one();
    tokio::time::timeout(Duration::from_secs(30), async {
        while fixture.pool.status().waiting == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the second binding check needs a connection");
    drop(held);
    read_during_call(&fixture, gate).await;
    assert!(worker.await.unwrap().unwrap());
    assert_eq!(authority.state.asks.lock().unwrap().reads, [first, second]);
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT cursor FROM registry_internal.registry_proposal_review_ask_feed_checkpoints
         WHERE authority=$1",
            &[&AUTHORITY],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, Uuid>(0), last);
    fixture.finish().await;
}

#[tokio::test]
async fn ask_feed_observes_an_acceptance_committed_during_the_previous_question() {
    let authority = Authority::start(false, true).await;
    let fixture = single_connection_fixture(&authority).await;
    let first = submitted(&fixture, "first").await;
    let binding = retained_binding(&fixture, first).await;
    accept(&fixture, first, &binding).await;
    let (a, _) = announce(&authority, &binding);
    let second = submitted(&fixture, "second").await;
    let binding = retained_binding(&fixture, second).await;
    let (b, last) = announce(&authority, &binding);
    let admin = &fixture.database.admin;
    admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
            SET state='uncertain', next_attempt_at=clock_timestamp()+interval '1 hour'
          WHERE proposal_id=$1",
            &[&second],
        )
        .await
        .unwrap();
    {
        let mut asks = authority.state.asks.lock().unwrap();
        asks.pause_feed = true;
        asks.pause_read = true;
    }
    let task = run_worker(&fixture, &authority);
    authority.state.gates[0].reached().await;
    admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
            SET recovery_deadline=clock_timestamp()+interval '1 second' WHERE proposal_id=$1",
            &[&second],
        )
        .await
        .unwrap();
    authority.state.gates[0].release.notify_one();
    authority.state.gates[1].reached().await;
    accept(&fixture, second, &binding).await;
    // The binding arrived while the first question was in flight. By the
    // time that read ends it is too late to park the second announcement.
    admin
        .execute(
            "SELECT pg_sleep(extract(epoch FROM recovery_deadline-clock_timestamp())::float8)
           FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1",
            &[&second],
        )
        .await
        .unwrap();
    authority.state.gates[1].release.notify_one();
    assert!(task.await.unwrap().unwrap());
    assert_eq!(authority.state.asks.lock().unwrap().reads, [a, b]);
    let row = admin
        .query_one(
            "SELECT cursor, (SELECT count(*) FROM registry_internal.registry_proposal_review_asks
                          WHERE proposal_id=$1 AND ask_id=$2 AND state='open')
           FROM registry_internal.registry_proposal_review_ask_feed_checkpoints WHERE authority=$3",
            &[&second, &b, &AUTHORITY],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, Uuid>(0), last);
    assert_eq!(row.get::<_, i64>(1), 1);
    fixture.finish().await;
}

#[tokio::test]
async fn ask_feed_mirrors_two_questions_once_and_bumps_two_revisions_without_changing_the_submission(
) {
    let authority = Authority::start(false, true).await;
    let fixture = fixture(&authority).await;
    let id = submitted(&fixture, "ask-feed").await;
    let before = read_raw(&fixture, &format!("/v1/proposals/{id}")).await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (_, first) = announce(&authority, &binding);
    let (_, last) = announce(&authority, &binding);
    assert!(worker(&fixture, &authority).await.unwrap());
    let rows = fixture.database.admin.query("SELECT text,state FROM registry_internal.registry_proposal_review_asks WHERE proposal_id=$1",&[&id]).await.unwrap();
    assert_eq!(rows.len(), 2, "the worker must mirror both asks");
    let after = read_raw(&fixture, &format!("/v1/proposals/{id}")).await;
    assert_eq!(
        after["revision"].as_u64().unwrap(),
        before["revision"].as_u64().unwrap() + 2
    );
    assert_eq!(after["submissionVersion"], before["submissionVersion"]);
    assert_eq!(after["effectDigest"], before["effectDigest"]);
    assert_eq!(after["state"], "submitted");
    let events = fixture.database.admin.query("SELECT event_id,payload FROM registry_internal.registry_outbox WHERE event_type='proposal.asked'",&[]).await.unwrap();
    assert_eq!(events.len(), 2);
    assert_ne!(events[0].get::<_, Uuid>(0), events[1].get::<_, Uuid>(0));
    assert!(!format!("{events:?}").contains("Synthetic question"));
    worker(&fixture, &authority).await.unwrap();
    let cursor: Uuid = fixture
        .database
        .admin
        .query_one(
            "SELECT cursor FROM registry_internal.registry_proposal_review_ask_feed_checkpoints",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_ne!(first, last);
    assert_eq!(cursor, last);
    assert_eq!(
        read_raw(&fixture, &format!("/v1/proposals/{id}")).await["revision"],
        after["revision"]
    );
    fixture.finish().await;
}

#[tokio::test]
async fn ask_feed_skips_unknown_and_bad_bindings_but_transient_reads_leave_the_page_uncommitted() {
    let authority = Authority::start(false, true).await;
    let fixture = fixture(&authority).await;
    let id = submitted(&fixture, "ask-feed-failures").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let mut unknown = binding.clone();
    unknown.request_id = Uuid::new_v4();
    announce(&authority, &unknown);
    let (bad, _) = announce(&authority, &binding);
    authority
        .state
        .asks
        .lock()
        .unwrap()
        .replies
        .get_mut(&bad)
        .unwrap()
        .1["subject"]["id"] = json!("other-proposal");
    let (retry, last) = announce(&authority, &binding);
    let good = authority.state.asks.lock().unwrap().replies[&retry].clone();
    authority
        .state
        .asks
        .lock()
        .unwrap()
        .replies
        .insert(retry, (StatusCode::TOO_MANY_REQUESTS, json!({})));
    assert!(
        worker(&fixture, &authority).await.is_err(),
        "429 must stop this page"
    );
    let counts=fixture.database.admin.query_one("SELECT (SELECT count(*) FROM registry_internal.registry_proposal_review_ask_feed_events),(SELECT count(*) FROM registry_internal.registry_proposal_review_ask_feed_checkpoints)",&[]).await.unwrap();
    assert_eq!(counts.get::<_, i64>(0), 0);
    assert_eq!(counts.get::<_, i64>(1), 0);
    authority
        .state
        .asks
        .lock()
        .unwrap()
        .replies
        .insert(retry, good);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    worker(&fixture, &authority).await.unwrap();
    let states:Vec<String>=fixture.database.admin.query("SELECT state FROM registry_internal.registry_proposal_review_ask_feed_events ORDER BY state",&[]).await.unwrap().iter().map(|r|r.get(0)).collect();
    assert_eq!(states, vec!["mirrored", "refused", "unknown"]);
    assert_eq!(fixture.database.admin.query_one("SELECT cursor FROM registry_internal.registry_proposal_review_ask_feed_checkpoints",&[]).await.unwrap().get::<_,Uuid>(0),last);
    fixture.finish().await;
}

#[tokio::test]
async fn matching_an_action_input_does_not_make_a_caller_the_proposal_subject() {
    use registry_platform_oidc::ActorKind;

    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "plain-input-no-subject-authority").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    let path = format!("/v1/proposals/{id}");
    let (status, headers, owner) = request(&fixture, "GET", &path, None, None, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(owner["input"]["value"], "After");
    assert_eq!(owner["turn"], "party");
    assert_eq!(owner["asks"][0]["id"], ask.to_string());

    // Both people match the same compiled profile and row boundary. The
    // caller's principal matches the ordinary Action value rather than the
    // Proposal's independent ownership binding.
    let other = || caller_claims("After", ActorKind::Human);
    let (status, _, concealed) =
        request_as(&fixture, other(), "GET", &path, None, None, Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_no_asks(&concealed, "the non-owner");
    let (status, _, page) = request_as(
        &fixture,
        other(),
        "GET",
        "/v1/proposals?turn=party",
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"], json!([]));
    let (status, _, _) = request_as(
        &fixture,
        other(),
        "POST",
        &format!("{path}/asks/{ask}/answer"),
        Some(headers["etag"].to_str().unwrap()),
        Some("non-owner-answer"),
        json!({"text":"Must not reach the reviewer"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, after, _) = request(&fixture, "GET", &path, None, None, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after["etag"], headers["etag"]);
    fixture.finish().await;
}

#[tokio::test]
async fn ask_feed_skips_a_form_want_missing_its_form_and_mirrors_an_additive_answer_want() {
    let authority = Authority::start(false, true).await;
    let fixture = fixture(&authority).await;
    let id = submitted(&fixture, "ask-feed-want-contract").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (missing_form, refused_event) = announce(&authority, &binding);
    let (additive_answer, last) = announce(&authority, &binding);
    {
        let mut asks = authority.state.asks.lock().unwrap();
        asks.replies.get_mut(&missing_form).unwrap().1["wants"] = json!([{"kind":"form"}]);
        asks.replies.get_mut(&additive_answer).unwrap().1["wants"] =
            json!([{"kind":"answer","futureWantMember":"extra-details"}]);
    }

    assert!(worker(&fixture, &authority).await.unwrap());
    let receipt = fixture.database.admin.query_one("SELECT state,error_code FROM registry_internal.registry_proposal_review_ask_feed_events WHERE event_id=$1", &[&refused_event]).await.unwrap();
    assert_eq!(receipt.get::<_, String>(0), "refused");
    assert_eq!(receipt.get::<_, String>(1), "ask-protocol-refused");
    let mirrored = fixture
        .database
        .admin
        .query_one(
            "SELECT ask_id,wants FROM registry_internal.registry_proposal_review_asks WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap();
    assert_eq!(mirrored.get::<_, Uuid>(0), additive_answer);
    assert_eq!(mirrored.get::<_, Value>(1), json!([{"kind":"answer"}]));
    let checkpoint = fixture
        .database
        .admin
        .query_one(
            "SELECT cursor FROM registry_internal.registry_proposal_review_ask_feed_checkpoints",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(checkpoint.get::<_, Uuid>(0), last);
    fixture.finish().await;
}

#[tokio::test]
async fn ask_feed_turn_uses_the_shared_awaiting_party_rule_and_lists_only_live_unanswered_asks() {
    let authority = Authority::start(false, true).await;
    let fixture = fixture(&authority).await;
    let id = submitted(&fixture, "ask-turn").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    let value = read_raw(&fixture, &format!("/v1/proposals/{id}")).await;
    assert_eq!(value["status"], "awaiting-party");
    assert_eq!(value["turn"], "party");
    let page = read_raw(&fixture, "/v1/proposals?turn=party").await;
    assert!(page["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == id.to_string()));
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_asks SET state='answered',answered_at=transaction_timestamp() WHERE ask_id=$1",&[&ask]).await.unwrap();
    let value = read_raw(&fixture, &format!("/v1/proposals/{id}")).await;
    assert_eq!(value["status"], "in-review");
    assert_eq!(value["turn"], "official");
    assert!(
        read_raw(&fixture, "/v1/proposals?turn=party").await["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    fixture.finish().await;
}

async fn answer_fixture(authority: &Authority) -> client_http::ClientFixture {
    answer_fixture_with_verification(
        authority,
        registry_breg::attachment_verification::AttachmentVerification::Disabled,
    )
    .await
}

async fn answer_fixture_with_verification(
    authority: &Authority,
    verification: registry_breg::attachment_verification::AttachmentVerification,
) -> client_http::ClientFixture {
    answer_fixture_from_source(authority, verification, answer_source()).await
}

async fn answer_fixture_from_source(
    authority: &Authority,
    verification: registry_breg::attachment_verification::AttachmentVerification,
    source: Value,
) -> client_http::ClientFixture {
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let bindings = authority.registry.clone();
    client_http::ClientFixture::start_with_mutations(registry, claims(), move |service| {
        service
            .with_review_result_source(bindings)
            .with_attachment_verification(verification)
    })
    .await
}

fn answer_source() -> Value {
    let mut source = registry_source(json!(policy()));
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("answer"));
    source["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"] =
        json!({"id":"ask-context","fields":{"value":{"type":"input","input":"value"}}});
    source["actions"]["correct-name"]["execution"]["proposal"]["additions"] = json!({"id":"other","maximumBytes":1024,"maximumCount":8,"contentTypes":["text/plain"],"classification":"internal"});
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["operations"].as_array_mut().unwrap().extend([
        json!("get-review-context"),
        json!("add"),
        json!("revise"),
        json!("rebase"),
    ]);
    grant["readableContextFields"] = json!(["value"]);
    grant["readableAttachments"] = json!(["other"]);
    grant["writableAttachments"] = json!(["other"]);
    let mut reviewer = source["accessProfiles"]["clerk"].clone();
    reviewer["default"] = json!(false);
    reviewer["requiredScopes"] = json!(["proposal:review"]);
    let grant = &mut reviewer["permissions"]["proposals"][0];
    grant["operations"] = json!(["get-review-context"]);
    grant.as_object_mut().unwrap().remove("party");
    grant["readableAttachments"] = json!([]);
    grant["writableAttachments"] = json!([]);
    source["accessProfiles"]["reviewer"] = reviewer;
    let mut writer = source["accessProfiles"]["clerk"].clone();
    writer["default"] = json!(false);
    writer["permissions"]["proposals"][0]["operations"] =
        json!(["list", "answer", "get-review-status"]);
    writer["permissions"]["proposals"][0]["readableContextFields"] = json!([]);
    writer["permissions"]["proposals"][0]["readableAttachments"] = json!([]);
    writer["permissions"]["proposals"][0]["writableAttachments"] = json!([]);
    source["accessProfiles"]["writer"] = writer;
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableInputs"] =
        json!(["target", "value"]);
    source
}

async fn request(
    fixture: &client_http::ClientFixture,
    method: &str,
    path: &str,
    etag: Option<&str>,
    key: Option<&str>,
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    request_as(fixture, applicant(), method, path, etag, key, body).await
}

/// A read by the applicant, who may answer and so receives its asks.
async fn read_applicant(fixture: &client_http::ClientFixture, path: &str) -> Value {
    let (status, _, value) = request(fixture, "GET", path, None, None, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{path}: {value}");
    value
}

/// The applicant as bearer admission reports a person: the same principal as
/// `claims()`, verified as human, so it may answer and read its asks.
fn applicant() -> VerifiedRequestClaims {
    caller_claims("author-canary", registry_platform_oidc::ActorKind::Human)
}

async fn request_as(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    method: &str,
    path: &str,
    etag: Option<&str>,
    key: Option<&str>,
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    let (status, headers, bytes) =
        request_bytes_as(fixture, caller, method, path, etag, key, body).await;
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, headers, value)
}

async fn request_bytes_as(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    method: &str,
    path: &str,
    etag: Option<&str>,
    key: Option<&str>,
    body: Value,
) -> (StatusCode, HeaderMap, axum::body::Bytes) {
    use tower::ServiceExt;
    let mut req = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(etag) = etag {
        req = req.header("if-match", etag);
    }
    if let Some(key) = key {
        req = req.header("idempotency-key", key);
    }
    let response = registry_breg::api::router(fixture.service())
        .layer(axum::Extension(caller))
        .oneshot(
            req.body(if method == "GET" {
                axum::body::Body::empty()
            } else {
                axum::body::Body::from(serde_json::to_vec(&body).unwrap())
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, headers, bytes)
}

#[tokio::test]
async fn applicant_message_replays_its_exact_receipt_after_answering_an_ask() {
    let authority = Authority::start(false, true).await;
    let mut source = answer_source();
    source["actions"]["correct-name"]["execution"]["proposal"]["messages"] = json!({});
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("message"));
    let fixture = answer_fixture_from_source(
        &authority,
        registry_breg::attachment_verification::AttachmentVerification::Disabled,
        source,
    )
    .await;
    let id = submitted(&fixture, "message-with-open-ask").await;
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
    let path = format!("/v1/proposals/{id}/messages");
    let etag = headers["etag"].to_str().unwrap();
    let body = json!({"text":"Thanks for the question."});
    let send = || {
        request_bytes_as(
            &fixture,
            applicant(),
            "POST",
            &path,
            Some(etag),
            Some("message-with-open-ask"),
            body.clone(),
        )
    };
    let (status, held_headers, held_bytes) = send().await;
    assert_eq!(status, StatusCode::OK);
    let held: Value = serde_json::from_slice(&held_bytes).unwrap();
    assert_eq!(held["asks"][0]["state"], "open");
    assert!(held["asks"][0].get("answer").is_none());

    let (status, _, answered) = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/asks/{ask}/answer"),
        Some(held_headers["etag"].to_str().unwrap()),
        Some("answer-after-message"),
        json!({"text":"The date is correct."}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    assert_eq!(answered["asks"][0]["state"], "answered");

    let (status, replay_headers, replay_bytes) = send().await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay_headers["etag"], held_headers["etag"]);
    assert_eq!(replay_bytes, held_bytes);
    let live = read_applicant(&fixture, &format!("/v1/proposals/{id}")).await;
    assert_eq!(live["asks"][0]["state"], "answered");
    assert_eq!(live["messages"]["count"], 1);
    assert_eq!(live["revision"], answered["revision"]);
    fixture.finish().await;
}

#[tokio::test]
async fn answer_command_commits_once_with_a_new_etag_and_its_own_delivery_deadline() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "answer-command").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    // An accepted review may be older than the submission recovery deadline.
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET recovery_deadline=transaction_timestamp()-interval '1 day' WHERE proposal_id=$1",&[&id]).await.unwrap();
    let (_, before_headers, before) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let etag = before_headers["etag"].to_str().unwrap();
    let path = format!("/v1/proposals/{id}/asks/{ask}/answer");
    let body = json!({"text":"Synthetic answer must stay out of events and audit"});
    let (status, headers, after) = request(
        &fixture,
        "POST",
        &path,
        Some(etag),
        Some("answer-once"),
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert_eq!(after["state"], "submitted");
    assert_eq!(after["submissionVersion"], before["submissionVersion"]);
    assert_eq!(after["effectDigest"], before["effectDigest"]);
    assert_ne!(headers["etag"], before_headers["etag"]);
    assert_eq!(
        after["revision"].as_u64().unwrap(),
        before["revision"].as_u64().unwrap() + 1
    );
    assert_eq!(after["status"], "in-review");
    assert_eq!(after["turn"], "official");
    let replay = request(
        &fixture,
        "POST",
        &path,
        Some(etag),
        Some("answer-once"),
        body,
    )
    .await;
    assert_eq!(replay.0, StatusCode::OK);
    assert_eq!(replay.2, after);
    assert_eq!(replay.1["etag"], headers["etag"]);
    let conflict = request(
        &fixture,
        "POST",
        &path,
        Some(etag),
        Some("answer-once"),
        json!({"text":"Other answer"}),
    )
    .await;
    assert_eq!(conflict.0, StatusCode::CONFLICT);
    assert_eq!(conflict.2["code"], "idempotency.key-reused");
    assert_eq!(
        request(
            &fixture,
            "POST",
            &path,
            Some(etag),
            Some("stale-answer"),
            json!({"text":"Other answer"})
        )
        .await
        .0,
        StatusCode::PRECONDITION_FAILED
    );
    let row=fixture.database.admin.query_one("SELECT text,delivery_state,delivery_deadline>transaction_timestamp()+interval '6 days',answered_by IS NOT NULL FROM registry_internal.registry_proposal_review_ask_answers WHERE ask_id=$1",&[&ask]).await.unwrap();
    assert_eq!(
        row.get::<_, String>(0),
        "Synthetic answer must stay out of events and audit"
    );
    assert_eq!(row.get::<_, String>(1), "pending");
    assert!(row.get::<_, bool>(2));
    assert!(row.get::<_, bool>(3));
    let events=fixture.database.admin.query("SELECT payload FROM registry_internal.registry_outbox WHERE event_type='proposal.answered'",&[]).await.unwrap();
    assert_eq!(events.len(), 1);
    assert!(!format!("{events:?}").contains("Synthetic answer"));
    fixture.finish().await;
}

pub(super) async fn answer_remote(
    State(state): State<Arc<AuthorityState>>,
    AxumPath((_request, ask)): AxumPath<(Uuid, Uuid)>,
    axum::extract::Query(query): axum::extract::Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    authenticated(&headers, &query);
    assert_eq!(
        body.as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec!["answeredAt", "subject"]
    );
    let (status, mut reply, pause) = {
        let mut asks = state.asks.lock().unwrap();
        asks.deliveries.push((
            headers["idempotency-key"].to_str().unwrap().into(),
            body.clone(),
        ));
        (
            StatusCode::from_u16(if asks.answer_status == 0 {
                200
            } else {
                asks.answer_status
            })
            .unwrap(),
            asks.replies[&ask].1.clone(),
            std::mem::take(&mut asks.pause_answer),
        )
    };
    if pause {
        state.gates[0].pause().await;
    }
    if status == StatusCode::NOT_FOUND {
        return (status, [("traceparent", TRACE)]).into_response();
    }
    if status == StatusCode::OK {
        reply["state"] = json!("answered");
        reply["answeredAt"] = body["answeredAt"].clone();
        reply.as_object_mut().unwrap().remove("closedAt");
        return response(status, reply);
    }
    let code = if let Some(code) = state.asks.lock().unwrap().answer_code.clone() {
        code
    } else if status == StatusCode::CONFLICT {
        "review.ask-not-open".to_owned()
    } else {
        "review.refused".to_owned()
    };
    (status,[("content-type","application/problem+json"),("traceparent",TRACE)],serde_json::to_vec(&json!({"type":format!("https://review.example.test/problems/{code}"),"title":"Refused","status":status.as_u16(),"detail":"Synthetic refusal","code":code,"traceId":"0123456789abcdef0123456789abcdef"})).unwrap()).into_response()
}

async fn committed_answer(
    authority: &Authority,
    key: &str,
) -> (client_http::ClientFixture, Uuid, Uuid) {
    let fixture = answer_fixture(authority).await;
    let (id, ask) = commit_answer(&fixture, authority, key).await;
    (fixture, id, ask)
}

async fn commit_answer(
    fixture: &client_http::ClientFixture,
    authority: &Authority,
    key: &str,
) -> (Uuid, Uuid) {
    let id = submitted(fixture, key).await;
    let binding = retained_binding(fixture, id).await;
    accept(fixture, id, &binding).await;
    *authority.state.accepted.lock().unwrap() = Some(binding.clone());
    let (ask, _) = announce(authority, &binding);
    worker(fixture, authority).await.unwrap();
    let (_, headers, _) = request(
        fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let answered = request(
        fixture,
        "POST",
        &format!("/v1/proposals/{id}/asks/{ask}/answer"),
        Some(headers["etag"].to_str().unwrap()),
        Some("commit-local-answer"),
        json!({"text":"private-answer-not-in-outbound-request"}),
    )
    .await;
    assert_eq!(answered.0, StatusCode::OK, "{}", answered.2);
    (id, ask)
}
async fn delivery(fixture: &client_http::ClientFixture, ask: Uuid) -> Value {
    fixture.database.admin.query_one("SELECT jsonb_build_object('state',delivery_state,'error',last_error_code,'attempts',attempt_count,'answeredAt',answered_at,'deadline',delivery_deadline) FROM registry_internal.registry_proposal_review_ask_answers WHERE ask_id=$1",&[&ask]).await.unwrap().get(0)
}

#[tokio::test]
async fn cursor_expiry_resets_then_replays_without_duplicating_the_ask_or_revision() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "ask-cursor-expiry").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    let before = read_applicant(&fixture, &format!("/v1/proposals/{id}")).await;
    authority.state.asks.lock().unwrap().gone_once = true;
    worker(&fixture, &authority).await.unwrap();
    let cursor: Option<Uuid> = fixture
        .database
        .admin
        .query_one(
            "SELECT cursor FROM registry_internal.registry_proposal_review_ask_feed_checkpoints",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(cursor.is_none());
    worker(&fixture, &authority).await.unwrap();
    let after = read_applicant(&fixture, &format!("/v1/proposals/{id}")).await;
    assert_eq!(after["revision"], before["revision"]);
    assert_eq!(after["asks"].as_array().unwrap().len(), 1);
    assert!(authority
        .state
        .asks
        .lock()
        .unwrap()
        .feed_cursors
        .last()
        .unwrap()
        .is_none());
    fixture.finish().await;
}

#[tokio::test]
async fn answer_delivery_allows_record_reads_during_post_and_follow_up() {
    let authority = Authority::start(false, true).await;
    let project = parse_project_json(&serde_json::to_vec(&answer_source()).unwrap()).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let bindings = authority.registry.clone();
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, claims(), 1, move |service| {
            service.with_review_result_source(bindings)
        })
        .await;
    let (_, ask) = commit_answer(&fixture, &authority, "answer-pool").await;
    {
        let mut state = authority.state.asks.lock().unwrap();
        state.pause_answer = true;
        state.answer_status = 409;
        state.pause_read = true;
    }
    let worker = run_worker(&fixture, &authority);
    read_during_call(&fixture, &authority.state.gates[0]).await;
    read_during_call(&fixture, &authority.state.gates[1]).await;
    assert!(worker.await.unwrap().unwrap());
    let answer = delivery(&fixture, ask).await;
    assert_eq!(answer["state"], "refused");
    assert_eq!(answer["error"], "review.ask-not-open");
    fixture.finish().await;
}

async fn last_answer_after_lease(replace_claim: bool) {
    let mut authority = Authority::start(false, true).await;
    let client = authority
        .worker_client(AUTHORITY, Arc::new(Token(authority.state.clone())))
        .with_lease_seconds_for_test(1);
    authority.registry = Arc::new(
        ReviewAuthorityRegistry::new(BTreeMap::from([(AUTHORITY.into(), Arc::new(client))]))
            .unwrap(),
    );
    let (fixture, _, ask) = committed_answer(&authority, "late-answer").await;
    let admin = &fixture.database.admin;
    admin.execute("UPDATE registry_internal.registry_proposal_review_ask_answers SET attempt_count=999 WHERE ask_id=$1", &[&ask]).await.unwrap();
    // Arm the token gate after the feeds, so it blocks the answer's token.
    authority.state.asks.lock().unwrap().pause_feed = true;
    let task = run_worker(&fixture, &authority);
    let gate = &authority.state.gates[0];
    gate.reached().await;
    authority.state.pause_token.store(true, Ordering::SeqCst);
    gate.release.notify_one();
    authority.state.token_gate.reached().await;
    let remaining: f64 = admin
        .query_one(
            "SELECT extract(epoch FROM lease_until-clock_timestamp())::float8
           FROM registry_internal.registry_proposal_review_ask_answers
          WHERE ask_id=$1 AND attempt_count=1000",
            &[&ask],
        )
        .await
        .unwrap()
        .get(0);
    tokio::time::sleep(Duration::from_secs_f64(remaining.max(0.0)) + Duration::from_millis(10))
        .await;
    authority.state.asks.lock().unwrap().pause_answer = true;
    authority.state.token_gate.release.notify_one();
    gate.reached().await;
    let replacement = Uuid::new_v4();
    if replace_claim {
        assert_eq!(
            admin
                .execute(
                    "UPDATE registry_internal.registry_proposal_review_ask_answers
                SET claim_token=$2,lease_until=clock_timestamp()+interval '1 hour'
              WHERE ask_id=$1 AND lease_until<clock_timestamp()",
                    &[&ask, &replacement]
                )
                .await
                .unwrap(),
            1
        );
    }
    gate.release.notify_one();
    task.await.unwrap().unwrap();
    let row = admin.query_one(
        "SELECT delivery_state,claim_token,state,attempt_count
           FROM registry_internal.registry_proposal_review_ask_answers
           JOIN registry_internal.registry_proposal_review_asks USING(authority,review_request_id,ask_id)
          WHERE ask_id=$1", &[&ask]
    ).await.unwrap();
    assert_eq!(row.get::<_, i32>(3), 1000);
    if replace_claim {
        assert_eq!(row.get::<_, String>(0), "pending");
        assert_eq!(row.get::<_, Uuid>(1), replacement);
        assert_eq!(row.get::<_, String>(2), "open");
    } else {
        assert_eq!(row.get::<_, String>(0), "delivered");
        assert_eq!(row.get::<_, Option<Uuid>>(1), None);
        assert_eq!(row.get::<_, String>(2), "answered");
    }
    assert_eq!(authority.state.asks.lock().unwrap().deliveries.len(), 1);
    fixture.finish().await;
}

#[tokio::test]
async fn last_answer_after_lease_records_the_successful_delivery() {
    last_answer_after_lease(false).await;
}

#[tokio::test]
async fn last_answer_after_lease_preserves_a_replacement_claim() {
    last_answer_after_lease(true).await;
}

#[tokio::test]
async fn answer_claim_replaced_during_settlement_leaves_the_mirror_open() {
    let authority = Authority::start(false, true).await;
    let (fixture, _, ask) = committed_answer(&authority, "answer-race").await;
    authority.state.asks.lock().unwrap().pause_answer = true;
    let task = run_worker(&fixture, &authority);
    authority.state.gates[0].reached().await;
    let admin = &fixture.database.admin;
    let replacement = Uuid::new_v4();
    // The worker can still see its original token until this transaction
    // commits. Wait for its conditional UPDATE to block behind our row lock.
    admin.batch_execute("BEGIN").await.unwrap();
    admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_ask_answers
            SET claim_token=$2,lease_until=clock_timestamp()+interval '1 hour'
          WHERE ask_id=$1",
            &[&ask, &replacement],
        )
        .await
        .unwrap();
    authority.state.gates[0].release.notify_one();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let waiting:bool = admin.query_one(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                   WHERE pg_backend_pid()=ANY(pg_blocking_pids(pid))
                     AND query LIKE 'UPDATE registry_internal.registry_proposal_review_ask_answers%')", &[]
            ).await.unwrap().get(0);
            if waiting { break; }
            admin.batch_execute("SELECT pg_stat_clear_snapshot()").await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("answer update waits for the replacement claim");
    admin.batch_execute("COMMIT").await.unwrap();
    task.await.unwrap().unwrap();
    let row = admin.query_one("SELECT delivery_state, claim_token, state FROM registry_internal.registry_proposal_review_ask_answers JOIN registry_internal.registry_proposal_review_asks USING(authority,review_request_id,ask_id) WHERE ask_id=$1", &[&ask]).await.unwrap();
    assert_eq!(row.get::<_, String>(0), "pending");
    assert_eq!(row.get::<_, Uuid>(1), replacement);
    assert_eq!(row.get::<_, String>(2), "open");
    fixture.finish().await;
}

#[tokio::test]
async fn a_lost_answer_lease_cannot_settle_the_replacement_claim() {
    let authority = Arc::new(Authority::start(false, true).await);
    let (fixture, _, ask) = committed_answer(&authority, "answer-lost-lease").await;
    authority.state.asks.lock().unwrap().pause_answer = true;
    let pool = fixture.pool.clone();
    let registry = authority.registry.clone();
    let mutations = fixture.mutations.clone();
    let in_flight = tokio::spawn(async move {
        run_review_authority_once_for_test(&pool, &registry, &mutations).await
    });
    authority.state.gates[0].reached().await;
    let replacement = Uuid::new_v4();
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_ask_answers SET claim_token=$2,lease_until=transaction_timestamp()+interval '1 hour' WHERE ask_id=$1",&[&ask,&replacement]).await.unwrap();
    authority.state.gates[0].release.notify_one();
    in_flight.await.unwrap().unwrap();
    let row=fixture.database.admin.query_one("SELECT delivery_state,claim_token FROM registry_internal.registry_proposal_review_ask_answers WHERE ask_id=$1",&[&ask]).await.unwrap();
    assert_eq!(row.get::<_, String>(0), "pending");
    assert_eq!(row.get::<_, Uuid>(1), replacement);
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_ask_answers SET lease_until=transaction_timestamp()-interval '1 second' WHERE ask_id=$1",&[&ask]).await.unwrap();
    worker(&fixture, &authority).await.unwrap();
    assert_eq!(delivery(&fixture, ask).await["state"], "delivered");
    let calls = authority.state.asks.lock().unwrap().deliveries.clone();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0], calls[1],
        "a replacement retains the committed delivery key and answer time"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn stored_on_time_answers_deliver_after_remote_expiry_and_an_old_submission_deadline() {
    let authority = Authority::start(false, true).await;
    let (fixture, id, ask) = committed_answer(&authority, "deliver-answer").await;
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET recovery_deadline=transaction_timestamp()-interval '1 day' WHERE proposal_id=$1",&[&id]).await.unwrap();
    let before = delivery(&fixture, ask).await;
    {
        let mut state = authority.state.asks.lock().unwrap();
        let reply = &mut state.replies.get_mut(&ask).unwrap().1;
        let due: chrono::DateTime<chrono::Utc> =
            before["answeredAt"].as_str().unwrap().parse().unwrap();
        reply["dueAt"] = json!(due);
        reply["closedAt"] = json!(due + chrono::Duration::microseconds(1));
        reply["state"] = json!("expired");
        let request = reply["requestId"].clone();
        state.entries.push(json!({"eventId":Uuid::new_v4(),"requestId":request,"askId":ask,"changedAt":due+chrono::Duration::microseconds(1)}));
    }
    worker(&fixture, &authority).await.unwrap();
    assert_eq!(delivery(&fixture, ask).await["state"], "delivered");
    {
        let state = authority.state.asks.lock().unwrap();
        assert_eq!(state.deliveries.len(), 1);
        assert_eq!(
            state.deliveries[0].1["answeredAt"]
                .as_str()
                .unwrap()
                .parse::<chrono::DateTime<chrono::Utc>>()
                .unwrap(),
            before["answeredAt"]
                .as_str()
                .unwrap()
                .parse::<chrono::DateTime<chrono::Utc>>()
                .unwrap()
        );
        assert!(!state.deliveries[0].1.to_string().contains("private-answer"));
    }
    fixture.finish().await;
}

#[tokio::test]
async fn answer_delivery_retries_transient_exchanges_with_the_exact_key_and_stored_time() {
    for status in [401, 429, 503, 201] {
        let authority = Authority::start(false, true).await;
        let (fixture, _, ask) = committed_answer(&authority, "retry-answer").await;
        authority.state.asks.lock().unwrap().answer_status = status;
        let _ = worker(&fixture, &authority).await;
        assert_eq!(delivery(&fixture, ask).await["attempts"], 1);
        assert_eq!(delivery(&fixture, ask).await["state"], "pending");
        authority.state.asks.lock().unwrap().answer_status = 200;
        fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_ask_answers SET next_attempt_at=transaction_timestamp() WHERE ask_id=$1",&[&ask]).await.unwrap();
        worker(&fixture, &authority).await.unwrap();
        assert_eq!(delivery(&fixture, ask).await["state"], "delivered");
        {
            let state = authority.state.asks.lock().unwrap();
            assert_eq!(state.deliveries.len(), 2);
            assert_eq!(state.deliveries[0], state.deliveries[1]);
        }
        fixture.finish().await;
    }
}

async fn deliver_again(fixture: &client_http::ClientFixture, authority: &Authority, ask: Uuid) {
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_ask_answers SET next_attempt_at=transaction_timestamp() WHERE ask_id=$1",&[&ask]).await.unwrap();
    let _ = worker(fixture, authority).await;
}

#[tokio::test]
async fn an_answer_outlasts_an_authority_that_is_away_and_is_delivered_once() {
    let authority = Authority::start(false, true).await;
    let (fixture, _, ask) = committed_answer(&authority, "outage-answer").await;
    for round in 0..1005 {
        authority.state.asks.lock().unwrap().answer_status = [401, 408, 429, 500, 503][round % 5];
        deliver_again(&fixture, &authority, ask).await;
    }
    let waiting = delivery(&fixture, ask).await;
    assert_eq!(waiting["state"], "pending", "{waiting}");
    let refused = std::mem::take(&mut authority.state.asks.lock().unwrap().deliveries);
    assert_eq!(refused.len(), 1005);
    authority.state.asks.lock().unwrap().answer_status = 200;
    for _ in 0..3 {
        deliver_again(&fixture, &authority, ask).await;
    }
    assert_eq!(delivery(&fixture, ask).await["state"], "delivered");
    let delivered = authority.state.asks.lock().unwrap().deliveries.clone();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0], refused[0]);
    fixture.finish().await;
}

#[tokio::test]
async fn unusable_receipts_still_use_up_the_attempts_of_an_answer() {
    let authority = Authority::start(false, true).await;
    let (fixture, _, ask) = committed_answer(&authority, "unusable-receipt").await;
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_ask_answers SET attempt_count=998 WHERE ask_id=$1",&[&ask]).await.unwrap();
    for (status, state) in [
        (503, "pending"),
        (401, "pending"),
        (503, "pending"),
        (201, "pending"),
        (201, "pending"),
        (201, "refused"),
    ] {
        authority.state.asks.lock().unwrap().answer_status = status;
        deliver_again(&fixture, &authority, ask).await;
        assert_eq!(delivery(&fixture, ask).await["state"], state, "{status}");
    }
    assert_eq!(
        delivery(&fixture, ask).await["error"],
        "answer-delivery-attempts-exhausted"
    );
    assert_eq!(authority.state.asks.lock().unwrap().deliveries.len(), 5);
    fixture.finish().await;
}

#[tokio::test]
async fn deterministic_answer_delivery_refusals_keep_the_local_answer_without_retrying() {
    for (status, code) in [
        (409, "review.ask-not-open"),
        (404, "ask-concealed-or-unknown"),
        (403, "review.refused"),
        (422, "review.refused"),
    ] {
        let authority = Authority::start(false, true).await;
        let (fixture, _, ask) = committed_answer(&authority, "refused-answer").await;
        authority.state.asks.lock().unwrap().answer_status = status;
        worker(&fixture, &authority).await.unwrap();
        let job = delivery(&fixture, ask).await;
        assert_eq!(job["state"], "refused");
        assert_eq!(job["error"], code);
        assert!(fixture.database.admin.query_one("SELECT text IS NOT NULL FROM registry_internal.registry_proposal_review_ask_answers WHERE ask_id=$1",&[&ask]).await.unwrap().get::<_,bool>(0));
        worker(&fixture, &authority).await.unwrap();
        assert_eq!(authority.state.asks.lock().unwrap().deliveries.len(), 1);
        fixture.finish().await;
    }
}

#[tokio::test]
async fn cancelling_a_submission_closes_its_asks_and_supersedes_its_pending_answers() {
    let authority = Authority::start(false, true).await;
    let (fixture, id, ask) = committed_answer(&authority, "cancel-answer").await;
    let (_, headers, _) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let cancelled = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/cancel"),
        Some(headers["etag"].to_str().unwrap()),
        Some("cancel-with-answer"),
        json!({}),
    )
    .await;
    assert_eq!(cancelled.0, StatusCode::OK, "{}", cancelled.2);
    assert_eq!(delivery(&fixture, ask).await["state"], "superseded");
    assert_eq!(
        fixture
            .database
            .admin
            .query_one(
                "SELECT state FROM registry_internal.registry_proposal_review_asks WHERE ask_id=$1",
                &[&ask]
            )
            .await
            .unwrap()
            .get::<_, String>(0),
        "closed"
    );
    worker(&fixture, &authority).await.unwrap();
    assert!(authority.state.asks.lock().unwrap().deliveries.is_empty());
    fixture.finish().await;
}

#[tokio::test]
async fn applicant_asks_require_get_even_on_a_command_response_and_report_the_answered_reason() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "ask-disclosure").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    let (_, _, value) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(value["asks"][0]["id"], ask.to_string());
    assert_eq!(
        value["asks"][0]["text"],
        "Synthetic question, never in events"
    );
    assert_eq!(
        value["asks"][0]["links"]["answer"]["availability"]["available"],
        true
    );
    let (_, _, page) = request(
        &fixture,
        "GET",
        "/v1/proposals?accessProfile=writer",
        None,
        None,
        Value::Null,
    )
    .await;
    assert!(page["items"][0].get("asks").is_none());
    let (status, headers, status_doc) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}/review-status?accessProfile=writer"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{status_doc}");
    let answered = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/asks/{ask}/answer?accessProfile=writer"),
        Some(headers["etag"].to_str().unwrap()),
        Some("answer-as-writer"),
        json!({"text":"private command answer"}),
    )
    .await;
    assert_eq!(answered.0, StatusCode::OK, "{}", answered.2);
    assert!(answered.2.get("asks").is_none());
    let (_, _, read) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(read["asks"][0]["state"], "answered");
    assert_eq!(read["asks"][0]["answer"]["text"], "private command answer");
    assert_eq!(
        read["asks"][0]["links"]["answer"]["availability"]["reason"],
        "ask-answered"
    );
    assert_eq!(
        read["asks"][0]["links"]["answer"]["availability"]["recovery"],
        "receipt-only"
    );
    fixture.finish().await;
}

fn reviewer_claims(jurisdiction: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        "reviewer-own-subject",
        BTreeSet::from(["proposal:review".into()]),
        Some("registry-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string(jurisdiction).unwrap(),
        )]),
        registry_platform_oidc::ActorKind::Human,
    )
    .unwrap()
}
async fn reviewer_get(
    fixture: &client_http::ClientFixture,
    path: &str,
    jurisdiction: &str,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    use tower::ServiceExt;
    let response = registry_breg::api::router(fixture.service())
        .layer(axum::Extension(reviewer_claims(jurisdiction)))
        .oneshot(
            axum::http::Request::get(path)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}

#[tokio::test]
async fn intrinsic_review_context_shows_the_answer_outside_the_authored_fields() {
    let authority = Authority::start(false, true).await;
    let (fixture, id, ask) = committed_answer(&authority, "review-answer-context").await;
    let (status, _, bytes) = reviewer_get(
        &fixture,
        &format!("/v1/proposals/{id}/review-context?accessProfile=reviewer&include=answers"),
        "zone-a",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["context"]["fields"], json!({"value":"After"}));
    assert_eq!(value["context"]["asks"][0]["id"], ask.to_string());
    assert_eq!(
        value["context"]["asks"][0]["answer"]["text"],
        "private-answer-not-in-outbound-request"
    );
    assert_eq!(
        value["context"]["asks"][0]["answer"]["documents"],
        json!([])
    );
    assert!(!value.to_string().contains("reviewer-own-subject"));
    let schema = registry_breg::compiler::review_context::compile_schema(
        &fixture.registry,
        &fixture.registry.actions().actions[0],
    )
    .unwrap()
    .unwrap();
    assert!(
        schema.schema["properties"].get("asks").is_none(),
        "intrinsic asks cannot collide with authored field IDs"
    );
    let denied = reviewer_get(
        &fixture,
        &format!("/v1/proposals/{id}/review-context?accessProfile=reviewer&include=answers"),
        "zone-b",
    )
    .await;
    assert_eq!(denied.0, StatusCode::NOT_FOUND);
    fixture.finish().await;
}

#[tokio::test]
async fn serving_questions_marks_get_list_and_command_audit_without_recording_text() {
    let authority = Authority::start(false, true).await;
    let (fixture, id, ask) = committed_answer(&authority, "ask-audit").await;
    for path in [format!("/v1/proposals/{id}"), "/v1/proposals".into()] {
        let before = fixture.audit_capture.entries().len();
        let read = request(&fixture, "GET", &path, None, None, Value::Null).await;
        assert_eq!(read.0, StatusCode::OK);
        let entries = fixture.audit_capture.entries();
        assert!(entries[before..]
            .iter()
            .any(
                |entry| entry["record"]["fieldSetReference"] == "proposal-review-ask"
                    || entry["record"]["askFieldSetReference"] == "proposal-review-ask"
            ));
    }
    let entries = fixture.audit_capture.entries();
    let committed = entries
        .iter()
        .find(|entry| {
            entry["record"]["operationId"] == "proposals.correct-name.answer"
                && entry["record"]["outcome"] == "committed"
        })
        .unwrap();
    assert_eq!(committed["record"]["reviewAskId"], ask.to_string());
    assert_eq!(committed["record"]["citedAdditionIds"], json!([]));
    assert_eq!(
        committed["record"]["askFieldSetReference"],
        "proposal-review-ask"
    );
    let journal = serde_json::to_string(&entries).unwrap();
    assert!(!journal.contains("private-answer-not-in-outbound-request"));
    assert!(!journal.contains("Synthetic question"));
    fixture.finish().await;
}

async fn add_file(fixture: &client_http::ClientFixture, id: Uuid, key: &str, bytes: &[u8]) -> Uuid {
    use tower::ServiceExt;
    let (_, headers, _) = request(
        fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let response = registry_breg::api::router(fixture.service())
        .layer(axum::Extension(claims()))
        .oneshot(
            axum::http::Request::post(format!("/v1/proposals/{id}/additions/other"))
                .header("content-type", "text/plain")
                .header("if-match", headers["etag"].clone())
                .header("idempotency-key", key)
                .body(axum::body::Body::from(bytes.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    let item = value["additions"]["other"]["items"]
        .as_array()
        .unwrap()
        .last()
        .unwrap();
    Uuid::parse_str(item["id"].as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn ask_bound_file_download_discloses_only_cited_verified_files_of_this_review_binding_and_audits_why(
) {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "review-cited-file").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    authority
        .state
        .asks
        .lock()
        .unwrap()
        .replies
        .get_mut(&ask)
        .unwrap()
        .1["wants"] = json!([{"kind":"answer"},{"kind":"document"}]);
    worker(&fixture, &authority).await.unwrap();
    let cited = add_file(&fixture, id, "cited-file", b"cited bytes").await;
    let other_file = add_file(&fixture, id, "uncited-file", b"uncited bytes").await;
    let (_, headers, _) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let answered = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/asks/{ask}/answer"),
        Some(headers["etag"].to_str().unwrap()),
        Some("cite-document"),
        json!({"text":"The requested statement","additions":[cited]}),
    )
    .await;
    assert_eq!(answered.0, StatusCode::OK, "{}", answered.2);
    let context = reviewer_get(
        &fixture,
        &format!("/v1/proposals/{id}/review-context?accessProfile=reviewer&include=answers"),
        "zone-a",
    )
    .await;
    assert_eq!(
        context.0,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&context.2)
    );
    let value: Value = serde_json::from_slice(&context.2).unwrap();
    assert_eq!(value["context"]["fields"], json!({"value":"After"}));
    let documents = value["context"]["asks"][0]["answer"]["documents"]
        .as_array()
        .unwrap();
    assert_eq!(documents.len(), 1);
    assert_eq!(documents[0]["id"], cited.to_string());
    let path = format!(
        "{}&accessProfile=reviewer",
        documents[0]["download"]["path"].as_str().unwrap()
    );
    let before = fixture.audit_capture.entries().len();
    let downloaded = reviewer_get(&fixture, &path, "zone-a").await;
    assert_eq!(
        downloaded.0,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&downloaded.2)
    );
    assert_eq!(downloaded.2, b"cited bytes");
    assert_eq!(downloaded.1["content-type"], "text/plain");
    assert_eq!(downloaded.1["x-content-type-options"], "nosniff");
    assert_eq!(downloaded.1["cache-control"], "no-store");
    assert!(downloaded.1["content-disposition"]
        .to_str()
        .unwrap()
        .starts_with("attachment"));
    let entries = fixture.audit_capture.entries();
    let terminal = entries[before..]
        .iter()
        .find(|entry| entry["record"]["phase"] == "terminal")
        .unwrap();
    assert_eq!(terminal["record"]["reviewAskId"], ask.to_string());
    assert_eq!(terminal["record"]["additionId"], cited.to_string());
    assert!(terminal["record"]["principalReference"].is_string());
    let answered_audit = entries
        .iter()
        .find(|entry| {
            entry["record"]["outcome"] == "committed"
                && entry["record"]["operationId"] == "proposals.correct-name.answer"
        })
        .unwrap();
    assert_eq!(answered_audit["record"]["citedAdditionIds"], json!([cited]));
    let other = submitted(&fixture, "other-review").await;
    let other_binding = retained_binding(&fixture, other).await;
    accept(&fixture, other, &other_binding).await;
    let (other_ask, _) = announce(&authority, &other_binding);
    worker(&fixture, &authority).await.unwrap();
    for denied in [
        path.replace(&cited.to_string(), &other_file.to_string()),
        path.replace("submissionVersion=1", "submissionVersion=2"),
        path.replace(&ask.to_string(), &other_ask.to_string()),
    ] {
        assert_eq!(
            reviewer_get(&fixture, &denied, "zone-a").await.0,
            StatusCode::NOT_FOUND,
            "{denied}"
        );
    }
    assert_eq!(
        reviewer_get(&fixture, &path, "zone-b").await.0,
        StatusCode::NOT_FOUND
    );
    let journal = serde_json::to_string(&fixture.audit_capture.entries()).unwrap();
    assert!(!journal.contains("The requested statement"));
    assert!(!journal.contains("cited bytes"));
    fixture.finish().await;
}

#[tokio::test]
async fn pending_and_rejected_cited_files_have_no_review_link_and_refuse_a_guessed_download() {
    use registry_breg::attachment_verification::AttachmentVerification;
    use registry_platform_config::{AttachmentVerifierConfig, SecretProvider, SecretResolver};
    use registry_platform_objectstore::{HttpVerifierSettings, VerifierNamespace};
    let secrets = tempfile::tempdir().unwrap();
    let credential = secrets.path().join("verifier");
    std::fs::write(&credential, b"synthetic-verifier-token").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&credential, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let resolver = SecretResolver::new([SecretProvider::File], secrets.path()).unwrap();
    let config:AttachmentVerifierConfig=serde_json::from_value(json!({"url":"http://127.0.0.1:1/verify","policyId":"synthetic-policy","authorizationRef":"secret:file/verifier","attemptTimeoutMilliseconds":2000})).unwrap();
    let verification = AttachmentVerification::Http(Arc::new(
        HttpVerifierSettings::from_config_without_peer_policy(&config)
            .unwrap()
            .activate(
                VerifierNamespace {
                    binding_domain: "breg-attachment-verification-http-v1",
                    max_content_bytes: registry_breg::contract::MAX_ATTACHMENT_BYTES as u64,
                },
                &resolver,
            )
            .unwrap(),
    ));
    let policy = verification.binding_digest();
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture_with_verification(&authority, verification).await;
    let id = submitted(&fixture, "quarantined-answer-file").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    let file = add_file(&fixture, id, "quarantined-file", b"quarantined cited bytes").await;
    let (_, headers, _) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let answered = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/asks/{ask}/answer"),
        Some(headers["etag"].to_str().unwrap()),
        Some("cite-quarantined-file"),
        json!({"text":"Statement","additions":[file]}),
    )
    .await;
    assert_eq!(answered.0, StatusCode::OK, "{}", answered.2);
    let mut download = None;
    // Establish the exact same binding's valid URL, then quarantine it again.
    for verdict in ["approved", "pending", "rejected"] {
        fixture.database.admin.execute("INSERT INTO registry_internal.registry_attachment_verification(sha256,policy_digest,content_type,verdict) SELECT sha256,$1,content_type,$2 FROM registry_internal.registry_proposal_additions WHERE addition_id=$3 ON CONFLICT(sha256,policy_digest,content_type) DO UPDATE SET verdict=EXCLUDED.verdict",&[&policy,&verdict,&file]).await.unwrap();
        let context = reviewer_get(
            &fixture,
            &format!("/v1/proposals/{id}/review-context?accessProfile=reviewer&include=answers"),
            "zone-a",
        )
        .await;
        assert_eq!(context.0, StatusCode::OK);
        let value: Value = serde_json::from_slice(&context.2).unwrap();
        let descriptor = &value["context"]["asks"][0]["answer"]["documents"][0];
        assert_eq!(descriptor["verificationStatus"], verdict);
        if verdict == "approved" {
            download = Some(format!(
                "{}&accessProfile=reviewer",
                descriptor["download"]["path"].as_str().unwrap()
            ));
            assert_eq!(
                reviewer_get(&fixture, download.as_deref().unwrap(), "zone-a")
                    .await
                    .0,
                StatusCode::OK
            );
        } else {
            assert!(descriptor.get("download").is_none());
            let response = reviewer_get(&fixture, download.as_deref().unwrap(), "zone-a").await;
            assert_eq!(response.0, StatusCode::NOT_FOUND);
            assert!(!String::from_utf8_lossy(&response.2).contains("quarantined cited bytes"));
        }
    }
    fixture.finish().await;
}

#[tokio::test]
async fn an_empty_answer_to_an_ask_without_wants_is_invalid_without_changing_the_revision() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "answer-without-wants").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    authority
        .state
        .asks
        .lock()
        .unwrap()
        .replies
        .get_mut(&ask)
        .unwrap()
        .1["wants"] = json!([]);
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
    for (index, body) in [json!({}), json!({"additions":[]})].into_iter().enumerate() {
        let response = request(
            &fixture,
            "POST",
            &format!("/v1/proposals/{id}/asks/{ask}/answer"),
            Some(headers["etag"].to_str().unwrap()),
            Some(&format!("empty-answer-{index}")),
            body,
        )
        .await;
        assert_eq!(response.0, StatusCode::BAD_REQUEST);
        assert_eq!(response.2["code"], "request.invalid");
        assert_eq!(response.2["fieldPath"], "/text");
    }
    let after = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(after.1["etag"], headers["etag"]);
    assert_eq!(after.2["revision"], before["revision"]);
    let (status, answered_headers, answered) = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/asks/{ask}/answer"),
        Some(headers["etag"].to_str().unwrap()),
        Some("nonempty-answer"),
        json!({"text":"Synthetic applicant answer"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    assert_ne!(answered_headers["etag"], headers["etag"]);
    assert_eq!(answered["submissionVersion"], before["submissionVersion"]);
    assert_eq!(answered["effectDigest"], before["effectDigest"]);
    assert_eq!(answered["asks"][0]["state"], "answered");
    fixture.finish().await;
}

#[tokio::test]
async fn operator_erasure_counts_and_scrubs_question_answer_actor_and_cited_files_per_version() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "erase-ask-details").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    *authority.state.accepted.lock().unwrap() = Some(binding.clone());
    let (ask, _) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    let file = add_file(&fixture, id, "erase-answer-file", b"retained answer bytes").await;
    let (_, headers, _) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let answered = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/asks/{ask}/answer"),
        Some(headers["etag"].to_str().unwrap()),
        Some("answer-for-erasure"),
        json!({"text":"erase this answer","additions":[file]}),
    )
    .await;
    assert_eq!(answered.0, StatusCode::OK);
    let (mut migration, task) = fixture.database.connect_migration().await;
    let scope = registry_breg::proposal_retention::ProposalDetailErasureScope {
        action_id: "correct-name",
        proposal_id: id,
        submission_version: 1,
    };
    assert!(matches!(
        registry_breg::proposal_retention::erase_proposal_detail(
            &mut migration,
            &fixture.registry,
            scope.clone()
        )
        .await,
        Err(registry_breg::proposal_retention::ProposalRetentionError::ActiveDetailPinned)
    ));
    let (_, headers, _) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let cancelled = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/cancel"),
        Some(headers["etag"].to_str().unwrap()),
        Some("cancel-for-erasure"),
        json!({}),
    )
    .await;
    assert_eq!(cancelled.0, StatusCode::OK);
    worker(&fixture, &authority).await.unwrap();
    let erasure = registry_breg::proposal_retention::erase_proposal_detail(
        &mut migration,
        &fixture.registry,
        scope,
    )
    .await
    .unwrap();
    let counts = serde_json::to_value(erasure).unwrap();
    assert_eq!(counts["reviewAsks"], 1);
    assert_eq!(counts["reviewAnswers"], 1);
    assert_eq!(counts["reviewAnswerFiles"], 1);
    assert_eq!(erasure.attachment_references, 1);
    let row=fixture.database.admin.query_one("SELECT (SELECT text IS NULL FROM registry_internal.registry_proposal_review_asks WHERE ask_id=$1),(SELECT text IS NULL AND answered_by IS NULL AND delivery_state='superseded' AND answered_at IS NOT NULL FROM registry_internal.registry_proposal_review_ask_answers WHERE ask_id=$1),(SELECT count(*) FROM registry_internal.registry_proposal_review_ask_files),(SELECT count(*) FROM registry_internal.registry_proposal_additions WHERE erased_at IS NULL),(SELECT count(*) FROM registry_internal.registry_attachment_blobs)",&[&ask]).await.unwrap();
    assert!(row.get::<_, bool>(0));
    assert!(row.get::<_, bool>(1));
    for index in 2..5 {
        assert_eq!(row.get::<_, i64>(index), 0);
    }
    drop(migration);
    task.abort();
    fixture.finish().await;
}

#[tokio::test]
async fn answer_refusals_name_only_fields_and_preserve_the_open_ask() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "answer-refusals").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    authority
        .state
        .asks
        .lock()
        .unwrap()
        .replies
        .get_mut(&ask)
        .unwrap()
        .1["wants"] = json!([{"kind":"answer"},{"kind":"document"}]);
    worker(&fixture, &authority).await.unwrap();
    let file = add_file(&fixture, id, "answer-file", b"cited bytes").await;
    let (_, headers, before) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let etag = headers["etag"].to_str().unwrap();
    let path = format!("/v1/proposals/{id}/asks/{ask}/answer");
    for (index, body, field) in [
        (0, json!({"additions":[file]}), Some("/text")),
        (1, json!({"text":"  ","additions":[file]}), Some("/text")),
        (2, json!({"text":null,"additions":[file]}), Some("/text")),
        (3, json!({"text":"explanation"}), Some("/additions")),
        (
            4,
            json!({"text":"explanation","additions":[file,file]}),
            Some("/additions"),
        ),
        (
            5,
            json!({"text":"explanation","additions":[Uuid::new_v4()]}),
            Some("/additions"),
        ),
        (
            6,
            json!({"text":"explanation","additions":[file],"unknown":"secret"}),
            None,
        ),
        (
            7,
            json!({"text":"explanation","additions":null}),
            Some("/additions"),
        ),
        (
            8,
            json!({"text":"explanation","additions":"malformed-canary"}),
            Some("/additions"),
        ),
        (
            9,
            json!({"text":"explanation","additions":[file,"malformed-canary"]}),
            Some("/additions"),
        ),
    ] {
        let response = request(
            &fixture,
            "POST",
            &path,
            Some(etag),
            Some(&format!("invalid-answer-{index}")),
            body,
        )
        .await;
        assert_eq!(response.0, StatusCode::BAD_REQUEST, "{}", response.2);
        assert_eq!(response.2["code"], "request.invalid");
        if let Some(field) = field {
            assert_eq!(response.2["fieldPath"], field);
        } else {
            assert!(response.2.get("fieldPath").is_none());
        }
        let problem = response.2.to_string();
        for value in ["cited bytes", "explanation", "secret", "malformed-canary"] {
            assert!(!problem.contains(value));
        }
    }
    let unchanged = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(unchanged.2["revision"], before["revision"]);
    // A citation must belong to this Proposal and submission version.
    let other = submitted(&fixture, "foreign-citation").await;
    let other_binding = retained_binding(&fixture, other).await;
    accept(&fixture, other, &other_binding).await;
    let foreign = add_file(&fixture, other, "foreign-citation-file", b"foreign file").await;
    let wrong_proposal = request(
        &fixture,
        "POST",
        &path,
        Some(etag),
        Some("foreign-file"),
        json!({"text":"explanation","additions":[foreign]}),
    )
    .await;
    assert_eq!(wrong_proposal.0, StatusCode::BAD_REQUEST);
    assert_eq!(wrong_proposal.2["code"], "request.invalid");
    assert_eq!(wrong_proposal.2["fieldPath"], "/additions");
    let accepted = request(
        &fixture,
        "POST",
        &path,
        Some(etag),
        Some("valid-text-document"),
        json!({"text":"explanation","additions":[file]}),
    )
    .await;
    assert_eq!(accepted.0, StatusCode::OK, "{}", accepted.2);
    let again = request(
        &fixture,
        "POST",
        &path,
        Some(accepted.1["etag"].to_str().unwrap()),
        Some("second-answer"),
        json!({"text":"again","additions":[file]}),
    )
    .await;
    assert_eq!(again.0, StatusCode::PRECONDITION_FAILED);
    let (second, _) = announce(&authority, &binding);
    authority
        .state
        .asks
        .lock()
        .unwrap()
        .replies
        .get_mut(&second)
        .unwrap()
        .1["askedAt"] = json!((chrono::Utc::now() - chrono::Duration::days(1)).to_rfc3339());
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
    let reused = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/asks/{second}/answer"),
        Some(headers["etag"].to_str().unwrap()),
        Some("reused-citation"),
        json!({"text":"second explanation","additions":[file]}),
    )
    .await;
    assert_eq!(reused.0, StatusCode::BAD_REQUEST);
    assert_eq!(reused.2["fieldPath"], "/additions");
    fixture.finish().await;
}

#[tokio::test]
async fn due_and_closed_asks_have_typed_receipt_only_links_and_refuse_fresh_commands() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "answer-due").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    for (state, reason) in [("open", "ask-due-passed"), ("closed", "ask-closed")] {
        fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_asks SET state=$2,asked_at=transaction_timestamp()-interval '2 days',asked_at_wire=$3,due_at=transaction_timestamp()-interval '1 day',due_at_wire=$4 WHERE ask_id=$1",&[&ask,&state,&(chrono::Utc::now()-chrono::Duration::days(2)).to_rfc3339(),&(chrono::Utc::now()-chrono::Duration::days(1)).to_rfc3339()]).await.unwrap();
        let (_, headers, document) = request(
            &fixture,
            "GET",
            &format!("/v1/proposals/{id}"),
            None,
            None,
            Value::Null,
        )
        .await;
        let availability = &document["asks"][0]["links"]["answer"]["availability"];
        assert_eq!(availability["available"], false);
        assert_eq!(availability["reason"], reason);
        assert_eq!(availability["recovery"], "receipt-only");
        assert_eq!(document["status"], "in-review");
        let response = request(
            &fixture,
            "POST",
            &format!("/v1/proposals/{id}/asks/{ask}/answer"),
            Some(headers["etag"].to_str().unwrap()),
            Some(reason),
            json!({"text":"valid"}),
        )
        .await;
        assert_eq!(
            response.0,
            StatusCode::PRECONDITION_FAILED,
            "{}",
            response.2
        );
    }
    fixture.finish().await;
}

/// An approval leaves the question unanswered. The submission waits for its
/// application, so the link sends the caller to refresh, never to a Revise
/// the same document refuses.
#[tokio::test]
async fn an_approved_submission_closes_its_ask_until_the_application() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "answer-approved").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    let approved = result(&binding, Uuid::new_v4(), ReviewResultStatus::Approved);
    fixture.database.admin.execute("INSERT INTO registry_internal.registry_proposal_review_results (action_id,proposal_id,submission_version,authority,result_id,result,status,completed_at,available_until) VALUES ('correct-name',$1,1,$2,$3,$4,'approved',$5,$6)",&[&id,&AUTHORITY,&approved.result_id,&json!(approved),&approved.completed_at,&approved.available_until]).await.unwrap();
    let (_, headers, document) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(document["status"], "approved");
    for link in [
        &document["asks"][0]["links"]["answer"],
        &document["links"]["revise"],
    ] {
        assert_eq!(link["availability"]["available"], false, "{link}");
        assert_eq!(
            link["availability"]["reason"], "application-pending",
            "{link}"
        );
        assert_eq!(link["availability"]["recovery"], "refresh", "{link}");
    }
    let (status, _, refused) = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/asks/{ask}/answer"),
        Some(headers["etag"].to_str().unwrap()),
        Some("answer-after-approval"),
        json!({"text":"valid"}),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{refused}");
    fixture.finish().await;
}

#[tokio::test]
async fn expired_answer_deadlines_refuse_without_sending_or_erasing_local_detail() {
    let authority = Authority::start(false, true).await;
    let (fixture, _, ask) = committed_answer(&authority, "answer-deadline").await;
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_ask_answers SET answered_at=transaction_timestamp()-interval '2 days',delivery_deadline=transaction_timestamp()-interval '1 day' WHERE ask_id=$1",&[&ask]).await.unwrap();
    worker(&fixture, &authority).await.unwrap();
    let row=fixture.database.admin.query_one("SELECT delivery_state,last_error_code,text,attempt_count FROM registry_internal.registry_proposal_review_ask_answers WHERE ask_id=$1",&[&ask]).await.unwrap();
    assert_eq!(row.get::<_, String>(0), "refused");
    assert_eq!(row.get::<_, String>(1), "answer-delivery-expired");
    assert!(row.get::<_, Option<String>>(2).is_some());
    assert_eq!(row.get::<_, i32>(3), 0);
    assert!(authority.state.asks.lock().unwrap().deliveries.is_empty());
    fixture.finish().await;
}

#[tokio::test]
async fn revise_and_rebase_supersede_answers_and_hide_the_previous_round() {
    for operation in ["revise", "rebase"] {
        let authority = Authority::start(false, true).await;
        let (fixture, id, ask) = committed_answer(&authority, operation).await;
        let (_, headers, prior) = request(
            &fixture,
            "GET",
            &format!("/v1/proposals/{id}"),
            None,
            None,
            Value::Null,
        )
        .await;
        let draft = request(
            &fixture,
            "POST",
            &format!("/v1/proposals/{id}/{operation}"),
            Some(headers["etag"].to_str().unwrap()),
            Some(operation),
            json!({"input":prior["input"]}),
        )
        .await;
        assert_eq!(draft.0, StatusCode::OK, "{}", draft.2);
        assert_eq!(draft.2["state"], "draft");
        assert!(draft.2.get("asks").is_none());
        assert_eq!(delivery(&fixture, ask).await["state"], "superseded");
        let denied = request(
            &fixture,
            "POST",
            &format!("/v1/proposals/{id}/asks/{ask}/answer"),
            Some(draft.1["etag"].to_str().unwrap()),
            Some("old-round-answer"),
            json!({"text":"Again"}),
        )
        .await;
        assert_eq!(denied.0, StatusCode::PRECONDITION_FAILED);
        worker(&fixture, &authority).await.unwrap();
        assert!(authority.state.asks.lock().unwrap().deliveries.is_empty());
        fixture.finish().await;
    }
}

struct ActiveTaskGrant;
impl registry_breg::task_grant::TaskGrantStatusChecker for ActiveTaskGrant {
    fn check<'a>(
        &'a self,
        _: &'a registry_breg::task_grant::TaskGrantBinding,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<(), registry_breg::task_grant::TaskGrantError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async { Ok(()) })
    }
}

/// The answer fixture plus a standing agent and a task-granted agent, each
/// holding the same get-review-context grant as the human reviewer.
async fn agent_answer_fixture(
    authority: &Authority,
) -> (
    client_http::ClientFixture,
    registry_platform_testing::MockIdp,
    registry_breg::auth::RegistryAuthenticator,
) {
    agent_answer_fixture_with_checker(authority, Arc::new(ActiveTaskGrant)).await
}

async fn agent_answer_fixture_with_checker(
    authority: &Authority,
    checker: Arc<dyn registry_breg::task_grant::TaskGrantStatusChecker>,
) -> (
    client_http::ClientFixture,
    registry_platform_testing::MockIdp,
    registry_breg::auth::RegistryAuthenticator,
) {
    agent_answer_fixture_from_source(authority, checker, answer_source()).await
}

/// The agent fixture over `source`: its agent, task and staff profiles copy
/// the source's reviewer and clerk.
async fn agent_answer_fixture_from_source(
    authority: &Authority,
    checker: Arc<dyn registry_breg::task_grant::TaskGrantStatusChecker>,
    mut source: Value,
) -> (
    client_http::ClientFixture,
    registry_platform_testing::MockIdp,
    registry_breg::auth::RegistryAuthenticator,
) {
    let mut standing = source["accessProfiles"]["reviewer"].clone();
    // No agent may hold a context field that shows an additional form.
    let forms = source["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"]
        ["fields"]
        .as_object()
        .map(|fields| {
            fields
                .iter()
                .filter(|(_, field)| field["type"] == "additional-form")
                .map(|(name, _)| json!(name))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if let Some(readable) =
        standing["permissions"]["proposals"][0]["readableContextFields"].as_array_mut()
    {
        readable.retain(|field| !forms.contains(field));
    }
    standing["actorKind"] = json!("agent");
    standing["requesterClients"] = json!(["agent-client"]);
    standing["permissions"] = json!({"proposals":standing["permissions"]["proposals"].clone()});
    let mut task = standing.clone();
    task["taskGrant"] = json!({"sourceIssuer":"https://casework.example"});
    let mut task_answerer = task.clone();
    task_answerer["permissions"]["proposals"][0]["operations"] = json!(["get", "answer"]);
    source["accessProfiles"]["agent-reader"] = standing;
    source["accessProfiles"]["task-reader"] = task;
    source["accessProfiles"]["task-answerer"] = task_answerer;
    // Get holders that may not answer, a service that holds `answer`, and a
    // human reviewer who also holds Get.
    let clerk = source["accessProfiles"]["clerk"].clone();
    for (id, operations, inputs, kind) in [
        (
            "staff",
            json!(["get", "list", "cancel"]),
            json!(["target", "value"]),
            None,
        ),
        (
            "status",
            json!(["get", "list", "get-review-status"]),
            json!([]),
            None,
        ),
        (
            "service",
            json!(["get", "list", "answer"]),
            json!(["target", "value"]),
            Some("service"),
        ),
    ] {
        let mut profile = clerk.clone();
        profile["default"] = json!(false);
        if let Some(kind) = kind {
            profile["actorKind"] = json!(kind);
            profile["requesterClients"] = json!(["agent-client"]);
        }
        let grant = &mut profile["permissions"]["proposals"][0];
        for key in ["party", "readableForms", "writableForms"] {
            grant.as_object_mut().unwrap().remove(key);
        }
        grant["operations"] = operations;
        grant["readableInputs"] = inputs;
        grant["readableContextFields"] = json!([]);
        grant["readableAttachments"] = json!([]);
        grant["writableAttachments"] = json!([]);
        source["accessProfiles"][id] = profile;
    }
    let mut review_staff = source["accessProfiles"]["reviewer"].clone();
    review_staff["permissions"]["proposals"][0]["operations"] =
        json!(["get-review-context", "get", "list"]);
    source["accessProfiles"]["review-staff"] = review_staff;
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let bindings = authority.registry.clone();
    let fixture =
        client_http::ClientFixture::start_with_mutations(registry, claims(), move |service| {
            service
                .with_review_result_source(bindings)
                .with_task_status(checker)
        })
        .await;
    let idp = registry_platform_testing::MockIdp::start().await;
    let mut verifier = registry_platform_testing::oidc_verifier_config(
        idp.issuer(),
        vec!["urn:example:breg".into()],
    );
    verifier.allowed_clients = vec!["agent-client".into()];
    let auth = registry_breg::auth::RegistryAuthenticator::new(
        &fixture.registry,
        verifier,
        Arc::new(
            registry_platform_oidc::JwksFetcher::new_with_fetch_url_policy(
                idp.jwks_uri(),
                registry_platform_oidc::JwksFetcherConfig::defaults(),
                registry_platform_httputil::FetchUrlPolicy::https_or_loopback(),
            ),
        ),
        registry_breg::auth::AuthorityClaimConfig::new("sub", Some("registry_purpose".into()))
            .with_trusted_actors(BTreeMap::from([(
                "agent-client".to_owned(),
                TRUSTED_ACTOR.to_owned(),
            )])),
    )
    .unwrap();
    (fixture, idp, auth)
}

const TRUSTED_ACTOR: &str = "00000000-0000-4000-8000-0000000000c7";

/// An agent token. Without a Proposal it is a standing agent acting for a
/// person through the trusted actor; with one it carries a task grant bounded
/// to that Proposal's review context.
fn agent_token(issuer: &str, grant: u64, proposal: Option<Uuid>) -> Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut token = json!({"aud":"urn:example:breg","sub":"review-agent","azp":"agent-client",
        "registry_actor_kind":"agent",
        "registry_purpose":"registry-administration","scope":"proposal:review",
        "jurisdiction":"zone-a","exp":now+900});
    let Some(id) = proposal else {
        token["act"] = json!({"sub":TRUSTED_ACTOR,"iss":issuer});
        return token;
    };
    {
        let claims = token.as_object_mut().unwrap();
        for (name, value) in [
            (
                "registry_grant_id",
                json!(format!("00000000-0000-4000-8000-{grant:012x}")),
            ),
            ("registry_approver", json!("h:approver")),
            (
                "registry_grant_source_issuer",
                json!("https://casework.example"),
            ),
            ("registry_grant_client", json!("agent-client")),
            ("registry_grant_resource", json!("urn:example:breg")),
            ("registry_grant_exp", json!(now + 600)),
            (
                "registry_grant_bounds",
                json!({"type":"breg","permissions":[
                    {"collection":format!("proposal:{id}"),"operations":["get-review-context"]}]}),
            ),
            ("identity", json!({"jurisdiction":"zone-a"})),
        ] {
            claims.insert(name.into(), value);
        }
    }
    token
}

async fn agent_get(http: &client_http::ClientHttp, path: &str) -> (StatusCode, Vec<u8>) {
    let response = registry_platform_httputil::reqwest_client()
        .get(format!("{}{path}", http.base_url))
        .send()
        .await
        .unwrap();
    let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
    (status, response.bytes().await.unwrap().to_vec())
}

fn discloses_asks(entries: &[Value]) -> bool {
    entries.iter().any(|entry| {
        entry["record"]["fieldSetReference"] == "proposal-review-ask"
            || entry["record"]["askFieldSetReference"] == "proposal-review-ask"
    })
}

/// Commit an answer that cites one verified file and return the reviewer's
/// download path for it, without an access profile.
async fn cited_answer(
    fixture: &client_http::ClientFixture,
    authority: &Authority,
    id: Uuid,
) -> (Uuid, Uuid, String) {
    let binding = retained_binding(fixture, id).await;
    accept(fixture, id, &binding).await;
    let (ask, _) = announce(authority, &binding);
    authority
        .state
        .asks
        .lock()
        .unwrap()
        .replies
        .get_mut(&ask)
        .unwrap()
        .1["wants"] = json!([{"kind":"answer"},{"kind":"document"}]);
    worker(fixture, authority).await.unwrap();
    let cited = add_file(fixture, id, &format!("cited-{id}"), b"cited bytes").await;
    let (_, headers, _) = request(
        fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let answered = request(
        fixture,
        "POST",
        &format!("/v1/proposals/{id}/asks/{ask}/answer"),
        Some(headers["etag"].to_str().unwrap()),
        Some(&format!("cite-{id}")),
        json!({"text":"The requested statement","additions":[cited]}),
    )
    .await;
    assert_eq!(answered.0, StatusCode::OK, "{}", answered.2);
    let (status, _, bytes) = reviewer_get(
        fixture,
        &format!("/v1/proposals/{id}/review-context?accessProfile=reviewer&include=answers"),
        "zone-a",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["context"]["asks"][0]["id"], ask.to_string());
    let path = value["context"]["asks"][0]["answer"]["documents"][0]["download"]["path"]
        .as_str()
        .unwrap()
        .to_owned();
    (ask, cited, path)
}

#[tokio::test]
async fn agents_holding_review_context_authority_get_no_answers_and_no_cited_files() {
    let authority = Authority::start(false, true).await;
    let (fixture, idp, auth) = agent_answer_fixture(&authority).await;
    let id = submitted(&fixture, "agent-answers").await;
    let (_, _, path) = cited_answer(&fixture, &authority, id).await;
    let human = reviewer_get(
        &fixture,
        &format!("{path}&accessProfile=reviewer"),
        "zone-a",
    )
    .await;
    assert_eq!(human.0, StatusCode::OK);
    assert_eq!(human.2, b"cited bytes");
    for (profile, token) in [
        ("agent-reader", agent_token(&idp.issuer(), 1, None)),
        ("task-reader", agent_token(&idp.issuer(), 2, Some(id))),
    ] {
        let agent = fixture
            .client_for(auth.authenticate(&idp.mint_token(token)).await.unwrap())
            .await;
        let before = fixture.audit_capture.entries().len();
        let (status, bytes) = agent_get(
            &agent,
            &format!("/v1/proposals/{id}/review-context?accessProfile={profile}&include=answers"),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{profile}: {}",
            String::from_utf8_lossy(&bytes)
        );
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["context"]["fields"], json!({"value":"After"}));
        assert!(
            value["context"].get("asks").is_none(),
            "{profile} received applicant answers"
        );
        assert!(!String::from_utf8_lossy(&bytes).contains("The requested statement"));
        assert!(
            !discloses_asks(&fixture.audit_capture.entries()[before..]),
            "{profile} was audited as disclosed answers"
        );
        let (status, bytes) = agent_get(&agent, &format!("{path}&accessProfile={profile}")).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{profile} downloaded a cited file"
        );
        assert!(!String::from_utf8_lossy(&bytes).contains("cited bytes"));
    }
    fixture.finish().await;
}

#[tokio::test]
async fn batch_review_context_carries_no_answers_and_records_no_ask_disclosure() {
    let authority = Authority::start(false, true).await;
    let (fixture, id, ask) = committed_answer(&authority, "batch-answers").await;
    let before = fixture.audit_capture.entries().len();
    let (status, _, bytes) = reviewer_get(
        &fixture,
        &format!("/v1/proposals/review-context?accessProfile=reviewer&ids={id}"),
        "zone-a",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["items"][0]["status"], "visible");
    let context = &value["items"][0]["context"]["context"];
    assert_eq!(context["fields"], json!({"value":"After"}));
    assert!(
        context.get("asks").is_none(),
        "the inbox batch carried answers"
    );
    assert!(!String::from_utf8_lossy(&bytes).contains("private-answer-not-in-outbound-request"));
    assert!(!discloses_asks(&fixture.audit_capture.entries()[before..]));
    let before = fixture.audit_capture.entries().len();
    let (status, _, bytes) = reviewer_get(
        &fixture,
        &format!("/v1/proposals/{id}/review-context?accessProfile=reviewer&include=answers"),
        "zone-a",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["context"]["asks"][0]["id"], ask.to_string());
    assert!(discloses_asks(&fixture.audit_capture.entries()[before..]));
    fixture.finish().await;
}

/// Revise the submitted Proposal `id` with `input` and submit it again,
/// returning the new submission version's stored create request.
async fn resubmit_with(
    fixture: &client_http::ClientFixture,
    id: Uuid,
    input: Value,
    key: &str,
) -> Value {
    let (_, headers, _) = request(
        fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let draft = request(
        fixture,
        "POST",
        &format!("/v1/proposals/{id}/revise"),
        Some(headers["etag"].to_str().unwrap()),
        Some(&format!("{key}-revise")),
        json!({"input": input}),
    )
    .await;
    assert_eq!(draft.0, StatusCode::OK, "{}", draft.2);
    let resubmitted = request(
        fixture,
        "POST",
        &format!("/v1/proposals/{id}/submit"),
        Some(draft.1["etag"].to_str().unwrap()),
        Some(&format!("{key}-submit")),
        json!({}),
    )
    .await;
    assert_eq!(resubmitted.0, StatusCode::OK, "{}", resubmitted.2);
    let version = resubmitted.2["submissionVersion"].as_i64().unwrap();
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT create_request,expected_submission_digest
             FROM registry_internal.registry_proposal_review_submissions
             WHERE proposal_id=$1 AND submission_version=$2",
            &[&id, &version],
        )
        .await
        .unwrap();
    let stored: Value = row.get(0);
    let create: ReviewCreateRequest = serde_json::from_value(stored.clone()).unwrap();
    assert_eq!(
        row.get::<_, String>(1),
        registry_review_client::submission_digest(PRODUCER, &create.subject.source, &create)
            .unwrap()
            .as_str(),
        "the stored digest covers the changed input names"
    );
    stored
}

/// Record that the review authority accepted submission `version` of `id`.
async fn accepted_by_the_authority(fixture: &client_http::ClientFixture, id: Uuid, version: i64) {
    let updated = fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET state='accepted',accepted_binding=jsonb_build_object(
                    'requestId',gen_random_uuid(),'submissionDigest',expected_submission_digest)
              WHERE proposal_id=$1 AND submission_version=$2",
            &[&id, &version],
        )
        .await
        .unwrap();
    assert_eq!(updated, 1);
}

/// The submission digest the review authority accepted for `version` of `id`.
async fn accepted_submission_digest(
    fixture: &client_http::ClientFixture,
    id: Uuid,
    version: i64,
) -> Value {
    fixture
        .database
        .admin
        .query_one(
            "SELECT accepted_binding->'submissionDigest'
               FROM registry_internal.registry_proposal_review_submissions
              WHERE proposal_id=$1 AND submission_version=$2",
            &[&id, &version],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
async fn a_resubmission_names_the_inputs_changed_since_the_reviewed_version() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "changed-inputs").await;
    let first: Value = fixture
        .database
        .admin
        .query_one(
            "SELECT create_request FROM registry_internal.registry_proposal_review_submissions
             WHERE proposal_id=$1 AND submission_version=1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        first.get("changedInputs").is_none(),
        "a first submission names no changed inputs"
    );
    let (_, _, prior) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let mut corrected = prior["input"].clone();
    corrected["value"] = json!("Corrected-value-canary");
    let unreviewed = resubmit_with(&fixture, id, corrected.clone(), "changed-inputs-2").await;
    assert!(
        unreviewed.get("changedInputs").is_none(),
        "no version reached the authority, so nothing narrows the change"
    );
    for request in [&first, &unreviewed] {
        assert!(
            request.get("comparedSubmissionDigest").is_none(),
            "nothing was compared: {request}"
        );
    }
    accepted_by_the_authority(&fixture, id, 1).await;
    let second = resubmit_with(&fixture, id, corrected.clone(), "changed-inputs-3").await;
    assert_eq!(second["changedInputs"], json!(["value"]));
    let first_accepted = accepted_submission_digest(&fixture, id, 1).await;
    assert_eq!(
        second["comparedSubmissionDigest"], first_accepted,
        "the names go with the accepted submission they were compared with"
    );
    assert!(
        !second.to_string().contains("Corrected-value-canary"),
        "names only, never values"
    );
    // Version 3 never reached the authority, so its latest review is still
    // version 1's and the change since then is named again.
    let undelivered = resubmit_with(&fixture, id, corrected.clone(), "changed-inputs-4").await;
    assert_eq!(undelivered["changedInputs"], json!(["value"]));
    assert_eq!(undelivered["comparedSubmissionDigest"], first_accepted);
    accepted_by_the_authority(&fixture, id, 4).await;
    let unchanged = resubmit_with(&fixture, id, corrected, "changed-inputs-5").await;
    assert_eq!(
        unchanged["changedInputs"],
        json!([]),
        "compared with the version the authority last accepted"
    );
    let fourth_accepted = accepted_submission_digest(&fixture, id, 4).await;
    assert_eq!(unchanged["comparedSubmissionDigest"], fourth_accepted);
    assert_ne!(
        first_accepted, fourth_accepted,
        "each submission has its own digest"
    );
    fixture.finish().await;
}

/// The input a test Proposal `id` holds now, with `value` corrected.
async fn corrected_input(fixture: &client_http::ClientFixture, id: Uuid, value: &str) -> Value {
    let (_, _, current) = request(
        fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let mut input = current["input"].clone();
    input["value"] = json!(value);
    input
}

#[tokio::test]
async fn a_resubmission_over_an_unreadable_or_erased_version_names_no_changed_inputs() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "unreadable-version").await;
    accepted_by_the_authority(&fixture, id, 1).await;
    let corrected = corrected_input(&fixture, id, "Corrected").await;
    let second = resubmit_with(&fixture, id, corrected.clone(), "unreadable-version-2").await;
    assert_eq!(second["changedInputs"], json!(["value"]));
    // The accepted version no longer decodes: Submit still succeeds and names
    // nothing, so the review starts again.
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_submissions
                SET snapshot=snapshot || '{\"retiredMember\":true}'::jsonb
              WHERE proposal_id=$1 AND submission_version=1",
            &[&id],
        )
        .await
        .unwrap();
    let unreadable = resubmit_with(&fixture, id, corrected.clone(), "unreadable-version-3").await;
    assert!(
        unreadable.get("changedInputs").is_none(),
        "an unreadable version narrows nothing: {unreadable}"
    );
    accepted_by_the_authority(&fixture, id, 3).await;
    let fourth = resubmit_with(&fixture, id, corrected.clone(), "unreadable-version-4").await;
    assert_eq!(fourth["changedInputs"], json!([]));
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_submissions
                SET snapshot=NULL,erased_at=transaction_timestamp()
              WHERE proposal_id=$1 AND submission_version=3",
            &[&id],
        )
        .await
        .unwrap();
    let erased = resubmit_with(&fixture, id, corrected.clone(), "unreadable-version-5").await;
    assert!(
        erased.get("changedInputs").is_none(),
        "an erased version narrows nothing: {erased}"
    );
    // Without the accepted submission's digest, the authority could not tell
    // what the names were compared with, so none are sent.
    accepted_by_the_authority(&fixture, id, 5).await;
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET accepted_binding='{}'::jsonb
              WHERE proposal_id=$1 AND submission_version=5",
            &[&id],
        )
        .await
        .unwrap();
    let unbound = resubmit_with(&fixture, id, corrected, "unreadable-version-6").await;
    for member in ["changedInputs", "comparedSubmissionDigest"] {
        assert!(
            unbound.get(member).is_none(),
            "an erased acceptance narrows nothing: {unbound}"
        );
    }
    fixture.finish().await;
}

#[tokio::test]
async fn a_resubmission_more_than_32_versions_after_the_accepted_one_names_no_changed_inputs() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "long-chain").await;
    accepted_by_the_authority(&fixture, id, 1).await;
    let corrected = corrected_input(&fixture, id, "Corrected").await;
    let mut last = Value::Null;
    for version in 2..=33 {
        last = resubmit_with(
            &fixture,
            id,
            corrected.clone(),
            &format!("long-chain-{version}"),
        )
        .await;
    }
    assert_eq!(
        last["changedInputs"],
        json!(["value"]),
        "32 versions after the accepted one are compared"
    );
    let beyond = resubmit_with(&fixture, id, corrected, "long-chain-34").await;
    assert!(
        beyond.get("changedInputs").is_none(),
        "a 33rd version is not compared: {beyond}"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn a_resubmission_over_a_moved_target_names_no_changed_inputs() {
    let authority = Authority::start(false, true).await;
    let mut source = answer_source();
    source["accessProfiles"]["clerk"]["permissions"]["records"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("patch"));
    source["recordTypes"]["target"]
        .as_object_mut()
        .unwrap()
        .remove("mutationPolicy");
    let fixture = answer_fixture_from_source(
        &authority,
        registry_breg::attachment_verification::AttachmentVerification::Disabled,
        source,
    )
    .await;
    let id = submitted(&fixture, "moved-target").await;
    accepted_by_the_authority(&fixture, id, 1).await;
    let (_, _, prior) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let input = prior["input"].clone();
    let target = input["target"].as_str().unwrap().to_owned();
    // Another write moves the target Record, so the same inputs now change
    // what the earlier stages saw: its revision and the value it replaces.
    let client = &fixture.http.client;
    let metadata = client.registry_contract(Some("clerk")).await.unwrap();
    let BRegDirectWrite::Patch(patch) = metadata
        .value
        .select_direct_write("records.target.patch", "clerk")
        .unwrap()
    else {
        panic!("direct Patch is selected");
    };
    let current = client
        .get_record(
            "targets",
            &target,
            &registry_breg_client::BRegRecordOptions::default(),
        )
        .await
        .unwrap();
    let etag = current.metadata.etag().expect("a Record read has an ETag");
    client
        .patch_record(
            &patch,
            target.parse().unwrap(),
            etag,
            &registry_breg_client::BRegPatchRequest::builder()
                .replace("name", json!("Moved-by-another-write"))
                .unwrap()
                .build()
                .unwrap(),
            &BRegIdempotencyKey::parse("moved-target-patch").unwrap(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    let resubmitted = resubmit_with(&fixture, id, input, "moved-target-2").await;
    assert!(
        resubmitted.get("changedInputs").is_none(),
        "unchanged inputs over a moved target do not narrow the change: {resubmitted}"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn a_human_reviewer_under_a_stale_binding_is_refused_the_previous_rounds_cited_file() {
    let authority = Authority::start(false, true).await;
    let fixture = answer_fixture(&authority).await;
    let id = submitted(&fixture, "stale-binding").await;
    let (_, _, path) = cited_answer(&fixture, &authority, id).await;
    let current = format!("{path}&accessProfile=reviewer");
    assert!(current.contains("submissionVersion=1"));
    assert_eq!(
        reviewer_get(&fixture, &current, "zone-a").await.0,
        StatusCode::OK
    );
    let (_, headers, prior) = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let draft = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/revise"),
        Some(headers["etag"].to_str().unwrap()),
        Some("stale-revise"),
        json!({"input":prior["input"]}),
    )
    .await;
    assert_eq!(draft.0, StatusCode::OK, "{}", draft.2);
    let resubmitted = request(
        &fixture,
        "POST",
        &format!("/v1/proposals/{id}/submit"),
        Some(draft.1["etag"].to_str().unwrap()),
        Some("stale-resubmit"),
        json!({}),
    )
    .await;
    assert_eq!(resubmitted.0, StatusCode::OK, "{}", resubmitted.2);
    assert_eq!(resubmitted.2["submissionVersion"], 2);
    // Accept the second round so the current binding is a live one.
    let row = fixture.database.admin.query_one("SELECT create_request,expected_policy,expected_submission_digest FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1 AND submission_version=2", &[&id]).await.unwrap();
    let request: ReviewCreateRequest = serde_json::from_value(row.get(0)).unwrap();
    let binding = ReviewRequestAccepted {
        request_id: Uuid::new_v4(),
        subject: request.subject,
        policy: serde_json::from_value(row.get(1)).unwrap(),
        submission_digest: registry_review_client::SubmissionDigest::parse(
            &row.get::<_, String>(2),
        )
        .unwrap(),
    };
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET state='accepted',accepted_binding=$2,next_result_poll_at=transaction_timestamp()+interval '1 hour' WHERE proposal_id=$1 AND submission_version=2", &[&id, &json!(binding)]).await.unwrap();
    let (status, _, bytes) = reviewer_get(
        &fixture,
        &format!("/v1/proposals/{id}/review-context?accessProfile=reviewer&include=answers"),
        "zone-a",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["submissionVersion"], 2);
    assert!(
        value["context"]
            .get("asks")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty),
        "the previous round's answers reached the current binding"
    );
    let (status, _, bytes) = reviewer_get(&fixture, &current, "zone-a").await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "old-version cited file was served"
    );
    assert!(!String::from_utf8_lossy(&bytes).contains("cited bytes"));
    fixture.finish().await;
}

fn caller_claims(
    principal: &str,
    kind: registry_platform_oidc::ActorKind,
) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        principal,
        BTreeSet::from(["proposal:manage".into()]),
        Some("registry-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string("zone-a").unwrap(),
        )]),
        kind,
    )
    .unwrap()
}

/// Neither the question text nor an `asks` member reached this caller.
fn assert_no_asks(value: &Value, who: &str) {
    assert!(value.get("asks").is_none(), "{who} received asks: {value}");
    assert!(
        !value.to_string().contains("Synthetic question"),
        "{who} received the question text"
    );
}

#[tokio::test]
async fn asks_reach_only_a_human_caller_who_may_answer_this_proposal() {
    use registry_platform_oidc::ActorKind;
    let authority = Authority::start(false, true).await;
    let (fixture, idp, auth) = agent_answer_fixture(&authority).await;
    let id = submitted(&fixture, "ask-holders").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    let owner = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(owner.2["asks"][0]["id"], ask.to_string(), "{}", owner.2);

    let mut service_token = agent_token(&idp.issuer(), 5, None);
    let fields = service_token.as_object_mut().unwrap();
    fields.remove("act");
    fields.insert("sub".into(), json!("service-caller"));
    fields.insert("registry_actor_kind".into(), json!("service"));
    fields.insert("scope".into(), json!("proposal:manage"));
    let service = auth
        .authenticate(&idp.mint_token(service_token))
        .await
        .unwrap();
    for (profile, claims) in [
        ("staff", caller_claims("staff-caller", ActorKind::Human)),
        ("status", caller_claims("status-caller", ActorKind::Human)),
        ("service", service.clone()),
    ] {
        let caller = || claims.clone();
        let get = request_as(
            &fixture,
            caller(),
            "GET",
            &format!("/v1/proposals/{id}?accessProfile={profile}"),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(get.0, StatusCode::OK, "{profile}: {}", get.2);
        assert_no_asks(&get.2, profile);
        let list = request_as(
            &fixture,
            caller(),
            "GET",
            &format!("/v1/proposals?accessProfile={profile}"),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(list.0, StatusCode::OK, "{profile}: {}", list.2);
        assert_eq!(list.2["items"].as_array().unwrap().len(), 1, "{profile}");
        assert_no_asks(&list.2["items"][0], profile);
    }
    let (_, headers, _) = request_as(
        &fixture,
        service.clone(),
        "GET",
        &format!("/v1/proposals/{id}?accessProfile=service"),
        None,
        None,
        Value::Null,
    )
    .await;
    let refused = request_as(
        &fixture,
        service,
        "POST",
        &format!("/v1/proposals/{id}/asks/{ask}/answer?accessProfile=service"),
        Some(headers["etag"].to_str().unwrap()),
        Some("service-answer"),
        json!({"text":"service answer"}),
    )
    .await;
    assert_eq!(refused.0, StatusCode::FORBIDDEN, "{}", refused.2);
    assert_eq!(refused.2["code"], "profile.not-authorized");

    let standing = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(agent_token(&idp.issuer(), 3, None)))
                .await
                .unwrap(),
        )
        .await;
    let (status, bytes) = agent_get(
        &standing,
        &format!("/v1/proposals/{id}?accessProfile=agent-reader"),
    )
    .await;
    assert!(
        !String::from_utf8_lossy(&bytes).contains("Synthetic question"),
        "standing agent: {status}"
    );
    if status == StatusCode::OK {
        assert_no_asks(&serde_json::from_slice(&bytes).unwrap(), "standing agent");
    }
    let mut token = agent_token(&idp.issuer(), 4, Some(id));
    token["registry_grant_bounds"] = json!({"type":"breg","permissions":[
        {"collection":format!("proposal:{id}"),"operations":["get","answer"]}]});
    let task = fixture
        .client_for(auth.authenticate(&idp.mint_token(token)).await.unwrap())
        .await;
    let response = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}/v1/proposals/{id}?accessProfile=task-answerer",
            task.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let etag = response.headers()["etag"].to_str().unwrap().to_owned();
    assert_no_asks(&response.json().await.unwrap(), "task agent");
    let answered = registry_platform_httputil::reqwest_client()
        .post(format!(
            "{}/v1/proposals/{id}/asks/{ask}/answer?accessProfile=task-answerer",
            task.base_url
        ))
        .header("content-type", "application/json")
        .header("if-match", etag)
        .header("idempotency-key", "task-agent-answer")
        .body(r#"{"text":"agent answer"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(answered.status().as_u16(), 403);
    assert_eq!(
        answered.json::<Value>().await.unwrap()["code"],
        "profile.not-authorized"
    );

    let (_, headers, _) = request_as(
        &fixture,
        caller_claims("staff-caller", ActorKind::Human),
        "GET",
        &format!("/v1/proposals/{id}?accessProfile=staff"),
        None,
        None,
        Value::Null,
    )
    .await;
    let cancelled = request_as(
        &fixture,
        caller_claims("staff-caller", ActorKind::Human),
        "POST",
        &format!("/v1/proposals/{id}/cancel?accessProfile=staff"),
        Some(headers["etag"].to_str().unwrap()),
        Some("staff-cancel"),
        json!({}),
    )
    .await;
    assert_eq!(cancelled.0, StatusCode::OK, "{}", cancelled.2);
    assert_no_asks(&cancelled.2, "staff command response");
    let owner = request(
        &fixture,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(owner.2["asks"][0]["id"], ask.to_string());
    assert!(
        owner.2["asks"][0].get("answer").is_none(),
        "a refused caller's answer was kept"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn a_human_reviewer_without_answer_reads_answers_only_through_the_review_context() {
    let authority = Authority::start(false, true).await;
    let (fixture, _idp, _auth) = agent_answer_fixture(&authority).await;
    let id = submitted(&fixture, "reviewer-get").await;
    let (ask, _, path) = cited_answer(&fixture, &authority, id).await;
    let (status, _, bytes) = reviewer_get(
        &fixture,
        &format!("/v1/proposals/{id}/review-context?accessProfile=review-staff&include=answers"),
        "zone-a",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let context: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(context["context"]["asks"][0]["id"], ask.to_string());
    assert_eq!(
        context["context"]["asks"][0]["answer"]["text"],
        "The requested statement"
    );
    let download = reviewer_get(
        &fixture,
        &format!("{path}&accessProfile=review-staff"),
        "zone-a",
    )
    .await;
    assert_eq!(download.0, StatusCode::OK);
    assert_eq!(download.2, b"cited bytes");
    let (status, _, bytes) = reviewer_get(
        &fixture,
        &format!("/v1/proposals/{id}?accessProfile=review-staff"),
        "zone-a",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let document: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(document.get("asks").is_none(), "{document}");
    assert!(!String::from_utf8_lossy(&bytes).contains("The requested statement"));
    fixture.finish().await;
}

#[tokio::test]
async fn a_form_want_discloses_only_the_cited_entry_in_live_review_context() {
    let authority = Authority::start(false, true).await;
    let mut source = answer_source();
    source["actions"]["correct-name"]["execution"]["proposal"]["additionalForms"] = json!({
        "household-details":{
            "inputs":[{"id":"household-size","type":"int64","required":true,"classification":"restricted"}]
        },
        "housing-details":{
            "inputs":[{"id":"rented","type":"boolean","required":true,"classification":"restricted"}]
        }
    });
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["readableForms"] = json!(["household-details", "housing-details"]);
    grant["writableForms"] = json!(["household-details", "housing-details"]);
    let fixture = answer_fixture_from_source(
        &authority,
        registry_breg::attachment_verification::AttachmentVerification::Disabled,
        source,
    )
    .await;
    let id = submitted(&fixture, "ask-form").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    let want = json!({"kind":"form","form":"household-details"});
    authority
        .state
        .asks
        .lock()
        .unwrap()
        .replies
        .get_mut(&ask)
        .unwrap()
        .1["wants"] = json!([want]);
    assert!(worker(&fixture, &authority).await.unwrap());

    let path = format!("/v1/proposals/{id}");
    let (status, headers, before) = request(&fixture, "GET", &path, None, None, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{before}");
    assert_eq!(before["asks"][0]["wants"], json!([want]));
    let mut etag = headers["etag"].to_str().unwrap().to_owned();
    let mut entries = Vec::new();
    for (form, key, input) in [
        (
            "housing-details",
            "wrong-form-entry",
            json!({"rented":true}),
        ),
        (
            "household-details",
            "uncited-form-entry",
            json!({"householdSize":7}),
        ),
        (
            "household-details",
            "cited-form-entry",
            json!({"householdSize":4}),
        ),
    ] {
        let (status, headers, value) = request(
            &fixture,
            "POST",
            &format!("{path}/additional-forms/{form}"),
            Some(&etag),
            Some(key),
            json!({"input":input}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let items = value["additionalForms"][form]["items"].as_array().unwrap();
        let entry = items.iter().find(|item| item["input"] == input).unwrap();
        entries.push(entry["id"].clone());
        etag = headers["etag"].to_str().unwrap().to_owned();
    }

    let answer_path = format!("{path}/asks/{ask}/answer");
    let mut concealed = Vec::new();
    for target in [id, Uuid::new_v4()] {
        let (status, _, mut problem) = request_as(
            &fixture,
            caller_claims("other-applicant", registry_platform_oidc::ActorKind::Human),
            "POST",
            &format!("/v1/proposals/{target}/asks/{ask}/answer"),
            Some(&etag),
            Some("hidden-form-answer"),
            json!({"formEntries":"malformed-canary"}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{problem}");
        assert_eq!(problem["code"], "resource.not-found", "{problem}");
        problem.as_object_mut().unwrap().remove("traceId");
        concealed.push(problem);
    }
    assert_eq!(concealed[0], concealed[1]);
    for text in [json!(null), json!(false), json!(1), json!([]), json!({})] {
        let (status, _, problem) = request(
            &fixture,
            "POST",
            &answer_path,
            Some(&etag),
            Some("answer-malformed-text"),
            json!({"text":text,"formEntries":[entries[2]]}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
        assert_eq!(problem["code"], "request.invalid", "{problem}");
        assert_eq!(problem["fieldPath"], "/text", "{problem}");
    }
    for (key, cited) in [
        ("missing-form", json!([])),
        ("answer-wrong-form", json!([entries[0]])),
        ("answer-form-wrong-type", json!("malformed-canary")),
        ("answer-form-wrong-id-type", json!([false])),
        ("answer-form-malformed-id", json!(["malformed-canary"])),
    ] {
        let (status, _, problem) = request(
            &fixture,
            "POST",
            &answer_path,
            Some(&etag),
            Some(key),
            json!({"text":"Additional details","formEntries":cited}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
        assert_eq!(problem["code"], "request.invalid", "{problem}");
        assert_eq!(problem["fieldPath"], "/formEntries", "{problem}");
    }
    let (status, _, after) = request(
        &fixture,
        "POST",
        &answer_path,
        Some(&etag),
        Some("form-answer"),
        json!({"formEntries":[entries[2]]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert_eq!(after["submissionVersion"], before["submissionVersion"]);
    assert_eq!(after["effectDigest"], before["effectDigest"]);
    assert_eq!(after["asks"][0]["state"], "answered");

    let (status, _, bytes) = reviewer_get(
        &fixture,
        &format!("{path}/review-context?accessProfile=reviewer&include=answers"),
        "zone-a",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let context: Value = serde_json::from_slice(&bytes).unwrap();
    let cited = context["context"]["asks"][0]["answer"]["formEntries"]
        .as_array()
        .unwrap();
    assert_eq!(cited.len(), 1);
    assert_eq!(cited[0]["id"], entries[2]);
    assert_eq!(cited[0]["input"], json!({"householdSize":4}));
    let retained_form_receipts: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_idempotency r
         JOIN registry_internal.registry_proposal_idempotency_links l USING(key_reference)
         WHERE l.proposal_id=$1 AND l.submission_version=1
           AND convert_from(r.response_body, 'UTF8')::jsonb ? 'formEntryId'",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(retained_form_receipts, 3);
    *authority.state.accepted.lock().unwrap() = Some(binding);
    let (_, headers, _) = request(&fixture, "GET", &path, None, None, Value::Null).await;
    let cancelled = request(
        &fixture,
        "POST",
        &format!("{path}/cancel"),
        headers["etag"].to_str().ok(),
        Some("cancel-form-review"),
        json!({}),
    )
    .await;
    assert_eq!(cancelled.0, StatusCode::OK, "{}", cancelled.2);
    worker(&fixture, &authority).await.unwrap();
    let (mut migration, migration_task) = fixture.database.connect_migration().await;
    let erasure = registry_breg::proposal_retention::erase_proposal_detail(
        &mut migration,
        &fixture.registry,
        registry_breg::proposal_retention::ProposalDetailErasureScope {
            action_id: "correct-name",
            proposal_id: id,
            submission_version: 1,
        },
    )
    .await
    .unwrap();
    assert_eq!(serde_json::to_value(erasure).unwrap()["formEntries"], 3);
    let row = fixture.database.admin.query_one(
        "SELECT (SELECT count(*) FROM registry_internal.registry_proposal_form_entries
                   WHERE proposal_id=$1 AND input IS NULL AND added_by IS NULL
                     AND detail_erased_at IS NOT NULL),
                (SELECT count(*) FROM registry_internal.registry_proposal_review_ask_form_entries
                   WHERE proposal_id=$1),
                (SELECT count(*) FROM registry_internal.registry_idempotency r
                 JOIN registry_internal.registry_proposal_idempotency_links l USING(key_reference)
                 WHERE l.proposal_id=$1 AND l.submission_version=1 AND r.response_body IS NOT NULL)",
        &[&id],
    ).await.unwrap();
    assert_eq!(row.get::<_, i64>(0), 3);
    assert_eq!(row.get::<_, i64>(1), 0);
    assert_eq!(row.get::<_, i64>(2), 0);
    drop(migration);
    migration_task.abort();
    fixture.finish().await;
}

/// A review-context field that shows an additional form serves its entries
/// to a person reading for themselves. A service reading through a profile
/// written for any kind is refused and receives no form value; agent,
/// service and task-grant profiles cannot hold the field at all
/// (`proposal_additional_forms.rs`).
#[tokio::test]
async fn a_form_context_field_serves_the_human_reviewer_and_refuses_a_non_person_reader() {
    let authority = Authority::start(false, true).await;
    let mut source = answer_source();
    let proposal = &mut source["actions"]["correct-name"]["execution"]["proposal"];
    proposal["additionalForms"] = json!({
        "household-details":{
            "inputs":[{"id":"household-size","type":"int64","required":true,"classification":"restricted"}]
        }
    });
    proposal["reviewContext"]["fields"]["household"] =
        json!({"type":"additional-form","form":"household-details"});
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["readableForms"] = json!(["household-details"]);
    grant["writableForms"] = json!(["household-details"]);
    source["accessProfiles"]["reviewer"]["permissions"]["proposals"][0]["readableContextFields"] =
        json!(["value", "household"]);
    // A profile written for any kind may hold the field; a service using it
    // still receives no form value.
    let mut any_kind = source["accessProfiles"]["reviewer"].clone();
    any_kind.as_object_mut().unwrap().remove("actorKind");
    source["accessProfiles"]["any-kind-reviewer"] = any_kind;
    let (fixture, _idp, _auth) =
        agent_answer_fixture_from_source(&authority, Arc::new(ActiveTaskGrant), source).await;
    let id = submitted(&fixture, "form-context").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let path = format!("/v1/proposals/{id}");
    let (status, headers, document) =
        request(&fixture, "GET", &path, None, None, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{document}");
    let (status, _, added) = request(
        &fixture,
        "POST",
        &format!("{path}/additional-forms/household-details"),
        Some(headers["etag"].to_str().unwrap()),
        Some("context-form-entry"),
        json!({"input":{"householdSize":6}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");

    let (status, _, bytes) = reviewer_get(
        &fixture,
        &format!("{path}/review-context?accessProfile=reviewer"),
        "zone-a",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let context: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        context["context"]["fields"]["household"][0]["input"],
        json!({"householdSize":6}),
        "{context}"
    );

    let service = VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        "review-service",
        BTreeSet::from(["proposal:review".into()]),
        Some("registry-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string("zone-a").unwrap(),
        )]),
        registry_platform_oidc::ActorKind::Service,
    )
    .unwrap();
    let (status, _, refused) = request_as(
        &fixture,
        service,
        "GET",
        &format!("{path}/review-context?accessProfile=any-kind-reviewer"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_ne!(status, StatusCode::OK, "{refused}");
    assert!(
        !refused.to_string().contains("householdSize"),
        "a service received a form value"
    );
    fixture.finish().await;
}

/// The answering project, whose Action registers a new Record at the place its
/// `target` reference input names. `allocation` gives the Record a generated
/// number issued at that time.
fn registration_source(allocation: Option<&str>) -> Value {
    let mut source = answer_source();
    let mut fields = vec![
        json!({"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"}),
        json!({"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"}),
        json!({"id":"place","type":"reference","target":"target","required":true,"classification":"internal"}),
    ];
    let action = &mut source["actions"]["correct-name"];
    if let Some(allocation) = allocation {
        fields.push(json!({"id":"number","type":"string","required":true,"maximumLength":64,"classification":"internal",
            "generate":{"type":"sequence","prefix":"REG-","minimumDigits":4,"scope":["jurisdiction"]}}));
        action["execution"]["proposal"]["allocateIdentifiers"] = json!(allocation);
    }
    action.as_object_mut().unwrap().remove("commitGuards");
    action["plan"] = json!({"type":"fixed","effects":[{"id":"register","target":{"recordType":"registration"},"operation":"create",
        "set":{"name":{"fromInput":"value"},"jurisdiction":{"value":"zone-a"},"place":{"fromInput":"target"}}}]});
    source["recordTypes"]["registration"] = json!({"primaryDataset":"directory","route":"registrations","mutationMode":"mutable","fields":fields});
    for profile in source["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .values_mut()
    {
        for kind in ["actions", "proposals"] {
            for grant in profile["permissions"][kind]
                .as_array_mut()
                .into_iter()
                .flatten()
            {
                grant["targets"].as_array_mut().unwrap().push(json!({"recordType":"registration",
                    "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}));
            }
        }
    }
    source
}

#[tokio::test]
async fn a_corrected_registration_names_its_changed_inputs_unless_submit_issues_its_number() {
    for (allocation, named) in [(None, true), (Some("apply"), true), (Some("submit"), false)] {
        let authority = Authority::start(false, true).await;
        let fixture = answer_fixture_from_source(
            &authority,
            registry_breg::attachment_verification::AttachmentVerification::Disabled,
            registration_source(allocation),
        )
        .await;
        let id = submitted(&fixture, "registration").await;
        let elsewhere = submitted(&fixture, "elsewhere").await;
        accepted_by_the_authority(&fixture, id, 1).await;
        let mut input = corrected_input(&fixture, id, "Corrected").await;
        let second = resubmit_with(&fixture, id, input.clone(), "registration-2").await;
        assert_eq!(
            second.get("changedInputs"),
            named.then(|| json!(["value"])).as_ref(),
            "{allocation:?}: a corrected value"
        );
        accepted_by_the_authority(&fixture, id, 2).await;
        // The place is a reference input that no effect targets and no guard
        // reads, so it is an input like any other.
        input["target"] = corrected_input(&fixture, elsewhere, "").await["target"].clone();
        let third = resubmit_with(&fixture, id, input, "registration-3").await;
        assert_eq!(
            third.get("changedInputs"),
            named.then(|| json!(["target"])).as_ref(),
            "{allocation:?}: a corrected reference"
        );
        fixture.finish().await;
    }
}

#[tokio::test]
async fn proposal_settlement_keeps_an_applicant_message_and_answer_under_their_own_keys() {
    use registry_breg_client::{
        BRegIdempotencyKey, BRegProposalAnswerRequest, BRegProposalDisposition,
        BRegProposalSettlement,
    };
    let authority = Authority::start(false, true).await;
    let mut source = answer_source();
    source["actions"]["correct-name"]["execution"]["proposal"]["messages"] = json!({});
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("message"));
    let fixture = answer_fixture_from_source(
        &authority,
        registry_breg::attachment_verification::AttachmentVerification::Disabled,
        source,
    )
    .await;
    let id = submitted(&fixture, "observed-ask").await;
    let binding = retained_binding(&fixture, id).await;
    accept(&fixture, id, &binding).await;
    let (ask, _) = announce(&authority, &binding);
    worker(&fixture, &authority).await.unwrap();
    let human = fixture.client_for(applicant()).await;
    let client = &human.client;
    let get = client
        .registry_contract(Some("clerk"))
        .await
        .unwrap()
        .value
        .select_proposal_get("clerk")
        .unwrap();
    let id_string = id.to_string();
    let watch = || client.observe_proposal_submission(&get, "correct-name", &id_string, 1);
    let observed = watch().await.unwrap().value;
    assert_eq!(observed.disposition, BRegProposalDisposition::OpenAsk);
    assert_eq!(observed.ask_id, Some(ask.to_string()));
    let other = fixture
        .http
        .client
        .registry_contract(Some("clerk"))
        .await
        .unwrap()
        .value
        .select_proposal_get("clerk")
        .unwrap();
    let hidden = fixture
        .http
        .client
        .observe_proposal_submission(&other, "correct-name", &id_string, 1)
        .await
        .unwrap()
        .value;
    assert_eq!(hidden.disposition, BRegProposalDisposition::Pending);
    assert_eq!(hidden.ask_id, None);
    let current = client.get_proposal(&get, &id_string).await.unwrap().value;
    let blocked = BRegIdempotencyKey::parse("prevent-message").unwrap();
    let late = client
        .prepare_proposal_message(&current, "Clarification", &blocked)
        .unwrap();
    assert!(matches!(
        client
            .settle_proposal_receipt(&get, &late, &blocked)
            .await
            .unwrap()
            .value,
        BRegProposalSettlement::Prevented
    ));
    assert!(client.execute_proposal(&late).await.is_err());
    let key = BRegIdempotencyKey::parse("message-only").unwrap();
    let message = client
        .prepare_proposal_message(&current, "Clarification", &key)
        .unwrap();
    let sent = client.execute_proposal(&message).await.unwrap().value;
    let answer_key = BRegIdempotencyKey::parse("answer-only").unwrap();
    let request = BRegProposalAnswerRequest {
        text: Some("Confirmed".to_owned()),
        additions: vec![],
        form_entries: vec![],
    };
    let blocked = BRegIdempotencyKey::parse("prevent-answer").unwrap();
    let late = client
        .prepare_proposal_answer(&sent, &ask.to_string(), &request, &blocked)
        .unwrap();
    assert!(matches!(
        client
            .settle_proposal_receipt(&get, &late, &blocked)
            .await
            .unwrap()
            .value,
        BRegProposalSettlement::Prevented
    ));
    assert!(client.execute_proposal(&late).await.is_err());
    let answer = client
        .prepare_proposal_answer(&sent, &ask.to_string(), &request, &answer_key)
        .unwrap();
    let after = client.execute_proposal(&answer).await.unwrap().value;
    assert_eq!(
        watch().await.unwrap().value.disposition,
        BRegProposalDisposition::Pending
    );
    for (attempt, k, original) in [(&message, &key, &sent), (&answer, &answer_key, &after)] {
        for receipt in [
            client.observe_proposal_receipt(&get, attempt, k).await,
            client.settle_proposal_receipt(&get, attempt, k).await,
        ] {
            let BRegProposalSettlement::Committed(held) = receipt.unwrap().value else {
                panic!("missing receipt")
            };
            assert_eq!(
                serde_json::to_value(held).unwrap(),
                serde_json::to_value(original).unwrap()
            );
        }
    }
    assert_eq!(after.messages().unwrap().count, 1);
    let answers: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_proposal_review_ask_answers",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(answers, 1);
    drop(human);
    fixture.finish().await;
}

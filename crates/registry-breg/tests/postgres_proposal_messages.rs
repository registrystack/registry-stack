// SPDX-License-Identifier: Apache-2.0

//! A Proposal whose Action declares `messages` carries one thread between
//! the party (its owner or subject) and the office. BReg stores the thread,
//! decides both sides' authority, and keeps the turn: an unread office
//! message makes it the party's turn without changing the status.
#![cfg(feature = "postgres-test")]
#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use axum::http::{HeaderMap, StatusCode};
use registry_breg::api::VerifiedRequestClaims;
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_platform_oidc::ActorKind;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

const CLERK: &str = "clerk-canary";
const CITIZEN: &str = "citizen-a-canary";
const NEIGHBOUR: &str = "citizen-b-canary";
const REVIEWER: &str = "reviewer-canary";
const OFFICER: &str = "officer-canary";

const QUESTION: &str = "Is a scanned copy enough?";
const ANSWER: &str = "A scan is enough.";

fn targets() -> Value {
    json!([{"recordType":"licence","rowBoundaries":"unrestricted"}])
}

fn source() -> Value {
    let policy =
        json!({"id":"licence-review","version":"1","digest":format!("sha256:{}","b".repeat(64))});
    let inputs = json!([
        {"id":"holder","type":"string","maximumLength":64,"required":true,"classification":"internal"},
        {"id":"statement","type":"string","maximumLength":64,"required":false,"classification":"internal"}]);
    let plan = json!({"type":"fixed","effects":[{"id":"issued","target":{"recordType":"licence"},"operation":"create",
        "set":{"holder":{"fromInput":"holder"},"statement":{"fromInput":"statement"}}}]});
    let review_free = |messages: Option<Value>| {
        let mut proposal = json!({"review":{"type":"none"},"application":{"mode":"manual"},"retention":{"mode":"retain"}});
        if let Some(messages) = messages {
            proposal["messages"] = messages;
        }
        json!({"execution":{"mode":"proposal","proposal":proposal},"inputs":inputs,"plan":plan})
    };
    let owner = |action: &str, operations: Value| {
        json!({"action":action,"party":"owner","operations":operations,
            "readableInputs":["holder","statement"],"writableInputs":["holder","statement"],"targets":targets()})
    };
    json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1alpha1","kind":"BRegProject",
        "project":{"id":"proposal-messages","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://proposal-messages.example.test"},
        "datasets":{"licences": {}},
        "reviewAuthorities":{"local-review": {"protocol":"id.registrystack.org/protocols/review/v1"}},
        "recordTypes":{
            "licence": {"route":"licences","primaryDataset":"licences","mutationMode":"mutable","classification":"internal",
                "batch":{"maximumItems":3,"maximumBytes":8192},
                "fields":[
                    {"id":"holder","type":"string","maximumLength":64,"required":true,"classification":"internal"},
                    {"id":"statement","type":"string","maximumLength":64,"required":false,"classification":"internal"}]}},
        "actions":{
            // Reviewed, with a declared subject and a small thread limit.
            "apply-for-licence": {"execution":{"mode":"proposal","proposal":{
                    "review":{"type":"required","authority":"local-review","source":"licence-test","policy":policy},
                    "application":{"mode":"manual"},"retention":{"mode":"operator-erase"},
                    "subject":{"input":"holder"},
                    "messages":{"maximumCount":4},
                    "reviewContext":{"id":"licence-context","fields":{"holder":{"type":"input","input":"holder"}}}}},
                "inputs":inputs,"plan":plan},
            // No review: an officer who applies by hand can still talk to the applicant (D6).
            "record-change": review_free(Some(json!({}))),
            // No thread.
            "quiet-change": review_free(None)},
        "accessProfiles":{
            "desk": {"principalClaim":"sub","requiredScopes":["licence:desk"],"actorKind":"human",
                "permissions":{
                    "actions":[{"action":"apply-for-licence","operations":["start"],"targets":targets()}],
                    "proposals":[{"action":"apply-for-licence","party":"owner","submitsFor":"anyone",
                        "operations":["get","list","edit","submit","revise","cancel","get-review-status"],
                        "readableInputs":["holder","statement"],"targets":targets()}]}},
            "citizen": {"principalClaim":"sub","requiredScopes":["licence:self"],"actorKind":"human",
                "permissions":{
                    "actions":[
                        {"action":"apply-for-licence","operations":["start"],"targets":targets()},
                        {"action":"record-change","operations":["start"],"targets":targets()},
                        {"action":"quiet-change","operations":["start"],"targets":targets()}],
                    "proposals":[
                        owner("apply-for-licence", json!(["get","list","edit","submit","revise","cancel","get-review-status","message"])),
                        {"action":"apply-for-licence","party":"subject",
                            "operations":["get","list","cancel","get-review-status","message"],
                            "readableInputs":["holder"],"targets":targets()},
                        owner("record-change", json!(["get","list","edit","submit","cancel","message"])),
                        owner("quiet-change", json!(["get","list","edit","submit","cancel"]))]}},
            // The usual reviewer: the review context and the thread, nothing else.
            "reviewer": {"principalClaim":"sub","requiredScopes":["licence:review"],"actorKind":"human",
                "permissions":{"proposals":[
                    {"action":"apply-for-licence","operations":["get-review-context","message"],
                        "readableContextFields":["holder"],"targets":targets()}]}},
            // Written for any actor kind: only the human test keeps a
            // service with a reviewer's grant out of the thread.
            "relay": {"principalClaim":"sub","requiredScopes":["licence:relay"],
                "permissions":{"proposals":[
                    {"action":"apply-for-licence","operations":["get-review-context","message"],
                        "readableContextFields":["holder"],"targets":targets()}]}},
            // The office side of the review-free Actions.
            "office": {"principalClaim":"sub","requiredScopes":["licence:office"],"actorKind":"human",
                "permissions":{
                    "records":[{"recordType":"licence","operations":["create","get"],
                        "readableFields":["holder","statement"],"writableFields":["holder","statement"],"rowBoundaries":"unrestricted"}],
                    "proposals":[
                        {"action":"record-change","operations":["get","list","apply","message"],
                            "readableInputs":["holder","statement"],"targets":targets()},
                        {"action":"quiet-change","operations":["get","list","apply"],
                            "readableInputs":["holder","statement"],"targets":targets()}]}}}
    })
}

fn compile(source: &Value) -> registry_breg::CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).expect("messages project compiles")
}

fn person(principal: &str, scope: &str, kind: ActorKind) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        principal,
        BTreeSet::from([scope.to_owned()]),
        Some("licence-portal".into()),
        BTreeMap::new(),
        kind,
    )
    .unwrap()
}

fn clerk() -> VerifiedRequestClaims {
    person(CLERK, "licence:desk", ActorKind::Human)
}

fn citizen(principal: &str) -> VerifiedRequestClaims {
    person(principal, "licence:self", ActorKind::Human)
}

fn reviewer() -> VerifiedRequestClaims {
    person(REVIEWER, "licence:review", ActorKind::Human)
}

fn officer() -> VerifiedRequestClaims {
    person(OFFICER, "licence:office", ActorKind::Human)
}

struct NoToken;
#[async_trait::async_trait]
impl registry_platform_httputil::TokenProvider for NoToken {
    async fn bearer_token(
        &self,
    ) -> Result<registry_platform_httputil::BearerToken, registry_platform_httputil::TokenError>
    {
        Err(registry_platform_httputil::TokenError::Unavailable)
    }
}

struct NoResult;
#[async_trait::async_trait]
impl registry_breg::review_store::ReviewResultSource for NoResult {
    async fn approved_evidence(
        &self,
        _authority: &str,
        _accepted: &registry_review_client::ReviewRequestAccepted,
    ) -> Result<
        registry_breg::review_integration::AcceptedReviewEvidence,
        registry_breg::mutation::MutationError,
    > {
        Err(registry_breg::mutation::MutationError::Unavailable)
    }
}

fn local_review() -> std::sync::Arc<registry_breg::review_store::ReviewAuthorityRegistry> {
    use registry_breg::review_store::{ReviewAuthorityClient, ReviewAuthorityRegistry};
    let client = registry_review_client::ReviewClient::new(
        registry_review_client::ReviewClientConfig::new_without_peer_policy(
            "http://127.0.0.1:9/".parse().unwrap(),
        ),
    )
    .unwrap();
    let authority = std::sync::Arc::new(
        ReviewAuthorityClient::new(
            "local-review".into(),
            client,
            std::sync::Arc::new(NoToken),
            "producer".into(),
            "proposal-producer".into(),
            7,
            None,
            None,
        )
        .unwrap(),
    );
    std::sync::Arc::new(
        ReviewAuthorityRegistry::new(BTreeMap::from([("local-review".into(), authority)])).unwrap(),
    )
}

async fn fixture() -> client_http::ClientFixture {
    client_http::ClientFixture::start_with_mutations(compile(&source()), officer(), |mutations| {
        mutations
            .with_proposal_review_substitute_for_test(local_review(), std::sync::Arc::new(NoResult))
    })
    .await
}

async fn request(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    method: &str,
    path: &str,
    etag: Option<&str>,
    key: Option<&str>,
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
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
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22)
        .await
        .unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, headers, value)
}

async fn get(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    id: Uuid,
) -> (StatusCode, Option<String>, Value) {
    let (status, headers, value) = request(
        fixture,
        caller,
        "GET",
        &format!("/v1/proposals/{id}"),
        None,
        None,
        Value::Null,
    )
    .await;
    let etag = headers
        .get("etag")
        .map(|etag| etag.to_str().unwrap().to_owned());
    (status, etag, value)
}

/// Run a Proposal command as `caller` against the caller's current ETag.
async fn command(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    id: Uuid,
    operation: &str,
    key: &str,
    body: Value,
) -> (StatusCode, Value) {
    let (status, etag, document) = get(fixture, caller.clone(), id).await;
    assert_eq!(status, StatusCode::OK, "{document}");
    let (status, _, value) = request(
        fixture,
        caller,
        "POST",
        &format!("/v1/proposals/{id}/{operation}"),
        etag.as_deref(),
        Some(key),
        body,
    )
    .await;
    (status, value)
}

async fn start(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    action: &str,
    input: Value,
    key: &str,
) -> Uuid {
    let (status, _, value) = request(
        fixture,
        caller,
        "POST",
        &format!("/v1/actions/{action}/proposals"),
        None,
        Some(key),
        json!({ "input": input }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    Uuid::parse_str(value["id"].as_str().unwrap()).unwrap()
}

/// A Proposal of `action` that `caller` filed naming `holder`, submitted.
async fn filed(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    action: &str,
    holder: &str,
    key: &str,
) -> Uuid {
    let id = start(
        fixture,
        caller.clone(),
        action,
        json!({"holder":holder,"statement":"Original statement"}),
        &format!("{key}-start"),
    )
    .await;
    let (status, value) = command(
        fixture,
        caller,
        id,
        "submit",
        &format!("{key}-submit"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    id
}

/// Write `text` to the thread as a caller who can Get the Proposal.
async fn write(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    profile: &str,
    id: Uuid,
    text: &str,
    key: &str,
) -> (StatusCode, HeaderMap, Value) {
    let (status, etag, document) = get(fixture, caller.clone(), id).await;
    assert_eq!(status, StatusCode::OK, "{document}");
    request(
        fixture,
        caller,
        "POST",
        &format!("/v1/proposals/{id}/messages?accessProfile={profile}"),
        etag.as_deref(),
        Some(key),
        json!({ "text": text }),
    )
    .await
}

async fn review_context(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    profile: &str,
    id: Uuid,
    include: &str,
) -> (StatusCode, Value) {
    let (status, _, value) = request(
        fixture,
        caller,
        "GET",
        &format!("/v1/proposals/{id}/review-context?accessProfile={profile}{include}"),
        None,
        None,
        Value::Null,
    )
    .await;
    (status, value)
}

async fn list(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    query: &str,
) -> Vec<Value> {
    let (status, _, page) = request(
        fixture,
        caller,
        "GET",
        &format!("/v1/proposals{query}"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    page["items"].as_array().unwrap().clone()
}

async fn mark_read(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    profile: &str,
    id: Uuid,
    through: &str,
) -> (StatusCode, Value) {
    let (status, _, value) = request(
        fixture,
        caller,
        "POST",
        &format!("/v1/proposals/{id}/messages/read?accessProfile={profile}"),
        None,
        None,
        json!({ "through": through }),
    )
    .await;
    (status, value)
}

/// A served message carries no officer name, pseudonym or sender reference.
fn assert_value_free_sender(item: &Value) {
    let keys = item
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let allowed = BTreeSet::from(["id", "from", "partyRole", "mine", "sentAt", "text"]);
    assert!(keys.is_subset(&allowed), "{item}");
    assert!(!item.to_string().contains(REVIEWER), "{item}");
    assert!(!item.to_string().contains(OFFICER), "{item}");
}

/// Return the current review round with changes requested, so the party has
/// the turn and Revise is open.
async fn request_changes(fixture: &client_http::ClientFixture, id: Uuid) {
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT create_request,expected_submission_digest FROM registry_internal.registry_proposal_review_submissions
             WHERE proposal_id=$1 ORDER BY submission_version DESC LIMIT 1",
            &[&id],
        )
        .await
        .unwrap();
    let create: registry_review_client::ReviewCreateRequest =
        serde_json::from_value(row.get(0)).unwrap();
    let accepted = registry_review_client::ReviewRequestAccepted {
        request_id: Uuid::new_v4(),
        subject: create.subject,
        policy: serde_json::from_value(json!({"id":"licence-review","version":"1","digest":format!("sha256:{}","b".repeat(64))})).unwrap(),
        submission_digest: serde_json::from_value(json!(row.get::<_, String>(1))).unwrap(),
    };
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions SET state='accepted',accepted_binding=$2
             WHERE proposal_id=$1 AND state<>'accepted'",
            &[&id, &serde_json::to_value(&accepted).unwrap()],
        )
        .await
        .unwrap();
    let now = chrono::Utc::now();
    let result = registry_review_client::ReviewResult {
        result_id: Uuid::new_v4(),
        request_id: accepted.request_id,
        subject: accepted.subject.clone(),
        policy: accepted.policy.clone(),
        submission_digest: accepted.submission_digest.clone(),
        status: serde_json::from_value(json!("changes-requested")).unwrap(),
        outcome: Some("changes-requested".to_owned()),
        public_reason: Some("Public reason for the applicant".to_owned()),
        result: None,
        completed_at: now - chrono::Duration::seconds(2),
        available_until: now + chrono::Duration::minutes(5),
    };
    let (mut migration, task) = fixture.database.connect_migration().await;
    let tx = migration.transaction().await.unwrap();
    registry_breg::review_store::reconcile_result(
        &tx,
        "local-review",
        &accepted,
        &result,
        &fixture.mutations,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    drop(migration);
    task.abort();
}

/// The first acceptance criterion of #2801, and the turn rule (D4): the
/// applicant writes, the reviewer reads it in the review context and answers
/// through `links.message`, and the applicant reads the answer with a
/// Proposal grant only.
#[tokio::test]
async fn the_applicant_and_the_reviewer_exchange_messages_and_an_unread_answer_is_the_partys_turn()
{
    let fixture = fixture().await;
    let id = filed(
        &fixture,
        citizen(CITIZEN),
        "apply-for-licence",
        CITIZEN,
        "exchange",
    )
    .await;
    let (_, before_etag, before) = get(&fixture, citizen(CITIZEN), id).await;
    let status_before = before["status"].clone();
    assert_ne!(before["turn"], "party", "{before}");
    assert_eq!(before["messages"]["count"], 0, "{before}");
    assert_eq!(
        before["messages"]["links"]["message"]["path"],
        format!("/v1/proposals/{id}/messages")
    );

    let (status, headers, written) = write(
        &fixture,
        citizen(CITIZEN),
        "citizen",
        id,
        QUESTION,
        "citizen-asks",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{written}");
    assert_ne!(
        headers.get("etag").map(|etag| etag.to_str().unwrap()),
        before_etag.as_deref()
    );
    let question = &written["messages"]["items"][0];
    assert_eq!(written["messages"]["count"], 1, "{written}");
    assert_eq!(question["from"], "party");
    assert_eq!(question["partyRole"], "owner");
    assert_eq!(question["mine"], true);
    assert_eq!(question["text"], QUESTION);
    // A party message is not the party's turn to read.
    assert_ne!(written["turn"], "party", "{written}");

    // The review-context read carries the thread only when asked.
    let (status, plain) = review_context(&fixture, reviewer(), "reviewer", id, "").await;
    assert_eq!(status, StatusCode::OK, "{plain}");
    assert!(plain["context"].get("messages").is_none(), "{plain}");
    let (status, context) =
        review_context(&fixture, reviewer(), "reviewer", id, "&include=messages").await;
    assert_eq!(status, StatusCode::OK, "{context}");
    let thread = &context["context"]["messages"];
    assert_eq!(thread["count"], 1, "{context}");
    assert_eq!(thread["unread"], 1, "{context}");
    assert_eq!(thread["items"][0]["text"], QUESTION);
    assert_eq!(thread["items"][0]["from"], "party");
    assert_eq!(thread["items"][0]["partyRole"], "owner");
    assert_eq!(thread["items"][0]["mine"], false);
    let link = &thread["links"]["message"];
    assert_eq!(link["method"], "POST");
    assert_eq!(link["path"], format!("/v1/proposals/{id}/messages"));
    assert_eq!(link["operation"], "message");

    // The reviewer holds no `get`: the answer returns the review context.
    let (status, answer_headers, answered) = request(
        &fixture,
        reviewer(),
        "POST",
        &format!("{}?accessProfile=reviewer", link["path"].as_str().unwrap()),
        link["ifMatch"].as_str(),
        Some("reviewer-answers"),
        json!({ "text": ANSWER }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    let official = &answered["context"]["messages"]["items"][0];
    assert_eq!(official["from"], "official", "{answered}");
    assert_eq!(official["mine"], true);
    assert!(official.get("partyRole").is_none(), "{official}");

    // The applicant reads the answer with a Proposal grant only. While it
    // is unread it is the party's turn; the status does not move.
    let (status, _, waiting) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::OK, "{waiting}");
    let messages = &waiting["messages"];
    assert_eq!(messages["count"], 2, "{waiting}");
    assert_eq!(messages["unread"], 1, "{waiting}");
    assert!(messages["lastSentAt"].is_string(), "{waiting}");
    let answer = &messages["items"][0];
    assert_eq!(answer["text"], ANSWER);
    assert_eq!(answer["from"], "official");
    assert_eq!(answer["mine"], false);
    for item in messages["items"].as_array().unwrap() {
        assert_value_free_sender(item);
    }
    assert_eq!(waiting["turn"], "party", "{waiting}");
    assert_eq!(waiting["status"], status_before, "{waiting}");
    let listed = list(&fixture, citizen(CITIZEN), "?turn=party").await;
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0]["id"], id.to_string());
    assert_eq!(listed[0]["messages"]["unread"], 1);
    assert_eq!(listed[0]["messages"]["count"], 2);
    assert!(
        listed[0]["messages"].get("items").is_none(),
        "{:?}",
        listed[0]
    );

    // Mark-read moves the party's side forward; repeating it changes nothing.
    let through = answer["id"].as_str().unwrap().to_owned();
    for _ in 0..2 {
        let (status, read) = mark_read(&fixture, citizen(CITIZEN), "citizen", id, &through).await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(read["messages"]["unread"], 0, "{read}");
        assert_ne!(read["turn"], "party", "{read}");
        assert_eq!(read["status"], status_before, "{read}");
    }
    assert!(list(&fixture, citizen(CITIZEN), "?turn=party")
        .await
        .is_empty());

    let (status, replay_headers, replay) = request(
        &fixture,
        reviewer(),
        "POST",
        &format!("{}?accessProfile=reviewer", link["path"].as_str().unwrap()),
        link["ifMatch"].as_str(),
        Some("reviewer-answers"),
        json!({"text":ANSWER}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay_headers["etag"], answer_headers["etag"]);
    assert_eq!(
        replay, answered,
        "the held review response is exact after mark-read"
    );

    let events = fixture
        .database
        .admin
        .query(
            "SELECT payload FROM registry_internal.registry_outbox
         WHERE event_type='proposal.messaged' ORDER BY record_revision",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        events.len(),
        2,
        "read markers and replays emit no message event"
    );
    for (event, side) in events.iter().zip(["party", "official"]) {
        let bytes: Vec<u8> = event.get(0);
        let wire: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(wire["data"]["messageFrom"], side);
        assert!(wire["data"].get("text").is_none());
        let serialized = String::from_utf8_lossy(&bytes);
        assert!(!serialized.contains(QUESTION) && !serialized.contains(ANSWER));
    }

    // The paged list returns newest first.
    let (status, _, page) = request(
        &fixture,
        citizen(CITIZEN),
        "GET",
        &format!("/v1/proposals/{id}/messages?accessProfile=citizen&limit=1"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().unwrap().len(), 1, "{page}");
    assert_eq!(page["items"][0]["text"], ANSWER);
    let cursor = page["nextCursor"]
        .as_str()
        .expect("a second page")
        .to_owned();
    let (status, _, rest) = request(
        &fixture,
        citizen(CITIZEN),
        "GET",
        &format!("/v1/proposals/{id}/messages?accessProfile=citizen&limit=1&after={cursor}"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rest}");
    assert_eq!(rest["items"][0]["text"], QUESTION);
    assert!(rest.get("nextCursor").is_none() || rest["nextCursor"].is_null());

    // The batch read the task inbox uses carries counts and never text.
    let (status, _, batch) = request(
        &fixture,
        reviewer(),
        "GET",
        &format!("/v1/proposals/review-context?ids={id}&accessProfile=reviewer"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{batch}");
    let summary = &batch["items"][0]["context"]["context"]["messages"];
    assert_eq!(summary["count"], 2, "{batch}");
    assert!(summary["lastSentAt"].is_string(), "{batch}");
    assert!(summary.get("items").is_none(), "{batch}");
    let served = batch.to_string();
    assert!(!served.contains(QUESTION) && !served.contains(ANSWER));

    // Text never reaches audit.
    let audit = serde_json::to_string(&fixture.audit_capture.entries()).unwrap();
    assert!(!audit.contains(QUESTION) && !audit.contains(ANSWER));
    fixture.finish().await;
}

/// The party is the owner or the subject. Both post and read; a neighbour
/// with the same profile learns nothing on any thread route.
#[tokio::test]
async fn the_owner_and_the_subject_post_and_read_and_a_neighbour_gets_not_found() {
    let fixture = fixture().await;
    let id = filed(
        &fixture,
        clerk(),
        "apply-for-licence",
        CITIZEN,
        "desk-files",
    )
    .await;

    let (status, _, written) = write(
        &fixture,
        citizen(CITIZEN),
        "citizen",
        id,
        "Filed for me: what happens next?",
        "subject-writes",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{written}");
    assert_eq!(written["partyRole"], "subject");
    let item = &written["messages"]["items"][0];
    assert_eq!(item["from"], "party");
    assert_eq!(item["partyRole"], "subject");
    assert_eq!(item["mine"], true);

    let (status, context) =
        review_context(&fixture, reviewer(), "reviewer", id, "&include=messages").await;
    assert_eq!(status, StatusCode::OK, "{context}");
    assert_eq!(
        context["context"]["messages"]["items"][0]["partyRole"],
        "subject"
    );
    let link = context["context"]["messages"]["links"]["message"].clone();
    let (status, _, answered) = request(
        &fixture,
        reviewer(),
        "POST",
        &format!("{}?accessProfile=reviewer", link["path"].as_str().unwrap()),
        link["ifMatch"].as_str(),
        Some("reviewer-answers-subject"),
        json!({ "text": ANSWER }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    let (status, _, followed) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::OK, "{followed}");
    assert_eq!(followed["messages"]["items"][0]["text"], ANSWER);
    assert_eq!(followed["messages"]["unread"], 1);

    // The clerk owns the Proposal through a grant without `message`: no
    // member, and the write is refused by name, not concealed.
    let (status, etag, filer) = get(&fixture, clerk(), id).await;
    assert_eq!(status, StatusCode::OK, "{filer}");
    assert!(filer.get("messages").is_none(), "{filer}");
    let (status, _, refused) = request(
        &fixture,
        clerk(),
        "POST",
        &format!("/v1/proposals/{id}/messages?accessProfile=desk"),
        etag.as_deref(),
        Some("clerk-writes"),
        json!({"text":"From the desk"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "profile.not-authorized");

    // A neighbour gets 404 on every thread route.
    let neighbour_routes = [
        (
            "POST",
            format!("/v1/proposals/{id}/messages?accessProfile=citizen"),
            Some("\"breg-proposal-guess\""),
            Some("neighbour-writes"),
            json!({"text":"Guess"}),
        ),
        (
            "GET",
            format!("/v1/proposals/{id}/messages?accessProfile=citizen"),
            None,
            None,
            Value::Null,
        ),
        (
            "POST",
            format!("/v1/proposals/{id}/messages/read?accessProfile=citizen"),
            None,
            None,
            json!({"through": Uuid::new_v4()}),
        ),
    ];
    for (method, path, etag, key, body) in neighbour_routes {
        let (status, _, concealed) =
            request(&fixture, citizen(NEIGHBOUR), method, &path, etag, key, body).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{method} {path}: {concealed}"
        );
        assert_eq!(concealed["code"], "resource.not-found", "{concealed}");
    }
    let (status, _, _) = get(&fixture, citizen(NEIGHBOUR), id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for item in list(&fixture, citizen(NEIGHBOUR), "").await {
        assert_ne!(item["id"], id.to_string());
    }
    fixture.finish().await;
}

/// D6: an Action without review carries a thread. The office talks to the
/// applicant and applies by hand; applying closes the thread for writes and
/// leaves it readable.
#[tokio::test]
async fn messages_need_no_review_and_close_for_writes_when_the_request_is_applied() {
    let fixture = fixture().await;
    let id = filed(
        &fixture,
        citizen(CITIZEN),
        "record-change",
        CITIZEN,
        "review-free",
    )
    .await;
    let (status, _, written) = write(
        &fixture,
        citizen(CITIZEN),
        "citizen",
        id,
        QUESTION,
        "review-free-asks",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{written}");

    let (status, _, office_view) = get(&fixture, officer(), id).await;
    assert_eq!(status, StatusCode::OK, "{office_view}");
    assert_eq!(office_view["messages"]["items"][0]["text"], QUESTION);
    assert_eq!(office_view["messages"]["items"][0]["from"], "party");
    assert!(office_view.get("partyRole").is_none(), "{office_view}");
    let (status, _, answered) = write(
        &fixture,
        officer(),
        "office",
        id,
        ANSWER,
        "review-free-answers",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    assert_eq!(answered["messages"]["items"][0]["from"], "official");

    let (_, _, waiting) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(waiting["messages"]["unread"], 1, "{waiting}");
    assert_eq!(waiting["turn"], "party", "{waiting}");

    let apply = json!({"submissionVersion":waiting["submissionVersion"],"effectDigest":waiting["effectDigest"]});
    let (status, applied) = command(&fixture, officer(), id, "apply", "apply", apply).await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    let (status, _, refused) = write(
        &fixture,
        citizen(CITIZEN),
        "citizen",
        id,
        "One more thing",
        "after-apply",
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{refused}");
    assert_eq!(refused["code"], "precondition.failed");
    let (status, _, closed) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["messages"]["count"], 2, "{closed}");
    assert!(
        closed["messages"]["links"]["message"]
            .to_string()
            .contains("already-applied"),
        "{closed}"
    );
    let (status, _, page) = request(
        &fixture,
        citizen(CITIZEN),
        "GET",
        &format!("/v1/proposals/{id}/messages?accessProfile=citizen"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().unwrap().len(), 2, "{page}");
    fixture.finish().await;
}

#[tokio::test]
async fn an_action_without_messages_serves_no_thread() {
    let fixture = fixture().await;
    let id = filed(&fixture, citizen(CITIZEN), "quiet-change", CITIZEN, "quiet").await;
    let (status, etag, document) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::OK, "{document}");
    assert!(document.get("messages").is_none(), "{document}");
    for (method, path, etag, key, body) in [
        (
            "POST",
            format!("/v1/proposals/{id}/messages?accessProfile=citizen"),
            etag.as_deref(),
            Some("quiet-writes"),
            json!({"text": QUESTION}),
        ),
        (
            "GET",
            format!("/v1/proposals/{id}/messages?accessProfile=citizen"),
            None,
            None,
            Value::Null,
        ),
        (
            "POST",
            format!("/v1/proposals/{id}/messages/read?accessProfile=citizen"),
            None,
            None,
            json!({"through": Uuid::new_v4()}),
        ),
    ] {
        let (status, _, value) =
            request(&fixture, citizen(CITIZEN), method, &path, etag, key, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {value}");
    }
    // The route exists for Actions that declare a thread, so the refusal
    // above is the declaration's, not a missing route's.
    let threaded = filed(
        &fixture,
        citizen(CITIZEN),
        "record-change",
        CITIZEN,
        "threaded",
    )
    .await;
    let (status, _, value) = request(
        &fixture,
        citizen(CITIZEN),
        "GET",
        &format!("/v1/proposals/{threaded}/messages?accessProfile=citizen"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    fixture.finish().await;
}

/// Read and write take the human test, whatever the grant says.
#[tokio::test]
async fn only_a_person_acting_for_themselves_reads_or_writes_the_thread() {
    let fixture = fixture().await;
    let id = filed(
        &fixture,
        citizen(CITIZEN),
        "apply-for-licence",
        CITIZEN,
        "people-only",
    )
    .await;
    let (status, _, written) = write(
        &fixture,
        citizen(CITIZEN),
        "citizen",
        id,
        QUESTION,
        "people-only-asks",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{written}");
    let relay = |kind| person("relay-canary", "licence:relay", kind);

    // A human under the any-kind profile is admitted.
    let (status, context) = review_context(
        &fixture,
        relay(ActorKind::Human),
        "relay",
        id,
        "&include=messages",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{context}");
    assert_eq!(context["context"]["messages"]["items"][0]["text"], QUESTION);
    let link = context["context"]["messages"]["links"]["message"].clone();

    // A service with the same grant neither reads nor writes.
    let (status, context) = review_context(
        &fixture,
        relay(ActorKind::Service),
        "relay",
        id,
        "&include=messages",
    )
    .await;
    assert!(
        status != StatusCode::OK || context["context"].get("messages").is_none(),
        "{context}"
    );
    assert!(!context.to_string().contains(QUESTION), "{context}");
    let (status, _, refused) = request(
        &fixture,
        relay(ActorKind::Service),
        "POST",
        &format!("/v1/proposals/{id}/messages?accessProfile=relay"),
        link["ifMatch"].as_str(),
        Some("service-writes"),
        json!({"text":"Automated"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "profile.not-authorized");
    let (status, _, page) = request(
        &fixture,
        relay(ActorKind::Service),
        "GET",
        &format!("/v1/proposals/{id}/messages?accessProfile=relay"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{page}");
    fixture.finish().await;
}

#[tokio::test]
async fn the_thread_refuses_stale_writes_replays_keys_checks_text_and_stops_at_its_limit() {
    let fixture = fixture().await;
    let id = filed(
        &fixture,
        citizen(CITIZEN),
        "apply-for-licence",
        CITIZEN,
        "limits",
    )
    .await;
    let (_, stale, _) = get(&fixture, citizen(CITIZEN), id).await;
    let path = format!("/v1/proposals/{id}/messages?accessProfile=citizen");
    let (status, _, first) = request(
        &fixture,
        citizen(CITIZEN),
        "POST",
        &path,
        stale.as_deref(),
        Some("first"),
        json!({ "text": QUESTION }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");

    // A replayed key returns the stored response; a new key on the old
    // ETag is refused.
    let (status, _, replayed) = request(
        &fixture,
        citizen(CITIZEN),
        "POST",
        &path,
        stale.as_deref(),
        Some("first"),
        json!({ "text": QUESTION }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed, first);
    let (status, _, refused) = request(
        &fixture,
        citizen(CITIZEN),
        "POST",
        &path,
        stale.as_deref(),
        Some("second-on-stale"),
        json!({"text":"Stale"}),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{refused}");
    assert_eq!(refused["code"], "precondition.failed");

    for (text, key) in [
        (String::new(), "empty"),
        ("a".repeat(2001), "too-long"),
        ("Bell \u{0007}".to_owned(), "control"),
        ("Reordered \u{202E}txet".to_owned(), "reordering"),
    ] {
        let (status, _, refused) =
            write(&fixture, citizen(CITIZEN), "citizen", id, &text, key).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{key}: {refused}");
        assert_eq!(refused["code"], "request.invalid", "{key}");
        assert_eq!(refused["fieldPath"], "/text", "{key}: {refused}");
    }

    // Markup is stored and returned byte for byte; 2,000 bytes fit.
    let markup = "<b>bold</b> & <script>alert(1)</script>";
    let (status, _, stored) =
        write(&fixture, citizen(CITIZEN), "citizen", id, markup, "markup").await;
    assert_eq!(status, StatusCode::OK, "{stored}");
    assert_eq!(stored["messages"]["items"][0]["text"], markup);
    let full = "\u{e9}".repeat(1000);
    let (status, _, value) = write(&fixture, citizen(CITIZEN), "citizen", id, &full, "full").await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (status, _, value) = write(&fixture, citizen(CITIZEN), "citizen", id, "Four", "four").await;
    assert_eq!(status, StatusCode::OK, "{value}");

    // The Action allows four messages.
    let (status, _, limited) =
        write(&fixture, citizen(CITIZEN), "citizen", id, "Five", "five").await;
    assert_eq!(status, StatusCode::CONFLICT, "{limited}");
    assert_eq!(limited["code"], "proposal.message-limit-reached");
    let (_, _, document) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(document["messages"]["count"], 4, "{document}");
    assert!(
        document["messages"]["links"]["message"]
            .to_string()
            .contains("limit-reached"),
        "{document}"
    );
    fixture.finish().await;
}

/// The thread belongs to the Proposal, not to a review round.
#[tokio::test]
async fn the_thread_stays_open_across_revise_and_the_next_round_reads_all_of_it() {
    let fixture = fixture().await;
    let id = filed(
        &fixture,
        citizen(CITIZEN),
        "apply-for-licence",
        CITIZEN,
        "rounds",
    )
    .await;
    let (status, _, value) = write(
        &fixture,
        citizen(CITIZEN),
        "citizen",
        id,
        "Round one question",
        "round-one",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    request_changes(&fixture, id).await;
    let (status, revised) = command(
        &fixture,
        citizen(CITIZEN),
        id,
        "revise",
        "revise",
        json!({"input":{"holder":CITIZEN,"statement":"Revised"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revised}");
    let (status, _, value) = write(
        &fixture,
        citizen(CITIZEN),
        "citizen",
        id,
        "What exactly is wrong?",
        "between-rounds",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (status, value) = command(
        &fixture,
        citizen(CITIZEN),
        id,
        "submit",
        "resubmit",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (status, context) =
        review_context(&fixture, reviewer(), "reviewer", id, "&include=messages").await;
    assert_eq!(status, StatusCode::OK, "{context}");
    assert_eq!(context["submissionVersion"], 2, "{context}");
    let texts = context["context"]["messages"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["text"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        texts,
        ["What exactly is wrong?", "Round one question"],
        "{context}"
    );
    let before: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_idempotency r
         JOIN registry_internal.registry_proposal_idempotency_links l USING(key_reference)
         WHERE l.proposal_id=$1 AND l.submission_version=2
           AND position('Round one question' in convert_from(r.response_body,'UTF8')) > 0",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(before > 0);
    let (mut client, task) = fixture.database.connect_migration().await;
    let erased = registry_breg::proposal_retention::erase_proposal_detail(
        &mut client,
        &fixture.registry,
        registry_breg::proposal_retention::ProposalDetailErasureScope {
            action_id: "apply-for-licence",
            proposal_id: id,
            submission_version: 1,
        },
    )
    .await
    .unwrap();
    assert_eq!(erased.messages, 1);
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT
            (SELECT count(*) FROM registry_internal.registry_proposal_messages
              WHERE proposal_id=$1 AND submission_version=1 AND text IS NULL AND sent_by IS NULL
                AND detail_erased_at IS NOT NULL),
            (SELECT count(*) FROM registry_internal.registry_proposal_messages
              WHERE proposal_id=$1 AND submission_version=2 AND text='What exactly is wrong?'),
            (SELECT count(*) FROM registry_internal.registry_idempotency r
             JOIN registry_internal.registry_proposal_idempotency_links l USING(key_reference)
             WHERE l.proposal_id=$1 AND l.submission_version=2
               AND position('Round one question' in convert_from(r.response_body,'UTF8')) > 0)",
            &[&id],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 1);
    assert_eq!(row.get::<_, i64>(1), 1);
    assert_eq!(row.get::<_, i64>(2), 0);
    drop(client);
    task.abort();
    fixture.finish().await;
}

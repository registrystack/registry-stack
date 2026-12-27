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
        if messages
            .as_ref()
            .is_some_and(|messages| messages.get("automatic").is_some())
        {
            proposal["application"] = json!({"mode":"automatic","maximumAttempts":3});
        }
        let messages = messages.map(|mut messages| {
            messages.as_object_mut().unwrap().remove("automatic");
            messages
        });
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
        "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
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
            "automatic-change": review_free(Some(json!({"automatic":true}))),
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
                        {"action":"automatic-change","operations":["start"],"targets":targets()},
                        {"action":"quiet-change","operations":["start"],"targets":targets()}],
                    "proposals":[
                        owner("apply-for-licence", json!(["get","list","edit","submit","revise","cancel","get-review-status","message"])),
                        {"action":"apply-for-licence","party":"subject",
                            "operations":["get","list","cancel","get-review-status","message"],
                            "readableInputs":["holder"],"targets":targets()},
                        owner("record-change", json!(["get","list","edit","submit","cancel","message"])),
                        owner("automatic-change", json!(["get","list","edit","submit","cancel","message"])),
                        owner("quiet-change", json!(["get","list","edit","submit","cancel"]))]}},
            // The usual reviewer: the review context and the thread, nothing else.
            "reviewer": {"principalClaim":"sub","requiredScopes":["licence:review"],"actorKind":"human",
                "permissions":{"proposals":[
                    {"action":"apply-for-licence","operations":["get-review-context","message"],
                        "readableContextFields":["holder"],"targets":targets()}]}},
            "owner-review": {"principalClaim":"sub","requiredScopes":["licence:self"],"actorKind":"human",
                "permissions":{"proposals":[
                    {"action":"apply-for-licence","party":"owner","operations":["get-review-context","message"],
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
                        {"action":"automatic-change","operations":["get","list","message"],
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

/// Each command link's name and availability, apart from the thread's own.
fn offered(document: &Value) -> BTreeMap<String, Value> {
    document["links"]
        .as_object()
        .map(|links| {
            links
                .iter()
                .map(|(name, link)| {
                    let mut availability = link["availability"].clone();
                    if let Some(availability) = availability.as_object_mut() {
                        availability.remove("observedRevision");
                    }
                    (name.clone(), availability)
                })
                .collect()
        })
        .unwrap_or_default()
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
    decide(fixture, id, "changes-requested").await;
}

/// Record the review authority's `outcome` for the current round.
async fn decide(fixture: &client_http::ClientFixture, id: Uuid, outcome: &str) {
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
        status: serde_json::from_value(json!(outcome)).unwrap(),
        outcome: Some(outcome.to_owned()),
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
    assert!(before["messages"].get("lastSentAt").is_none(), "{before}");
    assert_eq!(
        before["messages"]["links"]["message"]["path"],
        format!("/v1/proposals/{id}/messages")
    );
    for operation in ["markRead", "list"] {
        let link = &before["messages"]["links"][operation];
        assert!(link.get("ifMatch").is_none(), "{link}");
        let availability = &link["availability"];
        assert_eq!(availability["available"], true, "{availability}");
        assert!(availability.get("reason").is_none(), "{availability}");
        assert!(availability.get("recovery").is_none(), "{availability}");
    }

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
    assert!(thread.get("readerSide").is_none(), "{context}");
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
    // Every offered command keeps its availability.
    assert_eq!(
        offered(&waiting),
        offered(&before),
        "an unread message changed what the party may do"
    );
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

    // The inbox batch reports the position that supplied the unread count.
    // Neither side has marked the other side's message as read.
    for (caller, profile, side) in [
        (reviewer(), "reviewer", "official"),
        (citizen(CITIZEN), "owner-review", "party"),
    ] {
        let (status, _, batch) = request(
            &fixture,
            caller,
            "GET",
            &format!("/v1/proposals/review-context?ids={id}&accessProfile={profile}"),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{batch}");
        let summary = &batch["items"][0]["context"]["context"]["messages"];
        assert_eq!(summary["count"], 2, "{batch}");
        assert_eq!(summary["unread"], 1, "{batch}");
        assert_eq!(summary["readerSide"], side, "{batch}");
        assert!(summary["lastSentAt"].is_string(), "{batch}");
        assert!(summary.get("items").is_none(), "{batch}");
        assert!(summary.get("links").is_none(), "{batch}");
        let served = batch.to_string();
        assert!(!served.contains(QUESTION) && !served.contains(ANSWER));
    }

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
    let encoded_cursor: String = cursor.bytes().map(|byte| format!("%{byte:02X}")).collect();
    let (status, _, rest) = request(
        &fixture,
        citizen(CITIZEN),
        "GET",
        &format!("/v1/proposals/{id}/messages?accessProfile=citizen&%6Cimit=%2B1&%63ursor={encoded_cursor}"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rest}");
    assert_eq!(rest["items"][0]["text"], QUESTION);
    assert!(rest.get("nextCursor").is_none() || rest["nextCursor"].is_null());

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

#[tokio::test]
async fn thread_page_faults_follow_visibility_and_are_audited() {
    let fixture = fixture().await;
    let id = filed(
        &fixture,
        citizen(CITIZEN),
        "apply-for-licence",
        CITIZEN,
        "page-faults",
    )
    .await;
    let unknown = Uuid::new_v4();
    for (query, code, location) in [
        ("limit=1&%6Cimit=2", "request.invalid", "limit"),
        ("limit=1&limit=2", "request.invalid", "limit"),
        ("limit=%GG", "request.invalid", "limit"),
        ("limit=0", "request.invalid", "limit"),
        ("limit=51", "request.invalid", "limit"),
        ("cursor=01", "query.cursor-invalid", "cursor"),
        ("cursor=%2B1", "query.cursor-invalid", "cursor"),
        ("cursor=1&%63ursor=2", "request.invalid", "cursor"),
        ("cursor=opaque-canary", "query.cursor-invalid", "cursor"),
        ("cursor=1&after=opaque-canary", "query.invalid", "query"),
        ("cursor=1&%61fter=%GG", "query.invalid", "query"),
        ("malformed-canary", "query.invalid", "query"),
    ] {
        let path = |id| format!("/v1/proposals/{id}/messages?{query}&accessProfile=citizen");
        let concealed = |mut body: Value| {
            body.as_object_mut().unwrap().remove("traceId");
            body
        };
        let (status, _, hidden) = request(
            &fixture,
            citizen(NEIGHBOUR),
            "GET",
            &path(id),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{query}: {hidden}");
        let (status, _, missing) = request(
            &fixture,
            citizen(NEIGHBOUR),
            "GET",
            &path(unknown),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{query}: {missing}");
        assert_eq!(hidden["code"], "resource.not-found");
        assert_eq!(concealed(hidden), concealed(missing));

        let audit_start = fixture.audit_capture.entries().len();
        let (status, _, fault) = request(
            &fixture,
            citizen(CITIZEN),
            "GET",
            &path(id),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {fault}");
        assert_eq!(fault["code"], code, "{query}: {fault}");
        assert_eq!(fault["fieldPath"], location, "{query}: {fault}");
        assert!(!fault.to_string().contains("canary"), "{fault}");
        let entries = fixture.audit_capture.entries();
        let entries = &entries[audit_start..];
        assert!(
            entries.iter().any(|entry| {
                let record = &entry["record"];
                record["traceId"] == fault["traceId"]
                    && record["phase"] == "refusal"
                    && record["operationId"] == "proposals.apply-for-licence.message"
                    && record["selectedAccessProfile"] == "citizen"
            }),
            "{entries:?}"
        );
        let audit = serde_json::to_string(entries).unwrap();
        assert!(!audit.contains("opaque-canary") && !audit.contains("malformed-canary"));
    }
    let (_, etag, _) = get(&fixture, citizen(CITIZEN), id).await;
    for (suffix, location) in [("", "/text"), ("/read", "/through")] {
        let (status, _, fault) = request(
            &fixture,
            citizen(CITIZEN),
            "POST",
            &format!("/v1/proposals/{id}/messages{suffix}?accessProfile=citizen"),
            etag.as_deref(),
            Some("missing-thread-body-member"),
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{fault}");
        assert_eq!(fault["code"], "request.invalid", "{fault}");
        assert_eq!(fault["fieldPath"], location, "{fault}");
    }
    fixture.audit_capture.fail_after(0);
    let (status, _, fault) = request(
        &fixture,
        citizen(CITIZEN),
        "GET",
        &format!("/v1/proposals/{id}/messages?accessProfile=citizen&limit=1&limit=2"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{fault}");
    assert!(fault.get("fieldPath").is_none(), "{fault}");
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
    let (_, etag, _) = get(&fixture, officer(), id).await;
    let path = format!("/v1/proposals/{id}/apply");
    let (status, applied_headers, applied) = request(
        &fixture,
        officer(),
        "POST",
        &path,
        etag.as_deref(),
        Some("apply"),
        apply.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["messages"]["items"][0]["text"], ANSWER);
    let (status, replay_headers, replay) = request(
        &fixture,
        officer(),
        "POST",
        &path,
        etag.as_deref(),
        Some("apply"),
        apply,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay_headers["etag"], applied_headers["etag"]);
    assert_eq!(replay, applied);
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

/// Thread activity never fences automatic application. A party message or
/// a mark-read that lands between the worker's read and its Apply leaves the
/// approved request applied, not refused and handed back to the party.
#[tokio::test]
async fn thread_activity_during_automatic_application_does_not_strand_the_request() {
    for activity in ["party-message", "party-mark-read"] {
        let fixture = fixture().await;
        let id = filed(
            &fixture,
            citizen(CITIZEN),
            "automatic-change",
            CITIZEN,
            activity,
        )
        .await;
        let mut through = None;
        if activity == "party-mark-read" {
            let (status, _, answered) = write(
                &fixture,
                officer(),
                "office",
                id,
                ANSWER,
                &format!("{activity}-office"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{answered}");
            through = Some(
                answered["messages"]["items"][0]["id"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            );
        }
        fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_application_jobs
                 SET next_attempt_at=transaction_timestamp()-interval '1 minute'",
                &[],
            )
            .await
            .unwrap();
        let loaded = std::sync::Arc::new(tokio::sync::Notify::new());
        let resume = std::sync::Arc::new(tokio::sync::Notify::new());
        let worker = fixture
            .mutations
            .as_ref()
            .clone()
            .with_automatic_apply_barrier_for_test(loaded.clone(), resume.clone());
        let (attempt, ()) = tokio::join!(worker.run_automatic_proposal_once_for_test(), async {
            tokio::time::timeout(std::time::Duration::from_secs(30), loaded.notified())
                .await
                .expect("the worker reached Apply");
            match through.as_deref() {
                None => {
                    let (status, _, written) = write(
                        &fixture,
                        citizen(CITIZEN),
                        "citizen",
                        id,
                        QUESTION,
                        &format!("{activity}-party"),
                    )
                    .await;
                    assert_eq!(status, StatusCode::OK, "{written}");
                }
                Some(through) => {
                    let (status, read) =
                        mark_read(&fixture, citizen(CITIZEN), "citizen", id, through).await;
                    assert!(status.is_success(), "{read}");
                }
            }
            resume.notify_one();
        });
        assert!(attempt.unwrap(), "{activity}: the worker claimed the job");
        let row = fixture
            .database
            .admin
            .query_one(
                "SELECT state,last_error_code FROM registry_internal.registry_proposal_application_jobs",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            row.get::<_, String>(0),
            "applied",
            "{activity}: {:?}",
            row.get::<_, Option<String>>(1)
        );
        let (status, _, applied) = get(&fixture, citizen(CITIZEN), id).await;
        assert_eq!(status, StatusCode::OK, "{applied}");
        assert_eq!(applied["state"], "applied", "{activity}: {applied}");
        fixture.finish().await;
    }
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
    // An agent on the same profile, writing or marking read, is refused too.
    let message = context_message_id(&fixture, id).await;
    for (method, path, key, body) in [
        (
            "POST",
            format!("/v1/proposals/{id}/messages?accessProfile=relay"),
            Some("agent-writes"),
            json!({"text":"Automated"}),
        ),
        (
            "POST",
            format!("/v1/proposals/{id}/messages/read?accessProfile=relay"),
            None,
            json!({"through":message}),
        ),
        (
            "GET",
            format!("/v1/proposals/{id}/messages?accessProfile=relay"),
            None,
            Value::Null,
        ),
    ] {
        for kind in [ActorKind::Agent, ActorKind::Service] {
            let (status, _, refused) = request(
                &fixture,
                relay(kind),
                method,
                &path,
                link["ifMatch"].as_str(),
                key,
                body.clone(),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{kind:?} {method} {path}: {refused}"
            );
            assert!(!refused.to_string().contains(QUESTION), "{refused}");
        }
    }
    fixture.finish().await;
}

/// The newest message's ID, read as the usual human reviewer.
async fn context_message_id(fixture: &client_http::ClientFixture, id: Uuid) -> String {
    let (status, context) =
        review_context(fixture, reviewer(), "reviewer", id, "&include=messages").await;
    assert_eq!(status, StatusCode::OK, "{context}");
    context["context"]["messages"]["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned()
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

    // Every write names its condition and its key, and a key is bound to its
    // request.
    let (_, current, _) = get(&fixture, citizen(CITIZEN), id).await;
    for (etag, key, text, status, code) in [
        (
            None,
            Some("no-condition"),
            "Unconditioned",
            StatusCode::PRECONDITION_REQUIRED,
            "precondition.required",
        ),
        (
            current.as_deref(),
            None,
            "Unkeyed",
            StatusCode::BAD_REQUEST,
            "request.invalid",
        ),
        (
            current.as_deref(),
            Some("first"),
            "Changed body",
            StatusCode::CONFLICT,
            "idempotency.key-reused",
        ),
    ] {
        let (actual, _, refused) = request(
            &fixture,
            citizen(CITIZEN),
            "POST",
            &path,
            etag,
            key,
            json!({ "text": text }),
        )
        .await;
        assert_eq!(actual, status, "{text}: {refused}");
        assert_eq!(refused["code"], code, "{text}: {refused}");
    }

    for (text, key) in [
        (String::new(), "empty"),
        ("a".repeat(2001), "too-long"),
        ("Bell \u{0007}".to_owned(), "control"),
        ("Reordered \u{202E}txet".to_owned(), "reordering"),
        ("\u{200B}\u{200C}\u{FEFF}".to_owned(), "invisible-only"),
        (
            "Hidden \u{E0041}\u{E0042} tags".to_owned(),
            "tag-characters",
        ),
        ("Joined\u{2060}word".to_owned(), "word-joiner"),
        ("Line\u{2028}separator".to_owned(), "line-separator"),
        ("Lone\rreturn".to_owned(), "lone-return"),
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
    // A form post's line breaks arrive as CRLF and are kept.
    let crlf = "Line one\r\nLine two";
    let (status, _, value) = write(&fixture, citizen(CITIZEN), "citizen", id, crlf, "four").await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["messages"]["items"][0]["text"], crlf);

    // The Action allows four messages from each side.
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
    // A full party side leaves the office its own share.
    let (status, context) =
        review_context(&fixture, reviewer(), "reviewer", id, "&include=messages").await;
    assert_eq!(status, StatusCode::OK, "{context}");
    let link = &context["context"]["messages"]["links"]["message"];
    assert_eq!(link["availability"]["available"], true, "{context}");
    let (status, _, answered) = request(
        &fixture,
        reviewer(),
        "POST",
        &format!("/v1/proposals/{id}/messages?accessProfile=reviewer"),
        link["ifMatch"].as_str(),
        Some("office-after-party-limit"),
        json!({ "text": ANSWER }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    assert_eq!(answered["context"]["messages"]["count"], 5, "{answered}");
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
    let (status, context) =
        review_context(&fixture, reviewer(), "reviewer", id, "&include=messages").await;
    assert_eq!(status, StatusCode::OK, "{context}");
    let items = context["context"]["messages"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{context}");
    assert_eq!(items[0]["text"], "What exactly is wrong?");
    assert_eq!(items[1]["from"], "party");
    assert!(items[1].get("text").is_none(), "{context}");
    fixture.finish().await;
}

/// The thread opens at the first Submit and closes for writes when the
/// Proposal is cancelled or rejected, as it does when it is applied.
#[tokio::test]
async fn the_thread_is_closed_before_the_first_submit_and_after_cancel_or_rejection() {
    let fixture = fixture().await;
    let draft = start(
        &fixture,
        citizen(CITIZEN),
        "apply-for-licence",
        json!({"holder":CITIZEN,"statement":"Draft"}),
        "unsubmitted-start",
    )
    .await;
    let (status, _, refused) = write(
        &fixture,
        citizen(CITIZEN),
        "citizen",
        draft,
        QUESTION,
        "before-submit",
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{refused}");
    assert_eq!(refused["code"], "precondition.failed");

    let cancelled = filed(
        &fixture,
        citizen(CITIZEN),
        "apply-for-licence",
        CITIZEN,
        "to-cancel",
    )
    .await;
    let (status, value) = command(
        &fixture,
        citizen(CITIZEN),
        cancelled,
        "cancel",
        "cancel",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (status, _, refused) = write(
        &fixture,
        citizen(CITIZEN),
        "citizen",
        cancelled,
        QUESTION,
        "after-cancel",
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{refused}");
    assert_eq!(refused["code"], "precondition.failed");

    let rejected = filed(
        &fixture,
        citizen(CITIZEN),
        "apply-for-licence",
        CITIZEN,
        "to-reject",
    )
    .await;
    decide(&fixture, rejected, "rejected").await;
    // A rejection is final, so no link names a way back.
    let (_, _, document) = get(&fixture, citizen(CITIZEN), rejected).await;
    for link in [
        &document["messages"]["links"]["message"],
        &document["links"]["revise"],
    ] {
        assert_eq!(link["availability"]["available"], false, "{link}");
        assert_eq!(link["availability"]["reason"], "review-rejected", "{link}");
        assert_eq!(link["availability"]["recovery"], "receipt-only", "{link}");
    }
    let (status, _, refused) = write(
        &fixture,
        citizen(CITIZEN),
        "citizen",
        rejected,
        QUESTION,
        "after-rejection",
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["code"], "proposal.rejected");
    let count: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_proposal_messages",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0);
    fixture.finish().await;
}

/// A reviewer who holds the thread but not Get can still reply between
/// review rounds, when no review context is readable: the first page of the
/// thread carries its links, and the write answers with the thread alone.
#[tokio::test]
async fn a_reviewer_without_get_replies_between_rounds_from_the_thread_alone() {
    let fixture = fixture().await;
    let id = filed(
        &fixture,
        citizen(CITIZEN),
        "apply-for-licence",
        CITIZEN,
        "between",
    )
    .await;
    request_changes(&fixture, id).await;
    let (status, revised) = command(
        &fixture,
        citizen(CITIZEN),
        id,
        "revise",
        "between-revise",
        json!({"input":{"holder":CITIZEN,"statement":"Revised"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revised}");
    let (status, _, asked) = write(
        &fixture,
        citizen(CITIZEN),
        "citizen",
        id,
        "What exactly is wrong?",
        "between-asks",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{asked}");
    let (status, context) =
        review_context(&fixture, reviewer(), "reviewer", id, "&include=messages").await;
    assert_ne!(status, StatusCode::OK, "{context}");

    let (status, _, page) = request(
        &fixture,
        reviewer(),
        "GET",
        &format!("/v1/proposals/{id}/messages?accessProfile=reviewer"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"][0]["text"], "What exactly is wrong?", "{page}");
    let link = page["links"]["message"].clone();
    assert_eq!(link["availability"]["available"], true, "{page}");
    let (status, _, replied) = request(
        &fixture,
        reviewer(),
        "POST",
        &format!("/v1/proposals/{id}/messages?accessProfile=reviewer"),
        link["ifMatch"].as_str(),
        Some("between-reply"),
        json!({ "text": ANSWER }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replied}");
    assert_eq!(replied["items"][0]["text"], ANSWER, "{replied}");
    assert_eq!(replied["items"][0]["from"], "official", "{replied}");
    assert_eq!(replied["count"], 2, "{replied}");
    assert!(replied.get("context").is_none(), "{replied}");

    let question = page["items"][0]["id"].as_str().unwrap();
    let (status, read) = mark_read(&fixture, reviewer(), "reviewer", id, question).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["unread"], 0, "{read}");

    let (_, _, waiting) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(waiting["messages"]["items"][0]["text"], ANSWER, "{waiting}");
    fixture.finish().await;
}

/// A submission recorded under another review context schema than the active
/// one is not read through it: the reviewer's write and mark-read answer with
/// the thread alone.
#[tokio::test]
async fn a_reviewer_gets_the_thread_alone_when_the_review_context_changed() {
    let fixture = fixture().await;
    let id = filed(
        &fixture,
        citizen(CITIZEN),
        "apply-for-licence",
        CITIZEN,
        "context-changed",
    )
    .await;
    let (status, _, asked) = write(
        &fixture,
        citizen(CITIZEN),
        "citizen",
        id,
        "Is this enough?",
        "context-changed-asks",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{asked}");
    let (status, context) =
        review_context(&fixture, reviewer(), "reviewer", id, "&include=messages").await;
    assert_eq!(status, StatusCode::OK, "{context}");
    assert_eq!(
        fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_submissions
                    SET snapshot=jsonb_set(snapshot,'{contextSchemaRevision}',to_jsonb($2::text))
                  WHERE proposal_id=$1 AND snapshot ? 'contextSchemaRevision'",
                &[&id, &format!("sha256:{}", "c".repeat(64))],
            )
            .await
            .unwrap(),
        1
    );
    let (status, context) =
        review_context(&fixture, reviewer(), "reviewer", id, "&include=messages").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{context}");

    let thread = format!("/v1/proposals/{id}/messages?accessProfile=reviewer");
    let (status, _, page) = request(
        &fixture,
        reviewer(),
        "GET",
        &thread,
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let (status, _, replied) = request(
        &fixture,
        reviewer(),
        "POST",
        &thread,
        page["links"]["message"]["ifMatch"].as_str(),
        Some("context-changed-reply"),
        json!({ "text": ANSWER }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replied}");
    assert_eq!(replied["items"][0]["text"], ANSWER, "{replied}");
    assert!(replied.get("context").is_none(), "{replied}");
    let question = page["items"][0]["id"].as_str().unwrap();
    let (status, read) = mark_read(&fixture, reviewer(), "reviewer", id, question).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["unread"], 0, "{read}");
    assert!(read.get("context").is_none(), "{read}");
    fixture.finish().await;
}

/// Office staff whose grant does not reach a Proposal learn nothing about
/// it from a thread route, however malformed the request.
#[tokio::test]
async fn bounded_office_staff_get_the_same_answer_for_a_hidden_proposal_and_an_unknown_one() {
    let mut source = source();
    let mut bounded = source["accessProfiles"]["reviewer"].clone();
    bounded["requiredScopes"] = json!(["licence:district"]);
    bounded["permissions"]["proposals"][0]["targets"] = json!([{"recordType":"licence",
        "rowBoundaries":[{"field":"holder","claim":"holder_scope","operator":"equals"}]}]);
    source["accessProfiles"]["district"] = bounded;
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(&source),
        officer(),
        |mutations| {
            mutations.with_proposal_review_substitute_for_test(
                local_review(),
                std::sync::Arc::new(NoResult),
            )
        },
    )
    .await;
    let id = filed(
        &fixture,
        citizen(CITIZEN),
        "apply-for-licence",
        CITIZEN,
        "hidden",
    )
    .await;
    let district = |scope: &str| {
        VerifiedRequestClaims::authenticated_with_actor_kind(
            "sub",
            "district-officer",
            BTreeSet::from(["licence:district".to_owned()]),
            Some("licence-portal".into()),
            BTreeMap::from([(
                "holder_scope".to_owned(),
                registry_breg::api::VerifiedClaimValue::direct_string(scope).unwrap(),
            )]),
            ActorKind::Human,
        )
        .unwrap()
    };
    let (status, _, page) = request(
        &fixture,
        district(CITIZEN),
        "GET",
        &format!("/v1/proposals/{id}/messages?accessProfile=district"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the district that holds it reads it: {page}"
    );
    let unknown = Uuid::new_v4();
    for target in [id, unknown] {
        for (method, path, etag, key, body) in [
            (
                "POST",
                format!("/v1/proposals/{target}/messages?accessProfile=district"),
                None,
                Some("hidden-write"),
                json!({"text":QUESTION}),
            ),
            (
                "POST",
                format!("/v1/proposals/{target}/messages?accessProfile=district"),
                Some("\"stale\""),
                None,
                json!({"text":QUESTION}),
            ),
            (
                "POST",
                format!("/v1/proposals/{target}/messages?accessProfile=district"),
                Some("\"stale\""),
                Some("hidden-text"),
                json!({"text":""}),
            ),
            (
                "GET",
                format!("/v1/proposals/{target}/messages?accessProfile=district&after=0"),
                None,
                None,
                Value::Null,
            ),
            (
                "GET",
                format!("/v1/proposals/{target}/messages?accessProfile=district&limit=0"),
                None,
                None,
                Value::Null,
            ),
            (
                "GET",
                format!("/v1/proposals/{target}/messages?limit=1&limit=2&accessProfile=district"),
                None,
                None,
                Value::Null,
            ),
            (
                "GET",
                format!("/v1/proposals/{target}/messages?cursor=%GG&accessProfile=district"),
                None,
                None,
                Value::Null,
            ),
            (
                "POST",
                format!("/v1/proposals/{target}/messages/read?accessProfile=district"),
                None,
                None,
                json!({"through":"not-a-message"}),
            ),
        ] {
            let (status, _, refused) = request(
                &fixture,
                district("elsewhere"),
                method,
                &path,
                etag,
                key,
                body,
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {refused}");
            assert_eq!(
                refused["code"], "resource.not-found",
                "{method} {path}: {refused}"
            );
        }
    }
    fixture.finish().await;
}

/// `licence` keeps a subject access log keyed on its holder, and the review
/// context of `apply-for-licence` releases the holder of an earlier licence
/// the applicant names. The reviewer reads `licence` Records.
fn access_log_source() -> Value {
    let mut source = source();
    source["recordTypes"]["licence"]["accessLog"] = json!({"subjectField":"holder"});
    let action = &mut source["actions"]["apply-for-licence"];
    action["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"previous","type":"reference",
        "target":"licence","required":false,"classification":"internal"}));
    action["execution"]["proposal"]["reviewContext"]["fields"]["previousHolder"] =
        json!({"type":"record","input":"previous","field":"holder"});
    for grant in source["accessProfiles"]["citizen"]["permissions"]["proposals"]
        .as_array_mut()
        .unwrap()
    {
        if grant["action"] == "apply-for-licence" && grant["party"] == "owner" {
            grant["readableInputs"] = json!(["holder", "statement", "previous"]);
            grant["writableInputs"] = json!(["holder", "statement", "previous"]);
        }
    }
    source["accessProfiles"]["desk"]["permissions"]["proposals"][0]["readableInputs"] =
        json!(["holder", "statement", "previous"]);
    let reviewer = &mut source["accessProfiles"]["reviewer"]["permissions"];
    reviewer["records"] = json!([{"recordType":"licence","operations":["get"],
        "readableFields":["holder"],"rowBoundaries":"unrestricted"}]);
    reviewer["proposals"][0]["readableContextFields"] = json!(["holder", "previousHolder"]);
    source
}

async fn review_entries(fixture: &client_http::ClientFixture, licence: &str) -> Vec<String> {
    fixture
        .database
        .admin
        .query(
            "SELECT requester || ' ' || operation_id FROM registry_internal.registry_subject_access_log
              WHERE entity_id = 'licence' AND record_id = $1::text::uuid
                AND operation_id LIKE 'proposals.%' ORDER BY accessed_at, event_id",
            &[&licence],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect()
}

async fn set_access_log_insert(fixture: &client_http::ClientFixture, granted: bool) {
    let statement = if granted {
        "GRANT INSERT ON registry_internal.registry_subject_access_log TO"
    } else {
        "REVOKE INSERT ON registry_internal.registry_subject_access_log FROM"
    };
    fixture
        .database
        .admin
        .batch_execute(&format!(
            "{statement} \"{}\"",
            fixture.database.runtime_role.as_str()
        ))
        .await
        .unwrap();
}

/// The message a reviewer without Get writes answers with the review context,
/// so it is a read of each Record that context releases: it writes their
/// subject entries, a replay that releases them again writes them again, and
/// a failed entry refuses the whole write, message included.
#[tokio::test]
async fn a_message_review_receipt_writes_subject_entries_and_is_refused_whole_without_them() {
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(&access_log_source()),
        officer(),
        |mutations| {
            mutations.with_proposal_review_substitute_for_test(
                local_review(),
                std::sync::Arc::new(NoResult),
            )
        },
    )
    .await;
    let (status, _, created) = request(
        &fixture,
        officer(),
        "POST",
        "/v1/records/licences?accessProfile=office",
        None,
        Some("earlier-licence"),
        json!({"data":{"holder":CITIZEN}}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let licence = created["data"]["recordId"].as_str().unwrap().to_owned();
    let id = start(
        &fixture,
        citizen(CITIZEN),
        "apply-for-licence",
        json!({"holder":CITIZEN,"previous":licence}),
        "receipt-start",
    )
    .await;
    let (status, value) = command(
        &fixture,
        citizen(CITIZEN),
        id,
        "submit",
        "receipt-submit",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");

    let link = async || {
        let (status, context) =
            review_context(&fixture, reviewer(), "reviewer", id, "&include=messages").await;
        assert_eq!(status, StatusCode::OK, "{context}");
        assert_eq!(context["context"]["fields"]["previousHolder"], CITIZEN);
        context["context"]["messages"]["links"]["message"].clone()
    };
    let read = format!("{REVIEWER} proposals.apply-for-licence.get-review-context");
    let reply = async |link: &Value, key: &str| {
        request(
            &fixture,
            reviewer(),
            "POST",
            &format!("{}?accessProfile=reviewer", link["path"].as_str().unwrap()),
            link["ifMatch"].as_str(),
            Some(key),
            json!({ "text": ANSWER }),
        )
        .await
    };

    let first = link().await;
    assert_eq!(review_entries(&fixture, &licence).await, vec![read.clone()]);
    let (status, _, answered) = reply(&first, "receipt-reply").await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    assert_eq!(answered["context"]["fields"]["previousHolder"], CITIZEN);
    assert_eq!(review_entries(&fixture, &licence).await.len(), 2);

    // A replay rechecks current disclosure and releases the values again.
    let (status, _, replayed) = reply(&first, "receipt-reply").await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["context"]["fields"]["previousHolder"], CITIZEN);
    assert_eq!(review_entries(&fixture, &licence).await.len(), 3);

    // Without the entry the write is refused whole: no receipt, no message.
    let second = link().await;
    assert_eq!(review_entries(&fixture, &licence).await.len(), 4);
    set_access_log_insert(&fixture, false).await;
    let (status, _, refused) = reply(&second, "receipt-refused").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refused}");
    assert!(!refused.to_string().contains(CITIZEN), "{refused}");
    set_access_log_insert(&fixture, true).await;
    let (status, context) =
        review_context(&fixture, reviewer(), "reviewer", id, "&include=messages").await;
    assert_eq!(status, StatusCode::OK, "{context}");
    assert_eq!(context["context"]["messages"]["count"], 1, "{context}");
    assert_eq!(review_entries(&fixture, &licence).await.len(), 5);
    fixture.finish().await;
}

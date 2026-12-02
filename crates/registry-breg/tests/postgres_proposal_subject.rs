// SPDX-License-Identifier: Apache-2.0

//! The person a Proposal is about follows it when someone else filed it.
//! BReg binds the subject once, at the first Submit, and admits a caller as
//! the subject only when their verified principal equals that value.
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
use registry_breg_client::{
    BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey, BRegRecordFormat,
};
use registry_platform_oidc::ActorKind;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

const CLERK: &str = "clerk-canary";
const CITIZEN: &str = "citizen-a-canary";
const NEIGHBOUR: &str = "citizen-b-canary";

fn targets() -> Value {
    json!([{"recordType":"licence","rowBoundaries":"unrestricted"}])
}

fn source() -> Value {
    let policy =
        json!({"id":"licence-review","version":"1","digest":format!("sha256:{}","b".repeat(64))});
    let proposal = |subject: Value| {
        json!({"review":{"type":"required","authority":"local-review","source":"licence-test","policy":policy},
            "application":{"mode":"manual"},"retention":{"mode":"retain"},"subject":subject})
    };
    let owner = |action: &str, readable: Value| {
        json!({"action":action,"party":"owner",
            "operations":["get","list","edit","submit","revise","cancel","get-review-status"],
            "readableInputs":readable,"targets":targets()})
    };
    json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1alpha1","kind":"BRegProject",
        "project":{"id":"proposal-subject","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://proposal-subject.example.test"},
        "datasets":{"licences": {}},
        "reviewAuthorities":{"local-review": {"protocol":"id.registrystack.org/protocols/review/v1"}},
        "recordTypes":{
            "licence": {"route":"licences","primaryDataset":"licences","mutationMode":"mutable","classification":"internal",
                "batch":{"maximumItems":3,"maximumBytes":8192},
                "fields":[
                    {"id":"holder","type":"string","maximumLength":64,"required":true,"classification":"internal"},
                    {"id":"statement","type":"string","maximumLength":64,"required":false,"classification":"internal"}]}},
        "actions":{
            "apply-for-licence": {"execution":{"mode":"proposal","proposal":proposal(json!({"input":"holder"}))},
                "inputs":[
                    {"id":"holder","type":"string","maximumLength":64,"required":true,"classification":"internal"},
                    {"id":"statement","type":"string","maximumLength":64,"required":false,"classification":"internal"}],
                "plan":{"type":"fixed","effects":[{"id":"issued","target":{"recordType":"licence"},"operation":"create",
                    "set":{"holder":{"fromInput":"holder"},"statement":{"fromInput":"statement"}}}]}},
            "renew-licence": {"execution":{"mode":"proposal","proposal":proposal(json!({"input":"licence","field":"holder"}))},
                "inputs":[
                    {"id":"licence","type":"reference","target":"licence","required":true,"classification":"internal"},
                    {"id":"statement","type":"string","maximumLength":64,"required":false,"classification":"internal"}],
                "plan":{"type":"fixed","effects":[{"id":"renewed","target":{"fromInput":"licence"},"operation":"patch",
                    "set":{"statement":{"fromInput":"statement"}}}]}}},
        "accessProfiles":{
            "admin": {"principalClaim":"sub","requiredScopes":["licence:admin"],"actorKind":"human",
                "permissions":{"records":[{"recordType":"licence","operations":["create","get","patch"],
                    "readableFields":["holder","statement"],"writableFields":["holder","statement"],"rowBoundaries":"unrestricted"}]}},
            "desk": {"principalClaim":"sub","requiredScopes":["licence:desk"],"actorKind":"human",
                "permissions":{
                    "actions":[
                        {"action":"apply-for-licence","operations":["start"],"targets":targets()},
                        {"action":"renew-licence","operations":["start"],"targets":targets()}],
                    "proposals":[
                        {"action":"apply-for-licence","party":"owner","submitsFor":"anyone",
                            "operations":["get","list","edit","submit","revise","cancel","get-review-status"],
                            "readableInputs":["holder","statement"],"targets":targets()},
                        {"action":"renew-licence","party":"owner","submitsFor":"anyone",
                            "operations":["get","list","edit","submit","revise","cancel","get-review-status"],
                            "readableInputs":["licence","statement"],"targets":targets()}]}},
            "citizen": {"principalClaim":"sub","requiredScopes":["licence:self"],"actorKind":"human",
                "permissions":{
                    "actions":[
                        {"action":"apply-for-licence","operations":["start"],"targets":targets()},
                        {"action":"renew-licence","operations":["start"],"targets":targets()}],
                    "proposals":[
                        owner("apply-for-licence", json!(["holder","statement"])),
                        {"action":"apply-for-licence","party":"subject",
                            "operations":["get","list","cancel","get-review-status"],
                            "readableInputs":["holder"],"targets":targets()},
                        owner("renew-licence", json!(["licence","statement"])),
                        {"action":"renew-licence","party":"subject",
                            "operations":["get","list","cancel"],
                            "readableInputs":["licence"],"targets":targets()}]}},
            // A follower profile written for any actor kind: only the human
            // test keeps an agent or service with the same principal out.
            "follower": {"principalClaim":"sub","requiredScopes":["licence:follow"],
                "permissions":{"proposals":[
                    {"action":"apply-for-licence","party":"subject","operations":["get","list"],
                        "readableInputs":["holder"],"targets":targets()}]}}}
    })
}

fn compile(source: &Value) -> registry_breg::CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).expect("subject project compiles")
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

async fn fixture_from(source: &Value) -> client_http::ClientFixture {
    client_http::ClientFixture::start_with_mutations(
        compile(source),
        person("admin-canary", "licence:admin", ActorKind::Human),
        |mutations| {
            mutations.with_proposal_review_substitute_for_test(
                local_review(),
                std::sync::Arc::new(NoResult),
            )
        },
    )
    .await
}

async fn fixture() -> client_http::ClientFixture {
    fixture_from(&source()).await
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

/// Run `operation` as `caller` against the Proposal's current ETag for that
/// caller.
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

/// A Proposal `caller` filed naming `holder`, submitted.
async fn filed(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    holder: &str,
    key: &str,
) -> Uuid {
    let id = start(
        fixture,
        caller.clone(),
        "apply-for-licence",
        json!({"holder":holder,"statement":"Officer-only statement"}),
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

fn link_names(document: &Value) -> BTreeSet<String> {
    document["links"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect()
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

#[tokio::test]
async fn a_citizen_follows_a_proposal_the_desk_filed_and_a_neighbour_sees_nothing() {
    let fixture = fixture().await;
    let id = filed(&fixture, clerk(), CITIZEN, "desk-files").await;

    let (status, _, filer) = get(&fixture, clerk(), id).await;
    assert_eq!(status, StatusCode::OK, "{filer}");
    assert_eq!(filer["partyRole"], "owner");

    let (status, _, followed) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::OK, "{followed}");
    assert_eq!(followed["partyRole"], "subject");
    assert_eq!(followed["state"], "submitted");
    // The subject entry's readable inputs govern the projection.
    assert_eq!(followed["input"], json!({"holder": CITIZEN}));
    // Only what the subject entry holds is linked.
    let links = link_names(&followed);
    assert!(links.contains("cancel"), "{links:?}");
    for owner_only in ["edit", "submit", "revise"] {
        assert!(!links.contains(owner_only), "{owner_only} in {links:?}");
    }

    request_changes(&fixture, id).await;
    let waiting = list(&fixture, citizen(CITIZEN), "?turn=party").await;
    assert_eq!(waiting.len(), 1, "{waiting:?}");
    assert_eq!(waiting[0]["id"], id.to_string());
    assert_eq!(waiting[0]["partyRole"], "subject");
    let (_, _, returned) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(returned["turn"], "party");

    // A neighbour with the same profile learns nothing.
    let (status, _, concealed) = get(&fixture, citizen(NEIGHBOUR), id).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{concealed}");
    assert!(list(&fixture, citizen(NEIGHBOUR), "").await.is_empty());
    assert!(list(&fixture, citizen(NEIGHBOUR), "?turn=party")
        .await
        .is_empty());
    let (status, _, value) = request(
        &fixture,
        citizen(NEIGHBOUR),
        "POST",
        &format!("/v1/proposals/{id}/cancel"),
        Some("\"breg-proposal-guess\""),
        Some("neighbour-cancel"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");

    // The subject may not use an operation only the owner entry holds. The
    // subject already knows the Proposal exists, so the refusal names the
    // profile rather than concealing it.
    let (status, etag, _) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, refused) = request(
        &fixture,
        citizen(CITIZEN),
        "POST",
        &format!("/v1/proposals/{id}/revise"),
        etag.as_deref(),
        Some("subject-revise"),
        json!({"input":{"holder":CITIZEN,"statement":"Changed by the subject"}}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "profile.not-authorized");
    let (_, _, unchanged) = get(&fixture, clerk(), id).await;
    assert_eq!(unchanged["input"]["statement"], "Officer-only statement");

    let (status, cancelled) = command(
        &fixture,
        citizen(CITIZEN),
        id,
        "cancel",
        "subject-cancel",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["state"], "cancelled");
    assert_eq!(cancelled["partyRole"], "subject");
    fixture.finish().await;
}

#[tokio::test]
async fn a_self_filer_is_the_owner_and_sees_what_the_owner_entry_shows() {
    let fixture = fixture().await;
    let id = filed(&fixture, citizen(CITIZEN), CITIZEN, "self-files").await;
    let (status, _, own) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::OK, "{own}");
    assert_eq!(own["partyRole"], "owner");
    assert_eq!(own["input"]["statement"], "Officer-only statement");
    let mine = list(&fixture, citizen(CITIZEN), "").await;
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0]["partyRole"], "owner");
    fixture.finish().await;
}

#[tokio::test]
async fn submit_names_someone_else_only_under_submits_for_anyone() {
    let fixture = fixture().await;
    let id = start(
        &fixture,
        citizen(CITIZEN),
        "apply-for-licence",
        json!({"holder":NEIGHBOUR}),
        "names-neighbour",
    )
    .await;
    let (status, refused) = command(
        &fixture,
        citizen(CITIZEN),
        id,
        "submit",
        "names-neighbour-submit",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "proposal.subject-not-caller");
    let (_, _, draft) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(draft["state"], "draft");
    // The neighbour never became the subject of the refused draft.
    let (status, _, _) = get(&fixture, citizen(NEIGHBOUR), id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The desk files for the neighbour.
    let desk = filed(&fixture, clerk(), NEIGHBOUR, "desk-names-neighbour").await;
    let (status, _, followed) = get(&fixture, citizen(NEIGHBOUR), desk).await;
    assert_eq!(status, StatusCode::OK, "{followed}");
    fixture.finish().await;
}

#[tokio::test]
async fn the_subject_is_frozen_at_the_first_submit() {
    let fixture = fixture().await;
    // A draft names its subject but binds no one until it is submitted.
    let draft = start(
        &fixture,
        clerk(),
        "apply-for-licence",
        json!({"holder":CITIZEN}),
        "unsubmitted",
    )
    .await;
    let (status, _, _) = get(&fixture, citizen(CITIZEN), draft).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let id = filed(&fixture, clerk(), CITIZEN, "frozen").await;
    request_changes(&fixture, id).await;
    let (status, refused) = command(
        &fixture,
        clerk(),
        id,
        "revise",
        "move-subject",
        json!({"input":{"holder":NEIGHBOUR,"statement":"Officer-only statement"}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["code"], "request.invalid");
    assert_eq!(refused["fieldPath"], "/input/holder", "{refused}");

    let (status, revised) = command(
        &fixture,
        clerk(),
        id,
        "revise",
        "keep-subject",
        json!({"input":{"holder":CITIZEN,"statement":"Revised statement"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revised}");
    // A revised draft keeps its bound subject.
    let (status, _, followed) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::OK, "{followed}");
    assert_eq!(followed["state"], "draft");
    let (status, edited) = command(
        &fixture,
        clerk(),
        id,
        "edit",
        "edit-subject",
        json!({"input":{"holder":NEIGHBOUR}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{edited}");
    assert_eq!(edited["fieldPath"], "/input/holder");
    let (status, resubmitted) =
        command(&fixture, clerk(), id, "submit", "resubmit", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{resubmitted}");
    assert_eq!(resubmitted["submissionVersion"], 2);
    let (status, _, _) = get(&fixture, citizen(NEIGHBOUR), id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    fixture.finish().await;
}

#[tokio::test]
async fn the_field_form_reads_the_holder_and_refuses_a_moved_holder() {
    let fixture = fixture().await;
    let client = &fixture.http.client;
    let metadata = client.registry_contract(Some("admin")).await.unwrap();
    let BRegDirectWrite::Create(create) = metadata
        .value
        .select_direct_write("records.licence.create", "admin")
        .unwrap()
    else {
        panic!("create")
    };
    let licence = client
        .create_record(
            &create,
            &BRegCreateRequest::new(json!({"holder":CITIZEN}).as_object().unwrap().clone())
                .unwrap(),
            &BRegIdempotencyKey::parse("seed-licence").unwrap(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap()
        .value
        .data
        .record_id;
    let id = start(
        &fixture,
        clerk(),
        "renew-licence",
        json!({"licence":licence,"statement":"Renewal"}),
        "renew",
    )
    .await;
    let (status, value) = command(&fixture, clerk(), id, "submit", "renew-submit", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (status, _, followed) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::OK, "{followed}");
    assert_eq!(followed["partyRole"], "subject");
    let (status, _, _) = get(&fixture, citizen(NEIGHBOUR), id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The holder moves on the register; the next Submit refuses.
    request_changes(&fixture, id).await;
    let (status, value) = command(
        &fixture,
        clerk(),
        id,
        "revise",
        "renew-revise",
        json!({"input":{"licence":licence,"statement":"Renewal"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    // Move the holder underneath BReg, as another writer of the register
    // would, without disclosing anything to the submitter.
    let licence_id = Uuid::parse_str(&licence).unwrap();
    let located = fixture
        .database
        .admin
        .query_one(
            "SELECT format('%I.%I', c.table_schema, c.table_name), quote_ident(c.column_name)
               FROM information_schema.columns c
              WHERE c.table_name LIKE 'breg_e_licence%' AND c.column_name LIKE '%holder%'",
            &[],
        )
        .await
        .unwrap();
    let (table, column): (String, String) = (located.get(0), located.get(1));
    let moved = fixture
        .database
        .admin
        .execute(
            &format!("UPDATE {table} SET {column}=$2 WHERE record_id=$1"),
            &[&licence_id, &NEIGHBOUR],
        )
        .await
        .unwrap();
    assert_eq!(moved, 1);
    let (status, refused) =
        command(&fixture, clerk(), id, "submit", "renew-resubmit", json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["code"], "proposal.subject-changed");
    fixture.finish().await;
}

#[tokio::test]
async fn only_a_person_acting_for_themselves_is_matched_as_the_subject() {
    let fixture = fixture().await;
    let id = filed(&fixture, clerk(), CITIZEN, "people-only").await;
    let follower = |kind| person(CITIZEN, "licence:follow", kind);
    let (status, _, followed) = get(&fixture, follower(ActorKind::Human), id).await;
    assert_eq!(status, StatusCode::OK, "{followed}");
    assert_eq!(followed["partyRole"], "subject");
    // A standing agent is refused at admission, before any Proposal is
    // read; a service is admitted and never matched as the subject.
    for (kind, expected) in [
        (ActorKind::Agent, StatusCode::FORBIDDEN),
        (ActorKind::Service, StatusCode::NOT_FOUND),
    ] {
        let (status, _, refused) = get(&fixture, follower(kind), id).await;
        assert_eq!(status, expected, "{kind:?}: {refused}");
        assert!(refused.get("partyRole").is_none());
        let (status, _, page) = request(
            &fixture,
            follower(kind),
            "GET",
            "/v1/proposals",
            None,
            None,
            Value::Null,
        )
        .await;
        assert!(
            status != StatusCode::OK || page["items"] == json!([]),
            "{kind:?}: {page}"
        );
    }
    fixture.finish().await;
}

#[tokio::test]
async fn audit_names_the_subject_by_pseudonym_and_each_later_request_by_party() {
    let fixture = fixture().await;
    let id = filed(&fixture, clerk(), CITIZEN, "audited").await;
    let (status, _, _) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::OK);
    let entries = fixture.audit_capture.entries();
    let text = serde_json::to_string(&entries).unwrap();
    assert!(
        !text.contains(CITIZEN),
        "the subject identifier reached audit"
    );
    let stored: Option<String> = fixture
        .database
        .admin
        .query_one(
            "SELECT subject_reference FROM registry_internal.registry_proposal_state WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    let stored = stored.expect("the subject is bound at Submit");
    assert!(
        !text.contains(&stored),
        "the internal subject reference reached audit"
    );
    let submit = entries
        .iter()
        .rev()
        .find(|entry| entry.to_string().contains("subjectPseudonym"))
        .unwrap_or_else(|| panic!("no audit entry carries the subject pseudonym: {text}"));
    assert!(submit.to_string().contains("submit"), "{submit}");
    let read = entries.last().unwrap();
    assert!(
        read.to_string().contains("\"partyRole\":\"subject\""),
        "{read}"
    );
    fixture.finish().await;
}

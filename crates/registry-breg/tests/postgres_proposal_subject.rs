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
            "application":{"mode":"manual"},"retention":{"mode":"retain"},"subject":subject,
            "attachments":[{"id":"id-scan","required":false,"maximumBytes":1024,
                "contentTypes":["text/plain"],"classification":"internal"}],
            "additions":{"id":"other","maximumBytes":1024,"maximumCount":4,
                "contentTypes":["text/plain"],"classification":"internal"}})
    };
    let owner = |action: &str, readable: Value| {
        json!({"action":action,"party":"owner",
            "operations":["get","list","edit","submit","revise","cancel","get-review-status"],
            "readableInputs":readable,"targets":targets()})
    };
    json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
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
                    "set":{"statement":{"fromInput":"statement"}}}]}},
            "issue-copy": {"execution":{"mode":"proposal","proposal":proposal(json!({"input":"original","field":"holder"}))},
                "inputs":[
                    {"id":"original","type":"reference","target":"licence","required":true,"classification":"internal"},
                    {"id":"copy-holder","type":"string","maximumLength":64,"required":true,"classification":"internal"}],
                "plan":{"type":"fixed","effects":[{"id":"copied","target":{"recordType":"licence"},"operation":"create",
                    "set":{"holder":{"fromInput":"copy-holder"}}}]}}},
        "accessProfiles":{
            "admin": {"principalClaim":"sub","requiredScopes":["licence:admin"],"actorKind":"human",
                "permissions":{"records":[{"recordType":"licence","operations":["create","get","patch"],
                    "readableFields":["holder","statement"],"writableFields":["holder","statement"],"rowBoundaries":"unrestricted"}]}},
            "desk": {"principalClaim":"sub","requiredScopes":["licence:desk"],"actorKind":"human",
                "permissions":{
                    "actions":[
                        {"action":"apply-for-licence","operations":["start"],"targets":targets()},
                        {"action":"renew-licence","operations":["start"],"targets":targets()},
                        {"action":"issue-copy","operations":["start"],"targets":targets()}],
                    "proposals":[
                        {"action":"issue-copy","party":"owner","submitsFor":"anyone",
                            "operations":["get","list","edit","submit","cancel"],
                            "readableInputs":["original","copy-holder"],"targets":targets()},
                        {"action":"apply-for-licence","party":"owner","submitsFor":"anyone",
                            "operations":["get","list","edit","submit","revise","cancel","get-review-status"],
                            "readableInputs":["holder","statement"],"readableAttachments":["id-scan"],
                            "writableAttachments":["id-scan"],"targets":targets()},
                        {"action":"renew-licence","party":"owner","submitsFor":"anyone",
                            "operations":["get","list","edit","submit","revise","cancel","get-review-status"],
                            "readableInputs":["licence","statement"],"targets":targets()}]}},
            "citizen": {"principalClaim":"sub","requiredScopes":["licence:self"],"actorKind":"human",
                "permissions":{
                    "actions":[
                        {"action":"apply-for-licence","operations":["start"],"targets":targets()},
                        {"action":"renew-licence","operations":["start"],"targets":targets()}],
                    "proposals":[
                        {"action":"apply-for-licence","party":"owner",
                            "operations":["get","list","edit","submit","revise","cancel","get-review-status"],
                            "readableInputs":["holder","statement"],"readableAttachments":["id-scan"],
                            "writableAttachments":["id-scan"],"targets":targets()},
                        {"action":"apply-for-licence","party":"subject",
                            "operations":["get","list","cancel","get-review-status","answer","add"],
                            "readableInputs":["holder"],"writableAttachments":["other"],
                            "targets":targets()},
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
    subject_fixture(compile(source)).await
}

async fn subject_fixture(registry: registry_breg::CompiledRegistry) -> client_http::ClientFixture {
    client_http::ClientFixture::start_with_mutations(
        registry,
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

fn attested_source() -> Value {
    let mut project = source();
    let policy = &mut project["actions"]["apply-for-licence"]["execution"]["proposal"];
    policy["submitGuards"] = json!({
        "identity":[{"id":"applicant-identity","label":"Applicant identity"}]
    });
    let profiles = &mut project["accessProfiles"];
    profiles["desk"]["permissions"]["proposals"][1]["attests"] =
        json!([{"guard":"applicant-identity","sourceLabel":"Municipal desk"}]);
    profiles["citizen"]["permissions"]["proposals"][0]["attests"] =
        json!([{"guard":"applicant-identity","sourceLabel":"National eID"}]);
    profiles["alternate-desk"] = json!({
        "principalClaim":"sub","actorKind":"human","requiredScopes":["licence:alternate"],
        "permissions":{"proposals":[{"action":"apply-for-licence","party":"owner",
            "operations":["get","submit"],"submitsFor":"anyone","targets":targets(),
            "attests":[{"guard":"applicant-identity","sourceLabel":"Alternate desk"}]}]}
    });
    profiles["connector"] = json!({
        "principalClaim":"sub","actorKind":"service","requesterClients":["licence-portal"],
        "requiredScopes":["licence:connector"],
        "permissions":{
            "actions":[{"action":"apply-for-licence","operations":["start"],"targets":targets()}],
            "proposals":[{"action":"apply-for-licence","party":"owner","submitsFor":"anyone",
                "operations":["get","submit"],"targets":targets(),
                "attests":[{"guard":"applicant-identity","sourceLabel":"Third-party portal"}]}]}
    });
    project
}

#[test]
fn an_attesting_profile_is_reached_by_at_most_one_of_multiple_issuers() {
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};

    let mut project = attested_source();
    // This profile has neither a requester client nor a party-bound grant.
    // Its attestation alone must restrict it to a single issuer.
    project["accessProfiles"]["alternate-desk"]["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("party");
    let registry = compile(&project);
    let runtime = include_str!("../../../products/breg/examples/minimal/runtime.example.yaml")
        .replace("principal: registry_principal", "principal: sub")
        .replace("\n    purpose: registry_purpose\n", "\n")
        .replace(
            "allowedClients: [directory-client]",
            "allowedClients: [licence-portal]",
        );
    let start = runtime.find("      primary:\n").unwrap();
    let end = runtime.find("  authorityClaims:\n").unwrap();
    let primary = &runtime[start..end];
    let second = primary
        .replace("primary:", "second:")
        .replace(
            "https://issuer.example.com",
            "https://second-issuer.example.com",
        )
        .replace("licence-portal", "second-issuer-client");
    let other_profiles = "admin, desk, citizen, connector, follower";
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().canonicalize().unwrap().join("runtime.yaml");
    for (first_profiles, second_profiles, expected) in [
        (
            format!("{other_profiles}, alternate-desk"),
            "alternate-desk".to_owned(),
            Some("breg.runtime.principal-across-issuers"),
        ),
        (other_profiles.to_owned(), "alternate-desk".to_owned(), None),
        // An attesting profile no issuer reaches files nothing, so it is
        // accepted: a channel may ship in the package before it is switched on.
        (other_profiles.to_owned(), "admin".to_owned(), None),
    ] {
        let mut test_runtime = runtime.clone();
        test_runtime.replace_range(
            start..end,
            &format!(
                "{primary}        accessProfiles: [{first_profiles}]\n{second}        accessProfiles: [{second_profiles}]\n"
            ),
        );
        std::fs::write(&path, test_runtime).unwrap();
        let checked = registry_breg::runtime_config::check_runtime_config(
            &path,
            false,
            Some(&registry),
            DeclaredPosture {
                posture: Posture::Development,
                source: PostureSource::Flag,
            },
        );
        let restriction = checked.diagnostics.iter().find(|diagnostic| {
            matches!(
                diagnostic.code.as_str(),
                "breg.runtime.principal-across-issuers"
                    | "breg.runtime.attesting-profile-unreachable"
            )
        });
        assert_eq!(
            restriction.map(|diagnostic| diagnostic.code.as_str()),
            expected,
            "{:?}",
            checked.diagnostics
        );
    }
}

#[tokio::test]
async fn the_authenticator_holds_an_attesting_profile_to_at_most_one_of_multiple_issuers() {
    use registry_breg::auth::{
        AuthenticationConfigError, AuthenticatorIssuer, AuthorityClaimConfig, RegistryAuthenticator,
    };
    use registry_platform_httputil::FetchUrlPolicy;
    use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig};
    use registry_platform_testing::{oidc_verifier_config, MockIdp};

    let mut project = attested_source();
    // As in the runtime check, only the attestation binds this profile to
    // an issuer boundary.
    project["accessProfiles"]["alternate-desk"]["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("party");
    let registry = compile(&project);
    let first = MockIdp::start().await;
    let second = MockIdp::start().await;
    let issuer = |id: &str, idp: &MockIdp, client: &str, profiles: &[&str]| {
        let mut verifier = oidc_verifier_config(idp.issuer(), vec!["registry".to_owned()]);
        verifier.allowed_clients = vec![client.to_owned()];
        AuthenticatorIssuer::new(
            id,
            verifier,
            std::sync::Arc::new(JwksFetcher::new_with_fetch_url_policy(
                idp.jwks_uri(),
                JwksFetcherConfig::defaults(),
                FetchUrlPolicy::https_or_loopback(),
            )),
        )
        .with_access_profiles(profiles.iter().map(|profile| (*profile).to_owned()))
    };
    let others = ["admin", "desk", "citizen", "connector", "follower"];
    let with_alternate = [
        "admin",
        "desk",
        "citizen",
        "connector",
        "follower",
        "alternate-desk",
    ];
    for (first_profiles, second_profiles, expected) in [
        (
            &with_alternate[..],
            &["alternate-desk"][..],
            Some(AuthenticationConfigError::PrincipalAcrossIssuers),
        ),
        (&others[..], &["alternate-desk"][..], None),
        (&others[..], &["admin"][..], None),
    ] {
        let built = RegistryAuthenticator::with_issuers(
            &registry,
            vec![
                issuer("first", &first, "licence-portal", first_profiles),
                issuer("second", &second, "second-issuer-client", second_profiles),
            ],
            AuthorityClaimConfig::new("sub", None),
        );
        assert_eq!(
            built.err(),
            expected,
            "first {first_profiles:?}, second {second_profiles:?}"
        );
    }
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

async fn assert_attested_submission(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    proposal: Uuid,
    version: u32,
    source: &str,
) {
    let (status, _, receipt) = request(
        fixture,
        caller,
        "GET",
        &format!("/v1/proposals/{proposal}/submissions/{version}"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(
        receipt["submitGuards"],
        json!([{"id":"applicant-identity","kind":"identity","basis":"attested",
            "label":"Applicant identity","sourceLabel":source}])
    );
}

#[tokio::test]
async fn attesting_human_and_service_grants_freeze_their_own_labels() {
    use std::sync::Arc;

    use registry_breg::auth::{AuthenticatorIssuer, AuthorityClaimConfig, RegistryAuthenticator};
    use registry_platform_httputil::FetchUrlPolicy;
    use registry_platform_oidc::{DeclaredKinds, JwksFetcher, JwksFetcherConfig};
    use registry_platform_testing::{oidc_verifier_config, MockIdp};

    let fixture = fixture_from(&attested_source()).await;
    let idp = MockIdp::start().await;
    let audience = "urn:breg:attested-filing-test";
    let verifier = oidc_verifier_config(idp.issuer(), vec![audience.to_owned()])
        .with_allowed_clients(vec!["licence-portal".to_owned()]);
    let keys = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        idp.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let auth = RegistryAuthenticator::with_issuers(
        &fixture.registry,
        vec![AuthenticatorIssuer::new("portal", verifier, keys)
            .with_declared_kinds(DeclaredKinds::Issuer(ActorKind::Service))],
        AuthorityClaimConfig::new("sub", None),
    )
    .unwrap();
    let connector = auth
        .authenticate(&idp.mint_token(json!({
            "aud":audience, "sub":"connector-canary", "scope":"licence:connector",
            "client_id":"licence-portal"
        })))
        .await
        .unwrap();
    for (caller, key, source) in [
        (clerk(), "attesting-desk", "Municipal desk"),
        (citizen(CITIZEN), "attesting-citizen", "National eID"),
        (connector, "attesting-connector", "Third-party portal"),
    ] {
        let proposal = filed(&fixture, caller.clone(), CITIZEN, key).await;
        assert_attested_submission(&fixture, caller, proposal, 1, source).await;
        assert_attested_submission(&fixture, citizen(CITIZEN), proposal, 1, source).await;
    }
    let draft = start(
        &fixture,
        citizen(CITIZEN),
        "apply-for-licence",
        json!({"holder":NEIGHBOUR}),
        "attesting-self-mismatch",
    )
    .await;
    let (status, refusal) = command(
        &fixture,
        citizen(CITIZEN),
        draft,
        "submit",
        "attesting-self-mismatch-submit",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refusal}");
    assert_eq!(refusal["code"], "proposal.subject-not-caller");
    fixture.finish().await;
}

#[tokio::test]
async fn an_earlier_submission_keeps_its_own_attestation_after_resubmit() {
    let fixture = fixture_from(&attested_source()).await;
    let proposal = filed(&fixture, clerk(), CITIZEN, "attested-original").await;
    request_changes(&fixture, proposal).await;
    let (status, revised) = command(
        &fixture,
        clerk(),
        proposal,
        "revise",
        "attested-revise",
        json!({"input":{"holder":CITIZEN,"statement":"Revised statement"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revised}");
    let alternate = person(CLERK, "licence:alternate", ActorKind::Human);
    let (status, resubmitted) = command(
        &fixture,
        alternate,
        proposal,
        "submit",
        "attested-resubmit",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resubmitted}");
    assert_eq!(resubmitted["submissionVersion"], 2);
    assert_attested_submission(&fixture, citizen(CITIZEN), proposal, 1, "Municipal desk").await;
    assert_attested_submission(&fixture, citizen(CITIZEN), proposal, 2, "Alternate desk").await;
    fixture.finish().await;
}

#[tokio::test]
async fn a_loaded_submit_grant_without_attestation_is_concealed_and_leaves_no_effect() {
    // Normal package loading verifies compiler output. Inject an invalid compiled
    // grant to exercise the independent defense at the Submit boundary.
    let mut altered = serde_json::to_value(compile(&attested_source())).unwrap();
    let action = altered["actionInventory"]["actions"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|action| action["id"] == "apply-for-licence")
        .unwrap();
    let permissions = action["execution"]["proposal"]["permissions"]
        .as_array_mut()
        .unwrap();
    let desk = permissions
        .iter_mut()
        .find(|grant| grant["profileId"] == "desk")
        .unwrap();
    assert!(desk.as_object_mut().unwrap().remove("attests").is_some());
    let fixture = subject_fixture(serde_json::from_value(altered).unwrap()).await;
    let proposal = start(
        &fixture,
        clerk(),
        "apply-for-licence",
        json!({"holder":CITIZEN}),
        "unattested-start",
    )
    .await;
    let (_, original_etag, _) = get(&fixture, clerk(), proposal).await;
    let (status, refused) = command(
        &fixture,
        clerk(),
        proposal,
        "submit",
        "unattested-submit",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");
    assert_eq!(refused["code"], "resource.not-found");
    let (_, etag, draft) = get(&fixture, clerk(), proposal).await;
    assert_eq!(etag, original_etag);
    assert_eq!(draft["state"], "draft");
    let row = fixture.database.admin.query_one(
        "SELECT
            (SELECT count(*) FROM registry_internal.registry_proposal_submissions WHERE proposal_id=$1),
            (SELECT count(*) FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1)",
        &[&proposal],
    ).await.unwrap();
    assert_eq!((row.get::<_, i64>(0), row.get::<_, i64>(1)), (0, 0));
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

#[allow(clippy::too_many_arguments)]
async fn request_bytes(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    method: &str,
    path: &str,
    etag: Option<&str>,
    key: Option<&str>,
    content_type: &str,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    use tower::ServiceExt;
    let mut req = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", content_type);
    if let Some(etag) = etag {
        req = req.header("if-match", etag);
    }
    if let Some(key) = key {
        req = req.header("idempotency-key", key);
    }
    let response = registry_breg::api::router(fixture.service())
        .layer(axum::Extension(caller))
        .oneshot(req.body(axum::body::Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

/// A draft `caller` started naming `holder`, with `id-scan` uploaded, then
/// submitted.
async fn filed_with_scan(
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
    let (_, etag, _) = get(fixture, caller.clone(), id).await;
    let (status, body) = request_bytes(
        fixture,
        caller.clone(),
        "PATCH",
        &format!("/v1/proposals/{id}/attachments/id-scan"),
        etag.as_deref(),
        Some(&format!("{key}-scan")),
        "text/plain",
        b"identity scan canary".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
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

/// Lets the citizen read licences. A file someone else attached is a read of
/// the Proposal's target Records, so following a clerk's file needs it.
fn citizen_reads_licences(project: &mut Value) {
    project["accessProfiles"]["citizen"]["permissions"]["records"] = json!([{"recordType":"licence",
        "operations":["get"],"readableFields":["holder"],"rowBoundaries":"unrestricted"}]);
}

async fn download_scan(
    fixture: &client_http::ClientFixture,
    caller: VerifiedRequestClaims,
    id: Uuid,
) -> (StatusCode, Vec<u8>) {
    request_bytes(
        fixture,
        caller,
        "GET",
        &format!("/v1/proposals/{id}/attachments/id-scan?submissionVersion=1"),
        None,
        None,
        "application/json",
        Vec::new(),
    )
    .await
}

#[tokio::test]
async fn attachment_downloads_follow_the_entry_that_admitted_the_caller() {
    let mut project = source();
    citizen_reads_licences(&mut project);
    let fixture = fixture_from(&project).await;
    let id = filed_with_scan(&fixture, clerk(), CITIZEN, "scan-subject").await;
    // The subject entry reads no attachment, whatever the owner entry reads.
    let (_, _, followed) = get(&fixture, citizen(CITIZEN), id).await;
    assert!(followed.get("attachments").is_none(), "{followed}");
    let (status, bytes) = download_scan(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!String::from_utf8_lossy(&bytes).contains("canary"));
    // The filer's owner entry reads it.
    let (status, bytes) = download_scan(&fixture, clerk(), id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"identity scan canary");
    fixture.finish().await;

    // Authored the other way round: the subject entry reads the slot and
    // the owner entry does not, so a self-filer reads nothing.
    let mut swapped = source();
    citizen_reads_licences(&mut swapped);
    let entries = swapped["accessProfiles"]["citizen"]["permissions"]["proposals"]
        .as_array_mut()
        .unwrap();
    entries[0]["readableAttachments"] = json!([]);
    entries[1]["readableAttachments"] = json!(["id-scan"]);
    entries.swap(0, 1);
    let fixture = fixture_from(&swapped).await;
    let own = filed_with_scan(&fixture, citizen(CITIZEN), CITIZEN, "scan-owner").await;
    let (status, _) = download_scan(&fixture, citizen(CITIZEN), own).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let followed = filed_with_scan(&fixture, clerk(), CITIZEN, "scan-followed").await;
    let (status, bytes) = download_scan(&fixture, citizen(CITIZEN), followed).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"identity scan canary");
    fixture.finish().await;
}

#[tokio::test]
async fn the_subject_reads_review_status() {
    let fixture = fixture().await;
    let id = filed(&fixture, clerk(), CITIZEN, "subject-status").await;
    let (status, _, value) = request(
        &fixture,
        citizen(CITIZEN),
        "GET",
        &format!("/v1/proposals/{id}/review-status"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (status, _, _) = request(
        &fixture,
        citizen(NEIGHBOUR),
        "GET",
        &format!("/v1/proposals/{id}/review-status"),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    fixture.finish().await;
}

/// The subject of `renew-licence` is bounded to licences that name them.
fn bounded_subject_source() -> Value {
    let mut project = source();
    for entry in project["accessProfiles"]["citizen"]["permissions"]["proposals"]
        .as_array_mut()
        .unwrap()
    {
        if entry["action"] == "renew-licence" && entry["party"] == "subject" {
            entry["targets"] = json!([{"recordType":"licence","rowBoundaries":
                [{"field":"holder","claim":"holder_ref","operator":"equals"}]}]);
        }
    }
    project
}

/// A citizen whose token also carries the identifier licences name them by.
fn bounded_citizen(principal: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        principal,
        BTreeSet::from(["licence:self".to_owned()]),
        Some("licence-portal".into()),
        BTreeMap::from([(
            "holder_ref".to_owned(),
            registry_breg::api::VerifiedClaimValue::direct_string(principal).unwrap(),
        )]),
        ActorKind::Human,
    )
    .unwrap()
}

async fn seed_licence(fixture: &client_http::ClientFixture, holder: &str, key: &str) -> String {
    let client = &fixture.http.client;
    let metadata = client.registry_contract(Some("admin")).await.unwrap();
    let BRegDirectWrite::Create(create) = metadata
        .value
        .select_direct_write("records.licence.create", "admin")
        .unwrap()
    else {
        panic!("create")
    };
    client
        .create_record(
            &create,
            &BRegCreateRequest::new(json!({"holder":holder}).as_object().unwrap().clone()).unwrap(),
            &BRegIdempotencyKey::parse(key).unwrap(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap()
        .value
        .data
        .record_id
}

async fn move_holder(fixture: &client_http::ClientFixture, licence: &str, holder: &str) {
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
            &[&Uuid::parse_str(licence).unwrap(), &holder],
        )
        .await
        .unwrap();
    assert_eq!(moved, 1);
}

#[tokio::test]
async fn a_subject_outside_the_row_boundary_learns_nothing() {
    let fixture = fixture_from(&bounded_subject_source()).await;
    let licence = seed_licence(&fixture, CITIZEN, "bounded-seed").await;
    let id = start(
        &fixture,
        clerk(),
        "renew-licence",
        json!({"licence":licence,"statement":"Desk renewal"}),
        "bounded-renew",
    )
    .await;
    let (status, value) =
        command(&fixture, clerk(), id, "submit", "bounded-submit", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let revise = |key: &'static str, target: Uuid| {
        let fixture = &fixture;
        let licence = licence.clone();
        async move {
            request(
                fixture,
                bounded_citizen(CITIZEN),
                "POST",
                &format!("/v1/proposals/{target}/revise"),
                Some("\"breg-proposal-guess\""),
                Some(key),
                json!({"input":{"licence":licence}}),
            )
            .await
        }
    };
    // Within reach, the subject reads it and is told the operation is not theirs.
    let (status, _, _) = get(&fixture, bounded_citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, refused) = revise("bounded-revise-in", id).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    // Out of reach, every operation answers as an unknown Proposal does.
    move_holder(&fixture, &licence, NEIGHBOUR).await;
    let (status, _, _) = get(&fixture, bounded_citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = revise("bounded-revise-out", id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = revise("bounded-revise-unknown", Uuid::new_v4()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(list(&fixture, bounded_citizen(CITIZEN), "")
        .await
        .is_empty());
    fixture.finish().await;
}

#[tokio::test]
async fn a_self_service_field_submit_answers_alike_for_an_empty_or_another_holder() {
    let fixture = fixture().await;
    for (holder, key) in [("", "empty-holder"), (NEIGHBOUR, "other-holder")] {
        let licence = seed_licence(&fixture, holder, &format!("{key}-seed")).await;
        let id = start(
            &fixture,
            citizen(CITIZEN),
            "renew-licence",
            json!({"licence":licence,"statement":"Self renewal"}),
            &format!("{key}-start"),
        )
        .await;
        let (status, refused) = command(
            &fixture,
            citizen(CITIZEN),
            id,
            "submit",
            &format!("{key}-submit"),
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{key}: {refused}");
        assert_eq!(refused["code"], "proposal.subject-not-caller", "{key}");
    }
    fixture.finish().await;
}

#[tokio::test]
async fn a_submit_replay_neither_rebinds_nor_reveals() {
    let fixture = fixture().await;
    let id = start(
        &fixture,
        clerk(),
        "apply-for-licence",
        json!({"holder":CITIZEN,"statement":"Replayed statement"}),
        "replay-start",
    )
    .await;
    let (_, etag, _) = get(&fixture, clerk(), id).await;
    let path = format!("/v1/proposals/{id}/submit");
    let submit = || {
        request(
            &fixture,
            clerk(),
            "POST",
            &path,
            etag.as_deref(),
            Some("replay-submit"),
            json!({}),
        )
    };
    let (first, _, original) = submit().await;
    assert_eq!(first, StatusCode::OK, "{original}");
    let bound: Option<String> = fixture
        .database
        .admin
        .query_one(
            "SELECT subject_reference FROM registry_internal.registry_proposal_state WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    let (again, _, replayed) = submit().await;
    assert_eq!(again, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["submissionVersion"], original["submissionVersion"]);
    let after: Option<String> = fixture
        .database
        .admin
        .query_one(
            "SELECT subject_reference FROM registry_internal.registry_proposal_state WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(bound, after);
    fixture.finish().await;
}

#[tokio::test]
async fn a_stored_subject_input_that_drifts_is_refused_at_submit() {
    let fixture = fixture().await;
    let id = filed(&fixture, clerk(), CITIZEN, "input-drift").await;
    request_changes(&fixture, id).await;
    let (status, value) = command(
        &fixture,
        clerk(),
        id,
        "revise",
        "input-drift-revise",
        json!({"input":{"holder":CITIZEN,"statement":"Revised"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    // Model a stored input no command could write, such as one carried over
    // from an earlier Action contract.
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state SET input=jsonb_set(input,'{holder}',to_jsonb($2::text)) WHERE proposal_id=$1",
            &[&id, &NEIGHBOUR],
        )
        .await
        .unwrap();
    let (status, refused) = command(
        &fixture,
        clerk(),
        id,
        "submit",
        "input-drift-resubmit",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["code"], "proposal.subject-changed");
    let (status, _, _) = get(&fixture, citizen(NEIGHBOUR), id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    fixture.finish().await;
}

#[tokio::test]
async fn erasing_a_proposals_detail_forgets_its_subject() {
    let mut project = source();
    project["actions"]["apply-for-licence"]["execution"]["proposal"]["retention"] =
        json!({"mode":"operator-erase"});
    let fixture = fixture_from(&project).await;
    let id = filed(&fixture, clerk(), CITIZEN, "erased").await;
    let (status, value) = command(
        &fixture,
        citizen(CITIZEN),
        id,
        "cancel",
        "erased-cancel",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (mut migration, task) = fixture.database.connect_migration().await;
    registry_breg::proposal_retention::erase_proposal_detail(
        &mut migration,
        &fixture.registry,
        registry_breg::proposal_retention::ProposalDetailErasureScope {
            action_id: "apply-for-licence",
            proposal_id: id,
            submission_version: 1,
        },
    )
    .await
    .unwrap();
    drop(migration);
    task.abort();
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
    assert_eq!(
        stored, None,
        "an erased Proposal keeps no recoverable subject"
    );
    // The subject no longer follows it; the filer still reads its state.
    let (status, _, _) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, filer) = get(&fixture, clerk(), id).await;
    assert_eq!(status, StatusCode::OK, "{filer}");
    fixture.finish().await;
}

#[tokio::test]
async fn a_subject_cannot_probe_a_hidden_reference_with_the_target_filter() {
    let mut project = source();
    for entry in project["accessProfiles"]["citizen"]["permissions"]["proposals"]
        .as_array_mut()
        .unwrap()
    {
        if entry["action"] == "renew-licence" && entry["party"] == "subject" {
            entry["readableInputs"] = json!([]);
        }
    }
    let fixture = fixture_from(&project).await;
    let licence = seed_licence(&fixture, CITIZEN, "hidden-seed").await;
    let id = start(
        &fixture,
        clerk(),
        "renew-licence",
        json!({"licence":licence,"statement":"Desk renewal"}),
        "hidden-renew",
    )
    .await;
    let (status, value) =
        command(&fixture, clerk(), id, "submit", "hidden-submit", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(list(&fixture, citizen(CITIZEN), "").await.len(), 1);
    assert!(
        list(&fixture, citizen(CITIZEN), &format!("?target={licence}"))
            .await
            .is_empty(),
        "the filter matched a reference the subject entry hides"
    );
    // The desk reads the licence input, so its filter still matches.
    assert_eq!(
        list(&fixture, clerk(), &format!("?target={licence}"))
            .await
            .len(),
        1
    );
    fixture.finish().await;
}

#[tokio::test]
async fn a_list_audits_each_party_with_its_own_count() {
    let fixture = fixture().await;
    filed(&fixture, citizen(CITIZEN), CITIZEN, "own-listed").await;
    filed(&fixture, clerk(), CITIZEN, "followed-listed").await;
    filed(&fixture, clerk(), CITIZEN, "followed-listed-again").await;
    assert_eq!(list(&fixture, citizen(CITIZEN), "").await.len(), 3);
    let entries = fixture.audit_capture.entries();
    let counts = entries
        .iter()
        .filter(|entry| {
            entry["record"]["operationId"] == "proposals.apply-for-licence.list"
                && entry["record"]["phase"] == "terminal"
        })
        .map(|entry| {
            (
                entry["record"]["partyRole"]
                    .as_str()
                    .unwrap_or("none")
                    .to_owned(),
                entry["record"]["resultCount"].as_u64().unwrap(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        counts,
        BTreeMap::from([("owner".to_owned(), 1), ("subject".to_owned(), 2)]),
        "{entries:?}"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn a_subjects_pages_hold_only_their_own_proposals() {
    let fixture = fixture().await;
    let mut mine = BTreeSet::new();
    for (holder, key) in [
        (CITIZEN, "paged-a"),
        (NEIGHBOUR, "paged-b"),
        (CITIZEN, "paged-c"),
        (NEIGHBOUR, "paged-d"),
        (CITIZEN, "paged-e"),
    ] {
        let id = filed(&fixture, clerk(), holder, key).await;
        if holder == CITIZEN {
            mine.insert(id.to_string());
        }
    }
    let mut seen = BTreeSet::new();
    let mut query = "?limit=1".to_owned();
    for _ in 0..10 {
        let (status, _, page) = request(
            &fixture,
            citizen(CITIZEN),
            "GET",
            &format!("/v1/proposals{query}"),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        for item in page["items"].as_array().unwrap() {
            assert_eq!(item["partyRole"], "subject");
            assert!(seen.insert(item["id"].as_str().unwrap().to_owned()));
        }
        match page["nextCursor"].as_str() {
            Some(cursor) => query = format!("?limit=1&cursor={cursor}"),
            None => break,
        }
    }
    assert_eq!(seen, mine);
    fixture.finish().await;
}

#[tokio::test]
async fn a_reference_read_only_for_its_subject_binds_at_submit() {
    let fixture = fixture().await;
    let original = seed_licence(&fixture, CITIZEN, "copy-seed").await;
    let id = start(
        &fixture,
        clerk(),
        "issue-copy",
        json!({"original":original,"copyHolder":"Copy holder"}),
        "copy-start",
    )
    .await;
    let (status, value) = command(&fixture, clerk(), id, "submit", "copy-submit", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let bound: Option<String> = fixture
        .database
        .admin
        .query_one(
            "SELECT subject_reference FROM registry_internal.registry_proposal_state WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        bound.is_some(),
        "the subject was read from the referenced Record"
    );
    fixture.finish().await;
}

/// Accept the current review round and open one ask the party may answer.
async fn open_ask(fixture: &client_http::ClientFixture, id: Uuid) -> Uuid {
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
             WHERE proposal_id=$1",
            &[&id, &serde_json::to_value(&accepted).unwrap()],
        )
        .await
        .unwrap();
    let ask = Uuid::new_v4();
    let asked_at = chrono::Utc::now();
    fixture
        .database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_proposal_review_asks
             (authority,review_request_id,ask_id,action_id,proposal_id,submission_version,text,wants,asked_at,asked_at_wire,state)
             VALUES ('local-review',$1,$2,'apply-for-licence',$3,1,'Synthetic question',$4,$5,$6,'open')",
            &[&accepted.request_id, &ask, &id, &json!([{"kind":"answer"}]), &asked_at, &asked_at.to_rfc3339()],
        )
        .await
        .unwrap();
    ask
}

#[tokio::test]
async fn the_subject_answers_an_ask_and_adds_a_file() {
    let fixture = fixture().await;
    let id = filed(&fixture, clerk(), CITIZEN, "answering").await;
    let ask = open_ask(&fixture, id).await;

    // A neighbour reaches neither command.
    let answer_path = format!("/v1/proposals/{id}/asks/{ask}/answer");
    let (status, _, _) = request(
        &fixture,
        citizen(NEIGHBOUR),
        "POST",
        &answer_path,
        Some("\"breg-proposal-guess\""),
        Some("neighbour-answer"),
        json!({"text":"Not mine to answer"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, etag, followed) = get(&fixture, citizen(CITIZEN), id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(followed["asks"][0]["id"], ask.to_string(), "{followed}");
    let (status, _, answered) = request(
        &fixture,
        citizen(CITIZEN),
        "POST",
        &answer_path,
        etag.as_deref(),
        Some("subject-answer"),
        json!({"text":"Answered by the person it is about"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    assert_eq!(answered["partyRole"], "subject");

    let (_, etag, _) = get(&fixture, citizen(CITIZEN), id).await;
    let (status, body) = request_bytes(
        &fixture,
        citizen(CITIZEN),
        "POST",
        &format!("/v1/proposals/{id}/additions/other"),
        etag.as_deref(),
        Some("subject-add"),
        "text/plain",
        b"supporting letter".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, body) = request_bytes(
        &fixture,
        citizen(NEIGHBOUR),
        "POST",
        &format!("/v1/proposals/{id}/additions/other"),
        Some("\"breg-proposal-guess\""),
        Some("neighbour-add"),
        "text/plain",
        b"not mine".to_vec(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "{}",
        String::from_utf8_lossy(&body)
    );
    fixture.finish().await;
}

/// Each entry order and each readability split: the self-filer reads the
/// slot exactly when the owner entry does, the subject exactly when the
/// subject entry does.
#[tokio::test]
async fn attachment_reads_follow_the_party_in_either_entry_order() {
    for subject_first in [false, true] {
        for owner_reads in [true, false] {
            let mut project = source();
            citizen_reads_licences(&mut project);
            let entries = project["accessProfiles"]["citizen"]["permissions"]["proposals"]
                .as_array_mut()
                .unwrap();
            assert_eq!(entries[0]["party"], "owner");
            assert_eq!(entries[1]["party"], "subject");
            entries[0]["readableAttachments"] =
                json!(if owner_reads { vec!["id-scan"] } else { vec![] });
            entries[1]["readableAttachments"] =
                json!(if owner_reads { vec![] } else { vec!["id-scan"] });
            if subject_first {
                entries.swap(0, 1);
            }
            let fixture = fixture_from(&project).await;
            let tag = format!("{subject_first}-{owner_reads}");
            let own = filed_with_scan(
                &fixture,
                citizen(CITIZEN),
                CITIZEN,
                &format!("matrix-own-{tag}"),
            )
            .await;
            let followed = filed_with_scan(
                &fixture,
                clerk(),
                CITIZEN,
                &format!("matrix-followed-{tag}"),
            )
            .await;
            let (own_status, own_bytes) = download_scan(&fixture, citizen(CITIZEN), own).await;
            let (followed_status, followed_bytes) =
                download_scan(&fixture, citizen(CITIZEN), followed).await;
            let (reader, reader_bytes, refused, refused_bytes) = if owner_reads {
                (own_status, own_bytes, followed_status, followed_bytes)
            } else {
                (followed_status, followed_bytes, own_status, own_bytes)
            };
            assert_eq!(reader, StatusCode::OK, "{tag}");
            assert_eq!(reader_bytes, b"identity scan canary", "{tag}");
            assert_eq!(refused, StatusCode::NOT_FOUND, "{tag}");
            assert!(
                !String::from_utf8_lossy(&refused_bytes).contains("canary"),
                "{tag}"
            );
            fixture.finish().await;
        }
    }
}

#[tokio::test]
async fn owner_target_page_in_a_dual_party_profile() {
    let fixture = fixture().await;
    let caller = citizen(CITIZEN);
    let mut submitted = Vec::new();
    for index in 0..3 {
        let licence = seed_licence(&fixture, CITIZEN, &format!("seed-{index}")).await;
        let id = start(
            &fixture,
            caller.clone(),
            "renew-licence",
            json!({"licence": &licence, "statement": "Renewal"}),
            &format!("start-{index}"),
        )
        .await;
        let (status, value) = command(
            &fixture,
            caller.clone(),
            id,
            "submit",
            &format!("submit-{index}"),
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let (status, _, value) = get(&fixture, caller.clone(), id).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["partyRole"], "owner");
        submitted.push((id, licence));
    }
    submitted.sort_by_key(|(id, _)| *id);
    let (wanted_id, wanted_target) = &submitted[2];
    let path = format!(
        "/v1/proposals?accessProfile=citizen&action=renew-licence&target={wanted_target}&limit=1"
    );
    let (status, _, page) = request(
        &fixture,
        caller.clone(),
        "GET",
        &path,
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert_eq!(page["items"][0]["id"], json!(wanted_id));
    assert!(page.get("nextCursor").is_none());
    let followed_licence = seed_licence(&fixture, CITIZEN, "followed-licence").await;
    let followed = start(
        &fixture,
        clerk(),
        "renew-licence",
        json!({"licence": &followed_licence, "statement": "Desk renewal"}),
        "followed-renewal",
    )
    .await;
    let (status, value) = command(
        &fixture,
        clerk(),
        followed,
        "submit",
        "followed-submit",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let rows = list(
        &fixture,
        citizen(CITIZEN),
        &format!("?action=renew-licence&target={followed_licence}"),
    )
    .await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], json!(followed));
    assert_eq!(rows[0]["partyRole"], "subject");
    fixture.finish().await;
}

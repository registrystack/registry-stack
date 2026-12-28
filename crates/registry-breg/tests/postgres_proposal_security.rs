// SPDX-License-Identifier: Apache-2.0
//! Signed Proposal grants preserve receipt identity and current Record disclosure.
#![cfg(feature = "postgres-test")]
#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/consent_fixture.rs"]
#[allow(dead_code)]
mod consent_fixture;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use registry_breg::{
    api::{VerifiedClaimValue, VerifiedRequestClaims},
    auth::{AuthorityClaimConfig, RegistryAuthenticator},
    compiler::{compile_project, CompileProfile},
    contract::parse_project_json,
    task_grant::{TaskGrantBinding, TaskGrantError, TaskGrantStatusChecker},
};
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{oidc_verifier_config, MockIdp};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

fn source(membership: bool) -> Value {
    let boundary = json!([{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]);
    let targets = json!([{"recordType":"target","rowBoundaries":boundary}]);
    let mut reader = json!({"recordType":"target","operations":["get","list"],"readableFields":["name"],
        "rowBoundaries":[{"field":"jurisdiction","claim":"recordJurisdiction","operator":"equals"}]});
    if membership {
        reader["rowBoundaries"]
            .as_array_mut()
            .unwrap()
            .push(json!({"field":"organization","membership":"membership"}));
    }
    let mut source = json!({"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
        "project":{"id":"proposal-security","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://proposal.example.test"},
        "datasets":{"directory": {}},"recordTypes":{
            "organization": {"primaryDataset":"directory","route":"organizations","mutationMode":"mutable",
                "fields":[{"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"}]},
            "membership": {"primaryDataset":"directory","route":"memberships","mutationMode":"mutable","fields":[
                {"id":"organization","type":"reference","target":"organization","required":true,"classification":"internal"},
                {"id":"principal","type":"string","required":true,"maximumLength":64,"classification":"restricted"},
                {"id":"active","type":"boolean","required":true,"classification":"internal"}]},
            "target": {"primaryDataset":"directory","route":"targets","mutationMode":"mutable",
                "mutationPolicy":{"patch":"proposal-required"},"fields":[
                    {"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                    {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                    {"id":"organization","type":"reference","target":"organization","required":true,"classification":"internal"}]}},
        "actions":{"correct-name": {"execution":{"mode":"proposal","proposal":{"review":{"type":"none"},
            "reviewContext":{"id":"review-name","fields":{"currentName":{"type":"record","input":"target","field":"name"},"proposedName":{"type":"input","input":"value"}}},
            "application":{"mode":"manual"},"retention":{"mode":"operator-erase"}}},
            "inputs":[{"id":"target","type":"reference","target":"target","required":true,"classification":"internal"},
                {"id":"value","type":"string","required":true,"maximumLength":64,"classification":"internal"}],
            "commitGuards":{"targets":[{"input":"target","revision":"unchanged"}]},
            "plan":{"type":"fixed","effects":[{"id":"name","target":{"fromInput":"target"},"operation":"patch","set":{"name":{"fromInput":"value"}}}]}}},
        "accessProfiles":{"clerk": {"default":true,"principalClaim":"registry_principal","requiredScopes":["proposal:manage"],
            "requiredPurposes":["registry-administration"],"permissions":{"records":[
                {"recordType":"organization","operations":["create","get"],"readableFields":["name"],"writableFields":["name"],"rowBoundaries":"unrestricted"},
                {"recordType":"membership","operations":["create","get","patch"],"readableFields":["organization","principal","active"],
                    "writableFields":["organization","principal","active"],"rowBoundaries":"unrestricted"},
                {"recordType":"target","operations":["create","get"],"readableFields":["name","jurisdiction","organization"],
                    "writableFields":["name","jurisdiction","organization"],"rowBoundaries":boundary}],
                "actions":[{"action":"correct-name","operations":["start"],"targets":targets}],
                "proposals":[{"action":"correct-name","operations":["get","edit","submit","cancel"],"party":"owner","readableInputs":["target","value"],"targets":targets}]}},
            "task-reviewer": {"principalClaim":"registry_principal","actorKind":"agent","requesterClients":["agent-client"],
                "requiredScopes":["proposal:manage"],"requiredPurposes":["registry-administration"],
                "taskGrant":{"sourceIssuer":"https://casework.example"},"permissions":{"records":[reader],
                    "actions":[{"action":"correct-name","operations":["start"],"targets":targets}],
                    "proposals":[{"action":"correct-name","operations":["get","edit","submit","get-review-context"],
                        "party":"owner","readableInputs":["target","value"],"readableContextFields":["currentName","proposedName"],"targets":targets}]}}}});
    if membership {
        source["recordTypes"]["membership"]["membership"] = json!({"key":"organization","principal":"principal","active":"active","profiles":["clerk","task-reviewer"]});
        separate_membership_admin(&mut source);
    }
    source
}

/// Remove a profile from the project and from the membership source that
/// lists it, so the source keeps naming only declared profiles.
fn remove_profile(project: &mut Value, id: &str) {
    project["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .remove(id);
    project["recordTypes"]["membership"]["membership"]["profiles"]
        .as_array_mut()
        .unwrap()
        .retain(|profile| profile != id);
}

/// List a profile on the membership source its grants are bounded by.
fn list_membership_profile(project: &mut Value, id: &str) {
    project["recordTypes"]["membership"]["membership"]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!(id));
}

/// A profile bounded through `membership` cannot also write it, so a
/// separate administrator with the same token keeps the membership rows, and
/// reads the organisations a row may name.
fn separate_membership_admin(source: &mut Value) {
    let records = source["accessProfiles"]["clerk"]["permissions"]["records"]
        .as_array_mut()
        .unwrap();
    let position = records
        .iter()
        .position(|grant| grant["recordType"] == "membership")
        .unwrap();
    let grant = records.remove(position);
    source["accessProfiles"]["membership-admin"] = json!({
        "principalClaim":"registry_principal","requiredScopes":["proposal:manage"],
        "requiredPurposes":["registry-administration"],"permissions":{"records":[grant,
            {"recordType":"organization","operations":["get"],"readableFields":[],"rowBoundaries":"unrestricted"}]}
    });
}

fn compile(source: Value) -> registry_breg::CompiledRegistry {
    compile_project(
        &parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap(),
        &[],
        CompileProfile::Authoring,
    )
    .unwrap()
}

fn registry(membership: bool) -> registry_breg::CompiledRegistry {
    compile(source(membership))
}

fn clerk() -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        "author",
        BTreeSet::from(["proposal:manage".into()]),
        Some("registry-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string("zone-a").unwrap(),
        )]),
    )
    .unwrap()
}

fn human_clerk() -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "registry_principal",
        "author",
        BTreeSet::from(["proposal:manage".into()]),
        Some("registry-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string("zone-a").unwrap(),
        )]),
        registry_platform_oidc::ActorKind::Human,
    )
    .unwrap()
}

struct Status {
    active: AtomicBool,
    calls: AtomicUsize,
}
impl TaskGrantStatusChecker for Status {
    fn check<'a>(
        &'a self,
        _: &'a TaskGrantBinding,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), TaskGrantError>> + Send + 'a>>
    {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            if self.active.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(TaskGrantError::Refused)
            }
        })
    }
}

async fn authenticator(
    registry: &registry_breg::CompiledRegistry,
    idp: &MockIdp,
) -> RegistryAuthenticator {
    let mut verifier = oidc_verifier_config(idp.issuer(), vec!["urn:example:breg".into()]);
    verifier.allowed_clients = vec!["agent-client".into()];
    RegistryAuthenticator::new(
        registry,
        verifier,
        Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        )),
        AuthorityClaimConfig::new("registry_principal", Some("registry_purpose".into())),
    )
    .unwrap()
}

fn token(grant: u64, permissions: Value) -> Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    json!({"aud":"urn:example:breg","sub":"author","azp":"agent-client","registry_principal":"author",
        "registry_actor_kind":"agent","registry_purpose":"registry-administration","scope":"proposal:manage",
        "registry_grant_id":format!("00000000-0000-4000-8000-{grant:012x}"),"registry_approver":"h:approver",
        "registry_grant_source_issuer":"https://casework.example","registry_grant_client":"agent-client",
        "registry_grant_resource":"urn:example:breg","registry_grant_exp":now+600,"exp":now+900,
        "registry_grant_bounds":{"type":"breg","permissions":permissions},
        "identity":{"jurisdiction":"zone-a","recordJurisdiction":"zone-a"},"jurisdiction":"zone-b","recordJurisdiction":"zone-b"})
}

async fn send(
    http: &client_http::ClientHttp,
    method: Method,
    path: &str,
    body: Value,
    key: Option<&str>,
    etag: Option<&str>,
) -> (StatusCode, Value, Option<String>) {
    let mut request = registry_platform_httputil::reqwest_client()
        .request(method, format!("{}{path}", http.base_url))
        .header("content-type", "application/json");
    if let Some(key) = key {
        request = request.header("idempotency-key", key);
    }
    if let Some(etag) = etag {
        request = request.header("if-match", etag);
    }
    if !body.is_null() {
        request = request.json(&body);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    let etag = response
        .headers()
        .get("etag")
        .map(|value| value.to_str().unwrap().to_owned());
    (status, response.json().await.unwrap(), etag)
}

/// Membership rows are written by their administrator, everything else by
/// the clerk.
fn record_profile(route: &str) -> &'static str {
    if route == "memberships" {
        "membership-admin"
    } else {
        "clerk"
    }
}

async fn create(http: &client_http::ClientHttp, route: &str, data: Value, key: &str) -> String {
    let (status, value, _) = send(
        http,
        Method::POST,
        &format!(
            "/v1/records/{route}?accessProfile={}",
            record_profile(route)
        ),
        json!({"data":data}),
        Some(key),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    value["data"]["recordId"].as_str().unwrap().to_owned()
}

async fn seed(fixture: &client_http::ClientFixture) -> (String, String) {
    let organization = create(
        &fixture.http,
        "organizations",
        json!({"name":"Unit"}),
        "organization",
    )
    .await;
    let target = create(
        &fixture.http,
        "targets",
        json!({"name":"current-name-canary","jurisdiction":"zone-a","organization":organization}),
        "target",
    )
    .await;
    (organization, target)
}

async fn set_membership_active(http: &client_http::ClientHttp, membership: &str, active: bool) {
    let path = format!("/v1/records/memberships/{membership}?accessProfile=membership-admin");
    let (code, _, etag) = send(http, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(code, StatusCode::OK);
    let response = registry_platform_httputil::reqwest_client()
        .patch(format!("{}{path}", http.base_url))
        .header("content-type", "application/json-patch+json")
        .header("if-match", etag.unwrap())
        .header(
            "idempotency-key",
            format!("membership-{membership}-{active}"),
        )
        .json(&json!([{"op":"replace","path":"/data/active","value":active}]))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_proposal_start_and_lifecycle_receipts_reject_sibling_grants() {
    let status = Arc::new(Status {
        active: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    let checker = status.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        registry(false),
        clerk(),
        move |service| service.with_task_status(checker),
    )
    .await;
    let (_, target) = seed(&fixture).await;
    let idp = MockIdp::start().await;
    let auth = authenticator(&fixture.registry, &idp).await;
    let start_bounds = json!([{"collection":"action:correct-name","operations":["start"]}]);
    let first = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(token(1, start_bounds.clone())))
                .await
                .unwrap(),
        )
        .await;
    let sibling = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(token(2, start_bounds)))
                .await
                .unwrap(),
        )
        .await;
    let path = "/v1/actions/correct-name/proposals?accessProfile=task-reviewer";
    let body = json!({"input":{"target":target,"value":"After"}});
    let (code, draft, etag) = send(
        &first,
        Method::POST,
        path,
        body.clone(),
        Some("same-start"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{draft}");
    let (code, replay, _) = send(
        &first,
        Method::POST,
        path,
        body.clone(),
        Some("same-start"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{replay}");
    assert_eq!(draft, replay);
    for intent in ["observeReceipt", "settleReceipt"] {
        let request = json!({(intent):{"command":body,"actionId":draft["actionId"],"actionRevision":draft["actionRevision"]}});
        let (status, receipt, _) = send(
            &first,
            Method::POST,
            path,
            request.clone(),
            Some("same-start"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(receipt, draft);
        let (status, _, _) = send(
            &sibling,
            Method::POST,
            path,
            request,
            Some("same-start"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
    }
    let (code, error, _) = send(&sibling, Method::POST, path, body, Some("same-start"), None).await;
    assert_eq!(
        code,
        StatusCode::CONFLICT,
        "sibling Start grant recovered receipt: {error}"
    );
    let id = draft["id"].as_str().unwrap();
    let lifecycle_bounds = json!([{"collection":format!("proposal:{id}"),"operations":["get","edit","submit","get-review-context"]}]);
    let lifecycle = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(token(3, lifecycle_bounds.clone())))
                .await
                .unwrap(),
        )
        .await;
    let sibling_lifecycle = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(token(4, lifecycle_bounds)))
                .await
                .unwrap(),
        )
        .await;
    let path = format!("/v1/proposals/{id}/edit?accessProfile=task-reviewer");
    let body = json!({"input":{"target":target,"value":"Edited"}});
    let (code, edited, _) = send(
        &lifecycle,
        Method::POST,
        &path,
        body.clone(),
        Some("same-edit"),
        etag.as_deref(),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{edited}");
    let (code, replay, _) = send(
        &lifecycle,
        Method::POST,
        &path,
        body.clone(),
        Some("same-edit"),
        etag.as_deref(),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{replay}");
    assert_eq!(edited, replay);
    let read = |intent: &str| {
        json!({(intent):{"command":body,"actionId":draft["actionId"],"actionRevision":draft["actionRevision"],
        "submissionVersion":draft["submissionVersion"],"revision":draft["revision"]}})
    };
    for intent in ["observeReceipt", "settleReceipt"] {
        let (status, receipt, _) = send(
            &lifecycle,
            Method::POST,
            &path,
            read(intent),
            Some("same-edit"),
            etag.as_deref(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(receipt, edited);
        let (status, _, _) = send(
            &sibling_lifecycle,
            Method::POST,
            &path,
            read(intent),
            Some("same-edit"),
            etag.as_deref(),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
    }
    let (code, error, _) = send(
        &sibling_lifecycle,
        Method::POST,
        &path,
        body.clone(),
        Some("same-edit"),
        etag.as_deref(),
    )
    .await;
    assert_eq!(
        code,
        StatusCode::CONFLICT,
        "sibling lifecycle grant recovered receipt: {error}"
    );
    let count: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*)::bigint FROM registry_internal.registry_proposal_state",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 1);
    let revision: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT workflow_revision FROM registry_internal.registry_proposal_state",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(revision, 2, "siblings cause no transition");
    status.active.store(false, Ordering::SeqCst);
    for intent in ["observeReceipt", "settleReceipt"] {
        let (status, _, _) = send(
            &lifecycle,
            Method::POST,
            &path,
            read(intent),
            Some("same-edit"),
            etag.as_deref(),
        )
        .await;
        assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    }
    let (code, _, _) = send(
        &first,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=task-reviewer",
        json!({"input":{"target":target,"value":"After"}}),
        Some("same-start"),
        None,
    )
    .await;
    assert_eq!(
        code,
        StatusCode::PRECONDITION_FAILED,
        "replay checks current grant status"
    );
    assert!(status.calls.load(Ordering::SeqCst) >= 7);
    drop(first);
    drop(sibling);
    drop(lifecycle);
    drop(sibling_lifecycle);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn task_grant_get_requires_the_exact_application_actor_bound() {
    let status = Arc::new(Status {
        active: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    let checker = status.clone();
    let mut project = source(false);
    project["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("apply"));
    project["accessProfiles"]["task-reviewer"]["permissions"]["proposals"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("get-application-actor"));
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(project),
        clerk(),
        move |service| service.with_task_status(checker),
    )
    .await;
    let (_, target) = seed(&fixture).await;
    let (code, draft, etag) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"target":target,"value":"Applied"}}),
        Some("actor-bound-start"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{draft}");
    let id = draft["id"].as_str().unwrap();
    let (code, submitted, etag) = send(
        &fixture.http,
        Method::POST,
        &format!("/v1/proposals/{id}/submit?accessProfile=clerk"),
        json!({}),
        Some("actor-bound-submit"),
        etag.as_deref(),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{submitted}");
    let (code, applied, _) = send(
        &fixture.http,
        Method::POST,
        &format!("/v1/proposals/{id}/apply?accessProfile=clerk"),
        json!({
            "submissionVersion": submitted["submissionVersion"],
            "effectDigest": submitted["effectDigest"],
        }),
        Some("actor-bound-apply"),
        etag.as_deref(),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{applied}");

    let idp = MockIdp::start().await;
    let auth = authenticator(&fixture.registry, &idp).await;
    let missing_actor_bound = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(token(
                7,
                json!([
                    {"collection":format!("proposal:{id}"),"operations":["get"]},
                    {"collection":"proposal:00000000-0000-4000-8000-000000000099","operations":["get-application-actor"]}
                ]),
            )))
            .await
            .unwrap(),
        )
        .await;
    for suffix in ["", "/submissions/1"] {
        let (code, concealed, _) = send(
            &missing_actor_bound,
            Method::GET,
            &format!("/v1/proposals/{id}{suffix}?accessProfile=task-reviewer"),
            Value::Null,
            None,
            None,
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{concealed}");
        assert!(
            concealed.pointer("/application/appliedBy").is_none(),
            "{concealed}"
        );
        assert!(
            concealed.pointer("/application/appliedAt").is_none(),
            "{concealed}"
        );
    }

    let disclosed = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(token(
                8,
                json!([{"collection":format!("proposal:{id}"),"operations":["get","get-application-actor"]}]),
            )))
            .await
            .unwrap(),
        )
        .await;
    for suffix in ["", "/submissions/1"] {
        let (code, value, _) = send(
            &disclosed,
            Method::GET,
            &format!("/v1/proposals/{id}{suffix}?accessProfile=task-reviewer"),
            Value::Null,
            None,
            None,
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{value}");
        assert!(value.pointer("/application/appliedBy").is_some(), "{value}");
        assert!(value.pointer("/application/appliedAt").is_some(), "{value}");
    }
    assert!(status.calls.load(Ordering::SeqCst) >= 4);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_context_requires_record_grant_and_current_membership() {
    let status = Arc::new(Status {
        active: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    let checker = status.clone();
    let mut source = source(true);
    source["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"]["fields"]
        ["changes"] = json!({"type":"changes","recordType":"target","fields":["name"]});
    source["accessProfiles"]["task-reviewer"]["permissions"]["proposals"][0]
        ["readableContextFields"]
        .as_array_mut()
        .unwrap()
        .push(json!("changes"));
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"] =
        json!(["get", "list", "edit", "submit", "cancel"]);
    source["actions"]["correct-name"]["execution"]["proposal"]["attachments"] = json!([
        {"id":"support","required":false,"maximumBytes":4096,"contentTypes":["text/plain"],"classification":"restricted"},
        {"id":"absent","required":false,"maximumBytes":4096,"contentTypes":["text/plain"],"classification":"restricted"},
        {"id":"private","required":false,"maximumBytes":4096,"contentTypes":["text/plain"],"classification":"restricted"}
    ]);
    source["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"]["fields"]
        ["document"] = json!({"type":"document","slot":"support"});
    source["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"]["fields"]
        ["optionalDocument"] = json!({"type":"document","slot":"absent"});
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableAttachments"] =
        json!(["support"]);
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["writableAttachments"] =
        json!(["support"]);
    source["accessProfiles"]["task-reviewer"]["permissions"]["proposals"][0]["operations"] =
        json!(["get-review-context"]);
    source["accessProfiles"]["task-reviewer"]["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("readableInputs");
    source["accessProfiles"]["task-reviewer"]["permissions"]["proposals"][0]
        ["readableContextFields"]
        .as_array_mut()
        .unwrap()
        .extend([json!("document"), json!("optionalDocument")]);
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(source),
        clerk(),
        move |service| service.with_task_status(checker),
    )
    .await;
    let (organization, target) = seed(&fixture).await;
    let (code, draft, etag) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"target":target,"value":"Proposed"}}),
        Some("review-start"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{draft}");
    let id = draft["id"].as_str().unwrap();
    let upload = registry_platform_httputil::reqwest_client()
        .patch(format!(
            "{}/v1/proposals/{id}/attachments/support?accessProfile=clerk",
            fixture.http.base_url
        ))
        .header("if-match", etag.as_deref().unwrap())
        .header("idempotency-key", "review-document-upload")
        .header("content-type", "text/plain")
        .body("frozen-review-document")
        .send()
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::OK);
    let etag = upload.headers()["etag"].to_str().unwrap().to_owned();
    let (code, value, _) = send(
        &fixture.http,
        Method::POST,
        &format!("/v1/proposals/{id}/submit?accessProfile=clerk"),
        json!({}),
        Some("review-submit"),
        Some(&etag),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{value}");
    for path in [
        format!("/v1/proposals/{id}?accessProfile=clerk"),
        "/v1/proposals?accessProfile=clerk".to_owned(),
    ] {
        let (code, public, _) =
            send(&fixture.http, Method::GET, &path, Value::Null, None, None).await;
        assert_eq!(code, StatusCode::OK, "{public}");
        let serialized = public.to_string();
        for hidden in [
            "current-name-canary",
            "currentName",
            "proposedName",
            "acceptedBinding",
            "\"result\"",
            "uploadedBy",
            "submitterReference",
            "applierReference",
        ] {
            assert!(
                !serialized.contains(hidden),
                "ordinary Proposal read disclosed {hidden}"
            );
        }
    }
    for suffix in ["review-context", "review-status"] {
        let (code, public, _) = send(
            &fixture.http,
            Method::GET,
            &format!("/v1/proposals/{id}/{suffix}?accessProfile=clerk"),
            Value::Null,
            None,
            None,
        )
        .await;
        assert_eq!(
            code,
            StatusCode::FORBIDDEN,
            "ordinary reader gained {suffix}: {public}"
        );
    }
    let idp = MockIdp::start().await;
    let auth = authenticator(&fixture.registry, &idp).await;
    let proposal_bound =
        json!({"collection":format!("proposal:{id}"),"operations":["get","get-review-context"]});
    let record_bound = json!({"collection":"targets","operations":["get","list"]});
    let composed = token(5, json!([proposal_bound, record_bound]));
    let reader = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(composed.clone()))
                .await
                .unwrap(),
        )
        .await;
    let path = format!("/v1/proposals/{id}/review-context?accessProfile=task-reviewer");
    let batch_path = format!("/v1/proposals/review-context?accessProfile=task-reviewer&ids={id}");
    let record_path = format!("/v1/records/targets/{target}?accessProfile=task-reviewer");
    assert_eq!(
        send(&reader, Method::GET, &record_path, Value::Null, None, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (code, value, _) = send(&reader, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(
        code,
        StatusCode::NOT_FOUND,
        "absent membership released current Record: {value}"
    );
    assert!(!value.to_string().contains("current-name-canary"));
    let (batch_code, batch, _) =
        send(&reader, Method::GET, &batch_path, Value::Null, None, None).await;
    assert_eq!(batch_code, StatusCode::OK);
    assert_eq!(batch, json!({"items":[{"id":id,"status":"concealed"}]}));
    let membership = create(
        &fixture.http,
        "memberships",
        json!({"organization":organization,"principal":"author","active":true}),
        "membership",
    )
    .await;
    assert_eq!(
        send(&reader, Method::GET, &record_path, Value::Null, None, None)
            .await
            .0,
        StatusCode::OK
    );
    let (code, value, _) = send(&reader, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(
        code,
        StatusCode::OK,
        "composed static Record and Proposal bounds: {value}"
    );
    assert_eq!(
        value["context"]["fields"]["currentName"],
        "current-name-canary"
    );
    assert_review_contract(&fixture.registry, &value);
    let (batch_code, batch, _) =
        send(&reader, Method::GET, &batch_path, Value::Null, None, None).await;
    assert_eq!(batch_code, StatusCode::OK);
    assert_eq!(
        batch,
        json!({"items":[{"id":id,"status":"visible","context":value}]})
    );
    let (code, sibling, _) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"target":target,"value":"Different proposal"}}),
        Some("review-sibling"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{sibling}");
    let sibling = sibling["id"].as_str().unwrap();
    let absent = uuid::Uuid::new_v4();
    let (batch_code, batch, _) = send(
        &reader,
        Method::GET,
        &format!("{batch_path},{sibling},{absent}"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(batch_code, StatusCode::OK, "{batch}");
    assert_eq!(
        batch,
        json!({"items":[{"id":id,"status":"visible","context":value},
            {"id":sibling,"status":"concealed"},{"id":absent,"status":"concealed"}]})
    );
    assert_eq!(
        value["context"]["fields"]["changes"],
        json!([{
            "recordId":target,"operation":"patch","before":{"name":"current-name-canary"},"after":{"name":"Proposed"}
        }])
    );
    let document = &value["context"]["fields"]["document"];
    assert_eq!(document["type"], "document");
    assert_eq!(document["byteSize"], "frozen-review-document".len());
    assert!(value["context"]["fields"]["optionalDocument"].is_null());
    let saved_download = format!(
        "{}&accessProfile=task-reviewer",
        document["download"]["path"].as_str().unwrap()
    );
    let response = registry_platform_httputil::reqwest_client()
        .get(format!("{}{}", reader.base_url, saved_download))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "text/plain");
    assert_eq!(response.headers()["content-disposition"], "attachment");
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(
        response.bytes().await.unwrap().as_ref(),
        b"frozen-review-document"
    );
    let wrong_digest = format!("sha256%3A{}", "f".repeat(64));
    for (refused, expected) in [
        (
            format!("/v1/proposals/{id}?accessProfile=task-reviewer"),
            StatusCode::FORBIDDEN,
        ),
        (
            format!("/v1/proposals/{id}/attachments/support?submissionVersion=1&accessProfile=task-reviewer"),
            StatusCode::FORBIDDEN,
        ),
        (
            saved_download.replace("attachments/support", "attachments/private"),
            StatusCode::NOT_FOUND,
        ),
        (
            saved_download.replace("reviewContextField=document", "reviewContextField=optionalDocument"),
            StatusCode::NOT_FOUND,
        ),
        (
            saved_download.replace("submissionVersion=1", "submissionVersion=2"),
            StatusCode::NOT_FOUND,
        ),
        (
            saved_download.replace(value["effectDigest"].as_str().unwrap().replace(':', "%3A").as_str(), &wrong_digest),
            StatusCode::NOT_FOUND,
        ),
        (
            saved_download.replace(value["context"]["contract"]["schemaDigest"].as_str().unwrap().replace(':', "%3A").as_str(), &wrong_digest),
            StatusCode::NOT_FOUND,
        ),
        (
            saved_download.replace("accessProfile=task-reviewer", "accessProfile=clerk"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let response = registry_platform_httputil::reqwest_client().get(format!("{}{}", reader.base_url, refused)).send().await.unwrap();
        assert_eq!(response.status(), expected, "{refused}");
    }
    for (method, expected) in [
        (Method::PATCH, StatusCode::NOT_FOUND),
        (Method::DELETE, StatusCode::NOT_FOUND),
        (Method::POST, StatusCode::FORBIDDEN),
    ] {
        let denied_path = if method == Method::POST {
            format!("/v1/proposals/{id}/submit?accessProfile=task-reviewer")
        } else {
            saved_download.clone()
        };
        let response = registry_platform_httputil::reqwest_client()
            .request(method, format!("{}{}", reader.base_url, denied_path))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    let (code, concealed, _) = send(
        &reader,
        Method::GET,
        &format!("/v1/proposals/{id}/review-status?accessProfile=task-reviewer"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(
        code,
        StatusCode::FORBIDDEN,
        "context authority gained status: {concealed}"
    );
    for permissions in [
        json!([proposal_bound]),
        json!([proposal_bound,{"collection":"targets","operations":["get"]}]),
    ] {
        let caller = fixture
            .client_for(
                auth.authenticate(&idp.mint_token(token(6, permissions)))
                    .await
                    .unwrap(),
            )
            .await;
        let (code, value, _) = send(&caller, Method::GET, &path, Value::Null, None, None).await;
        assert_eq!(
            code,
            StatusCode::NOT_FOUND,
            "missing static Record permission disclosed context: {value}"
        );
        assert_eq!(
            registry_platform_httputil::reqwest_client()
                .get(format!("{}{}", caller.base_url, saved_download))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    for (claim, value, expected) in [
        (
            "registry_grant_source_issuer",
            json!("https://other.example"),
            StatusCode::FORBIDDEN,
        ),
        (
            "identity",
            json!({"jurisdiction":"zone-a","recordJurisdiction":"zone-b"}),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let mut wrong = composed.clone();
        wrong[claim] = value;
        let caller = fixture
            .client_for(auth.authenticate(&idp.mint_token(wrong)).await.unwrap())
            .await;
        let (code, value, _) = send(&caller, Method::GET, &path, Value::Null, None, None).await;
        assert_eq!(
            code, expected,
            "mismatched source or row bound disclosed context: {value}"
        );
    }
    let entity = &fixture.registry.entities()["membership"];
    let column = &entity.fields["active"].physical_name;
    fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.\"{}\" SET \"{column}\"=false WHERE record_id=$1::text::uuid",
                entity.physical_table
            ),
            &[&membership],
        )
        .await
        .unwrap();
    assert_eq!(
        send(&reader, Method::GET, &record_path, Value::Null, None, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (code, value, _) = send(&reader, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(
        code,
        StatusCode::NOT_FOUND,
        "committed membership revocation disclosed context: {value}"
    );
    assert!(!value.to_string().contains("current-name-canary"));
    let (batch_code, batch, _) =
        send(&reader, Method::GET, &batch_path, Value::Null, None, None).await;
    assert_eq!(batch_code, StatusCode::OK);
    assert_eq!(batch, json!({"items":[{"id":id,"status":"concealed"}]}));
    assert_eq!(
        registry_platform_httputil::reqwest_client()
            .get(format!("{}{}", reader.base_url, saved_download))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND,
        "a saved document link must rerun current membership"
    );
    fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.\"{}\" SET \"{column}\"=true WHERE record_id=$1::text::uuid",
                entity.physical_table
            ),
            &[&membership],
        )
        .await
        .unwrap();
    assert_eq!(
        registry_platform_httputil::reqwest_client()
            .get(format!("{}{}", reader.base_url, saved_download))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    status.active.store(false, Ordering::SeqCst);
    assert_eq!(
        send(&reader, Method::GET, &path, Value::Null, None, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        registry_platform_httputil::reqwest_client()
            .get(format!("{}{}", reader.base_url, saved_download))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND,
        "a saved document link must check task-grant status"
    );
    status.active.store(true, Ordering::SeqCst);
    fixture.audit_capture.fail_after(1);
    let failed_audit = registry_platform_httputil::reqwest_client()
        .get(format!("{}{}", reader.base_url, saved_download))
        .send()
        .await
        .unwrap();
    assert_eq!(
        failed_audit.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "terminal audit failure withholds exact document bytes"
    );
    assert!(!failed_audit
        .text()
        .await
        .unwrap()
        .contains("frozen-review-document"));
    let (batch_code, batch, _) =
        send(&reader, Method::GET, &batch_path, Value::Null, None, None).await;
    assert_eq!(batch_code, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!batch.to_string().contains("current-name-canary"));
    drop(reader);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn saved_review_document_requires_current_subject_consent() {
    let mut project = source(false);
    let consent = consent_fixture::source();
    let mut decision = consent["recordTypes"]["consent-decision"].clone();
    decision["primaryDataset"] = json!("directory");
    decision["fields"][0]["target"] = json!("target");
    project["recordTypes"]
        .as_object_mut()
        .unwrap()
        .insert("consent-decision".to_owned(), decision);
    let mut record_consent = consent["actions"]["record-consent"].clone();
    record_consent["inputs"][0]["target"] = json!("target");
    project["actions"]["record-consent"] = record_consent;
    project["recipients"] = json!({"organizations":[{"id":"review-org","name":"Review organization","contact":"privacy@example.test","clients":["agent-client"]}]});
    project["vocabularies"] = json!({"data-use-purpose": {"values":["registry-administration"]}, "consent-decision": {"values":["given","withdrawn","refused","invalidated"]}});
    project["actions"]["correct-name"]["execution"]["proposal"]["attachments"] = json!([
        {"id":"support","required":true,"maximumBytes":4096,"contentTypes":["text/plain"],"classification":"restricted"}
    ]);
    project["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"]["fields"]
        ["document"] = json!({"type":"document","slot":"support"});
    project["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableAttachments"] =
        json!(["support"]);
    project["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["writableAttachments"] =
        json!(["support"]);
    project["accessProfiles"]["clerk"]["permissions"]["actions"].as_array_mut().unwrap().push(json!({"action":"record-consent","operations":["invoke"],
        "targets":[{"recordType":"target","rowBoundaries":"unrestricted"},{"recordType":"consent-decision","rowBoundaries":"unrestricted"}],"results":["decision"]}));
    project["accessProfiles"]["task-reviewer"]["permissions"]
        .as_object_mut()
        .unwrap()
        .remove("actions");
    project["accessProfiles"]["task-reviewer"]["permissions"]["records"][0]["requireConsent"] =
        json!([{"record":"consent-decision","on":"id"}]);
    project["accessProfiles"]["task-reviewer"]["permissions"]["proposals"][0]["operations"] =
        json!(["get-review-context"]);
    project["accessProfiles"]["task-reviewer"]["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("readableInputs");
    project["accessProfiles"]["task-reviewer"]["permissions"]["proposals"][0]
        ["readableContextFields"] = json!(["currentName", "proposedName", "document"]);
    let status = Arc::new(Status {
        active: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(project),
        clerk(),
        move |service| service.with_task_status(status),
    )
    .await;
    let (_, target) = seed(&fixture).await;
    let (code, draft, etag) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"target":target,"value":"Consented proposed name"}}),
        Some("consent-document-start"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{draft}");
    let id = draft["id"].as_str().unwrap();
    let upload = registry_platform_httputil::reqwest_client()
        .patch(format!(
            "{}/v1/proposals/{id}/attachments/support?accessProfile=clerk",
            fixture.http.base_url
        ))
        .header("if-match", etag.unwrap())
        .header("idempotency-key", "consent-document-upload")
        .header("content-type", "text/plain")
        .body("consent-bound-document-bytes")
        .send()
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::OK);
    let etag = upload.headers()["etag"].to_str().unwrap().to_owned();
    let (code, submitted, _) = send(
        &fixture.http,
        Method::POST,
        &format!("/v1/proposals/{id}/submit?accessProfile=clerk"),
        json!({}),
        Some("consent-document-submit"),
        Some(&etag),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{submitted}");
    let idp = MockIdp::start().await;
    let auth = authenticator(&fixture.registry, &idp).await;
    let reader = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(token(
                90,
                json!([
                    {"collection":format!("proposal:{id}"),"operations":["get-review-context"]},
                    {"collection":"targets","operations":["get","list"]}
                ]),
            )))
            .await
            .unwrap(),
        )
        .await;
    let context_path = format!("/v1/proposals/{id}/review-context?accessProfile=task-reviewer");
    assert_eq!(
        send(&reader, Method::GET, &context_path, Value::Null, None, None)
            .await
            .0,
        StatusCode::NOT_FOUND,
        "no current consent"
    );
    let consent_input = |decision: &str| {
        json!({"input":{"subject":target,"recipient":"review-org","purpose":"registry-administration",
        "scope":"task-reviewer","decision":decision,"effectiveAt":chrono::Utc::now().to_rfc3339(),"expiresAt":(chrono::Utc::now()+chrono::Duration::days(1)).to_rfc3339()}})
    };
    let (code, given, _) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/record-consent?accessProfile=clerk",
        consent_input("given"),
        Some("consent-document-given"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{given}");
    let (code, context, _) =
        send(&reader, Method::GET, &context_path, Value::Null, None, None).await;
    assert_eq!(code, StatusCode::OK, "{context}");
    assert_review_contract(&fixture.registry, &context);
    let path = format!(
        "{}&accessProfile=task-reviewer",
        context["context"]["fields"]["document"]["download"]["path"]
            .as_str()
            .unwrap()
    );
    let download = registry_platform_httputil::reqwest_client()
        .get(format!("{}{}", reader.base_url, path))
        .send()
        .await
        .unwrap();
    assert_eq!(download.status(), StatusCode::OK);
    assert_eq!(
        download.bytes().await.unwrap().as_ref(),
        b"consent-bound-document-bytes"
    );
    let (code, revoked, _) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/record-consent?accessProfile=clerk",
        consent_input("withdrawn"),
        Some("consent-document-withdrawn"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{revoked}");
    assert_eq!(
        send(&reader, Method::GET, &context_path, Value::Null, None, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        registry_platform_httputil::reqwest_client()
            .get(format!("{}{}", reader.base_url, path))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND,
        "cached document metadata cannot bypass current subject consent"
    );
    drop(reader);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_service_assessment_preserves_scope_actor_target_and_record_disclosure() {
    let mut project = source(false);
    let mut service = project["accessProfiles"]["task-reviewer"].clone();
    service["actorKind"] = json!("service");
    service["requiredScopes"] = json!(["proposal:assess"]);
    service["requiredPurposes"] = json!(["automatic-assessment"]);
    service.as_object_mut().unwrap().remove("taskGrant");
    service["permissions"]
        .as_object_mut()
        .unwrap()
        .remove("actions");
    service["permissions"]["proposals"][0]["operations"] = json!(["get-review-context"]);
    service["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("readableInputs");
    service["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("party");
    let mut human = service.clone();
    human["actorKind"] = json!("human");
    let mut narrow = service.clone();
    narrow["permissions"]["proposals"][0]["readableContextFields"] = json!(["proposedName"]);
    project["accessProfiles"]["assessment"] = service;
    project["accessProfiles"]["human-review"] = human;
    project["accessProfiles"]["narrow-assessment"] = narrow;
    let fixture = client_http::ClientFixture::start(compile(project), clerk()).await;
    let (_, target) = seed(&fixture).await;
    let (code, draft, etag) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"target":target,"value":"Frozen requested name"}}),
        Some("assessment-start"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{draft}");
    let id = draft["id"].as_str().unwrap();
    let (code, submitted, _) = send(
        &fixture.http,
        Method::POST,
        &format!("/v1/proposals/{id}/submit?accessProfile=clerk"),
        json!({}),
        Some("assessment-submit"),
        etag.as_deref(),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{submitted}");
    let idp = MockIdp::start().await;
    let auth = authenticator(&fixture.registry, &idp).await;
    let claims = |scope: &str, purpose: &str, target_zone: &str, record_zone: &str| {
        json!({"aud":"urn:example:breg","sub":"assessor","azp":"agent-client",
            "registry_principal":"assessor","registry_actor_kind":"service",
            "registry_purpose":purpose,"scope":scope,
            "jurisdiction":target_zone,"recordJurisdiction":record_zone})
    };
    let caller = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(claims(
                "proposal:assess",
                "automatic-assessment",
                "zone-a",
                "zone-a",
            )))
            .await
            .unwrap(),
        )
        .await;
    let path = format!("/v1/proposals/{id}/review-context?accessProfile=assessment");
    let (code, context, _) = send(&caller, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(code, StatusCode::OK, "{context}");
    assert_eq!(context["submissionVersion"], submitted["submissionVersion"]);
    assert_eq!(context["effectDigest"], submitted["effectDigest"]);
    assert_eq!(
        context["context"]["fields"],
        json!({"currentName":"current-name-canary","proposedName":"Frozen requested name"})
    );
    assert_review_contract(&fixture.registry, &context);
    for (suffix, expected) in [
        (
            "review-context?accessProfile=human-review",
            StatusCode::FORBIDDEN,
        ),
        (
            "review-context?accessProfile=narrow-assessment",
            StatusCode::NOT_FOUND,
        ),
        ("review-context?accessProfile=clerk", StatusCode::FORBIDDEN),
        (
            "review-status?accessProfile=assessment",
            StatusCode::FORBIDDEN,
        ),
    ] {
        let (code, concealed, _) = send(
            &caller,
            Method::GET,
            &format!("/v1/proposals/{id}/{suffix}"),
            Value::Null,
            None,
            None,
        )
        .await;
        assert_eq!(
            code, expected,
            "wrong purpose/profile disclosed context: {concealed}"
        );
        assert!(!concealed.to_string().contains("current-name-canary"));
    }
    for (authority, expected) in [
        (
            claims(
                "proposal:manage",
                "automatic-assessment",
                "zone-a",
                "zone-a",
            ),
            StatusCode::FORBIDDEN,
        ),
        (
            claims(
                "proposal:assess",
                "registry-administration",
                "zone-a",
                "zone-a",
            ),
            StatusCode::FORBIDDEN,
        ),
        (
            claims(
                "proposal:assess",
                "automatic-assessment",
                "zone-b",
                "zone-a",
            ),
            StatusCode::NOT_FOUND,
        ),
        (
            claims(
                "proposal:assess",
                "automatic-assessment",
                "zone-a",
                "zone-b",
            ),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let refused = fixture
            .client_for(auth.authenticate(&idp.mint_token(authority)).await.unwrap())
            .await;
        let (code, concealed, _) =
            send(&refused, Method::GET, &path, Value::Null, None, None).await;
        assert_eq!(
            code, expected,
            "assessment widened current authority: {concealed}"
        );
        assert!(!concealed.to_string().contains("current-name-canary"));
    }
    drop(caller);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposal_disclosures_refuse_a_signed_grant_expiring_during_terminal_audit() {
    use registry_breg::{
        audit::RegistryAudit,
        postgres::{PostgresRecordMutationService, RegistryLockKey},
    };
    use registry_platform_audit::{AuditProfile, AuditWriter};
    use std::{
        io::{self, Write},
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    struct DelayedTerminal {
        expiry: u64,
        reached: Arc<AtomicBool>,
        was_current: Arc<AtomicBool>,
        entries: Arc<std::sync::Mutex<Vec<Value>>>,
    }
    impl Write for DelayedTerminal {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let returned = bytes
                .split(|byte| *byte == b'\n')
                .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
                .any(|entry| {
                    entry["record"]["phase"] == "terminal"
                        && entry["record"]["outcome"] == "returned"
                });
            if returned && !self.reached.swap(true, Ordering::SeqCst) {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
                self.was_current
                    .store(now.as_secs() < self.expiry, Ordering::SeqCst);
                // The real AuditWriter waits for this ordinary stream sink on
                // its writer thread. Its successful terminal append crosses
                // grant expiry, within the existing five-second write bound.
                let remaining = Duration::from_secs(self.expiry).saturating_sub(now);
                std::thread::sleep(remaining + Duration::from_millis(30));
            }
            self.entries.lock().unwrap().extend(
                bytes
                    .split(|byte| *byte == b'\n')
                    .filter_map(|line| serde_json::from_slice::<Value>(line).ok()),
            );
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let status = Arc::new(Status {
        active: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    let checker = status.clone();
    let mut source = source(false);
    source["actions"]["correct-name"]["execution"]["proposal"]["attachments"] = json!([
        {"id":"support","required":false,"maximumBytes":4096,"contentTypes":["text/plain"],"classification":"restricted"}
    ]);
    source["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"]["fields"]
        ["document"] = json!({"type":"document","slot":"support"});
    source["accessProfiles"]["task-reviewer"]["permissions"]["proposals"][0]
        ["readableContextFields"]
        .as_array_mut()
        .unwrap()
        .push(json!("document"));
    for profile in ["clerk", "task-reviewer"] {
        source["accessProfiles"][profile]["permissions"]["proposals"][0]["readableAttachments"] =
            json!(["support"]);
    }
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["writableAttachments"] =
        json!(["support"]);
    source["accessProfiles"]["task-reviewer"]["permissions"]["proposals"][0]["operations"] =
        json!(["get", "list", "edit", "submit", "get-review-context"]);
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(source),
        clerk(),
        move |service| service.with_task_status(checker),
    )
    .await;
    let (_, target) = seed(&fixture).await;
    let (code, draft, _) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"target":target,"value":"proposed-name-canary"}}),
        Some("audit-expiry-start"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{draft}");
    let id = draft["id"].as_str().unwrap();
    let upload = registry_platform_httputil::reqwest_client()
        .patch(format!(
            "{}/v1/proposals/{id}/attachments/support?accessProfile=clerk",
            fixture.http.base_url
        ))
        .header(
            "if-match",
            draft["attachments"]["support"]["links"]["upload"]["ifMatch"]
                .as_str()
                .unwrap(),
        )
        .header("idempotency-key", "audit-expiry-upload")
        .header("content-type", "text/plain")
        .body("attachment-disclosure-canary")
        .send()
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::OK);
    let uploaded: Value = upload.json().await.unwrap();
    let attachment = &uploaded["attachments"]["support"]["value"];
    assert_eq!(attachment["contentType"], "text/plain");
    assert_eq!(attachment["byteSize"], "attachment-disclosure-canary".len());
    assert!(attachment["sha256"].as_str().is_some());
    assert!(attachment.get("uploadedBy").is_none());
    let etag = uploaded["links"]["submit"]["ifMatch"].as_str().unwrap();
    let (code, submitted, _) = send(
        &fixture.http,
        Method::POST,
        &format!("/v1/proposals/{id}/submit?accessProfile=clerk"),
        json!({}),
        Some("audit-expiry-submit"),
        Some(etag),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{submitted}");
    let idp = MockIdp::start().await;
    let auth = authenticator(&fixture.registry, &idp).await;
    let bounds = json!([
        {"collection":format!("proposal:{id}"),"operations":["get","list","get-review-context"]},
        {"collection":"targets","operations":["get","list"]}
    ]);
    let current = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(token(80, bounds.clone())))
                .await
                .unwrap(),
        )
        .await;
    let (code, displayed, _) = send(
        &current,
        Method::GET,
        &format!("/v1/proposals/{id}/review-context?accessProfile=task-reviewer"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{displayed}");
    let review_download = format!(
        "{}&accessProfile=task-reviewer",
        displayed["context"]["fields"]["document"]["download"]["path"]
            .as_str()
            .unwrap()
    );
    for (index, path) in [
        format!("/v1/proposals/{id}?accessProfile=task-reviewer"),
        format!("/v1/proposals/{id}/review-context?accessProfile=task-reviewer"),
        "/v1/proposals?accessProfile=task-reviewer".to_owned(),
        format!(
            "/v1/proposals/{id}/attachments/support?accessProfile=task-reviewer&submissionVersion=1"
        ),
        review_download,
    ]
    .into_iter()
    .enumerate()
    {
        let positive = registry_platform_httputil::reqwest_client()
            .get(format!("{}{path}", current.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(
            positive.status(),
            StatusCode::OK,
            "current authority admits {path}"
        );
        let expiry = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 4;
        let mut short = token(81 + index as u64, bounds.clone());
        short["registry_grant_exp"] = json!(expiry);
        let caller = auth.authenticate(&idp.mint_token(short)).await.unwrap();
        let reached = Arc::new(AtomicBool::new(false));
        let was_current = Arc::new(AtomicBool::new(false));
        let entries = Arc::new(std::sync::Mutex::new(Vec::new()));
        let audit = RegistryAudit::new(
            AuditProfile::production_from_secret_bytes(vec![0x61; 32].into()).unwrap(),
            AuditWriter::from_line_sink(
                Box::new(DelayedTerminal {
                    expiry,
                    reached: reached.clone(),
                    was_current: was_current.clone(),
                    entries: entries.clone(),
                }),
                registry_platform_config::Posture::Production,
            ),
        );
        let service = PostgresRecordMutationService::new(
            fixture.pool.clone(),
            fixture.registry.clone(),
            fixture.identity.clone(),
            "client-capability-test",
            RegistryLockKey::derive(fixture.registry.registry_id()).unwrap(),
            Duration::from_secs(2),
            audit,
        )
        .with_task_status(status.clone())
        .with_action_timeout_for_test(Duration::from_secs(8));
        let task = fixture.client_with_mutations(caller, service).await;
        let response = registry_platform_httputil::reqwest_client()
            .get(format!("{}{path}", task.base_url))
            .send()
            .await
            .unwrap();
        let code = response.status();
        let body = response.text().await.unwrap();
        assert!(
            reached.load(Ordering::SeqCst),
            "{path} reached successful terminal audit"
        );
        assert!(
            was_current.load(Ordering::SeqCst),
            "{path} had current grant at terminal audit admission"
        );
        let expected = if index == 2 {
            StatusCode::PRECONDITION_FAILED
        } else {
            StatusCode::NOT_FOUND
        };
        assert_eq!(code, expected, "expired grant released {path}: {body}");
        for canary in [
            "current-name-canary",
            "proposed-name-canary",
            "attachment-disclosure-canary",
        ] {
            assert!(!body.contains(canary), "expired grant disclosed {canary}");
        }
        {
            let entries = entries.lock().unwrap();
            let phases = entries
                .iter()
                .map(|entry| {
                    (
                        entry["phase"].as_str().unwrap(),
                        entry["record"]["phase"].as_str().unwrap(),
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(
                phases,
                [
                    ("request", "attempt"),
                    ("response", "terminal"),
                    ("response", "refusal")
                ],
                "{path}: assembled outcome is audited before expired authority withholds release"
            );
            assert!(entries
                .iter()
                .all(|entry| entry["correlation"] == entries[0]["correlation"]));
            for canary in [
                "current-name-canary",
                "proposed-name-canary",
                "attachment-disclosure-canary",
            ] {
                assert!(!serde_json::to_string(&*entries).unwrap().contains(canary));
            }
        }
        drop(task);
    }
    let counts = fixture
        .database
        .admin
        .query_one(
            "SELECT
        (SELECT count(*) FROM registry_internal.registry_proposal_applications),
        (SELECT workflow_revision FROM registry_internal.registry_proposal_state)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(counts.get::<_, i64>(0), 0);
    assert_eq!(
        counts.get::<_, i64>(1),
        3,
        "expiry refusal causes no Proposal transition"
    );
    drop(current);
    fixture.finish().await;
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

fn review_binding() -> Arc<registry_breg::review_store::ReviewAuthorityRegistry> {
    use registry_breg::review_store::{ReviewAuthorityClient, ReviewAuthorityRegistry};
    let client = registry_review_client::ReviewClient::new(
        registry_review_client::ReviewClientConfig::new_without_peer_policy(
            "http://127.0.0.1:9/".parse().unwrap(),
        ),
    )
    .unwrap();
    let authority = Arc::new(
        ReviewAuthorityClient::new(
            "casework".into(),
            client,
            Arc::new(NoToken),
            "producer".into(),
            "proposal-producer".into(),
            7,
            None,
            None,
        )
        .unwrap(),
    );
    Arc::new(
        ReviewAuthorityRegistry::new(BTreeMap::from([("casework".into(), authority)])).unwrap(),
    )
}

struct ProgressToken;

#[async_trait::async_trait]
impl registry_platform_httputil::TokenProvider for ProgressToken {
    async fn bearer_token(
        &self,
    ) -> Result<registry_platform_httputil::BearerToken, registry_platform_httputil::TokenError>
    {
        registry_platform_httputil::BearerToken::new("progress-test-token")
    }
}

struct ProgressAuthorityState {
    accepted: Mutex<Option<registry_review_client::ReviewRequestAccepted>>,
    calls: AtomicUsize,
    entered: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

async fn progress_authority(
    axum::extract::State(state): axum::extract::State<Arc<ProgressAuthorityState>>,
    axum::extract::Path(request_id): axum::extract::Path<uuid::Uuid>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    assert_eq!(
        query.as_deref(),
        Some("include=progress&accessProfile=producer")
    );
    let call = state.calls.fetch_add(1, Ordering::SeqCst);
    if call == 0 {
        state.entered.notify_one();
        state.resume.notified().await;
    }
    let accepted = state.accepted.lock().unwrap().clone().unwrap();
    assert_eq!(request_id, accepted.request_id);
    let mut response = axum::Json(registry_review_client::ReviewRequestView {
        request_id,
        subject: accepted.subject,
        policy: accepted.policy,
        submission_digest: accepted.submission_digest,
        requester_reference: "progress-test".into(),
        lifecycle: registry_review_client::ReviewRequestLifecycle::Reviewing,
        active_stage: Some("internal-stage".into()),
        progress_code: Some(
            registry_review_client::ReviewProgressCode::parse("institution-check").unwrap(),
        ),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    })
    .into_response();
    response.headers_mut().insert(
        "traceparent",
        axum::http::HeaderValue::from_static(
            "00-11111111111111111111111111111111-2222222222222222-01",
        ),
    );
    response
}

async fn progress_review_binding() -> (
    Arc<registry_breg::review_store::ReviewAuthorityRegistry>,
    Arc<ProgressAuthorityState>,
    tokio::task::JoinHandle<()>,
) {
    use registry_breg::review_store::{ReviewAuthorityClient, ReviewAuthorityRegistry};
    let state = Arc::new(ProgressAuthorityState {
        accepted: Mutex::new(None),
        calls: AtomicUsize::new(0),
        entered: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    let router = axum::Router::new()
        .route(
            "/v1/review-requests/{id}",
            axum::routing::get(progress_authority),
        )
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = registry_review_client::ReviewClient::new(
        registry_review_client::ReviewClientConfig::new_without_peer_policy(
            format!("http://{address}/").parse().unwrap(),
        ),
    )
    .unwrap();
    let authority = Arc::new(
        ReviewAuthorityClient::new(
            "casework".into(),
            client,
            Arc::new(ProgressToken),
            "producer".into(),
            "proposal-producer".into(),
            7,
            None,
            None,
        )
        .unwrap(),
    );
    (
        Arc::new(
            ReviewAuthorityRegistry::new(BTreeMap::from([("casework".into(), authority)])).unwrap(),
        ),
        state,
        task,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn applicant_progress_rechecks_withdrawal_and_audit_before_release() {
    let mut project = source(false);
    project["reviewAuthorities"] =
        json!({"casework": {"protocol":"id.registrystack.org/protocols/review/v1"}});
    project["actions"]["correct-name"]["execution"]["proposal"]["review"] = json!({
        "type":"required","authority":"casework","source":"proposal-security",
        "policy":{"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))}
    });
    let grant = &mut project["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["operations"] = json!(["get", "edit", "submit", "cancel", "get-review-status"]);
    grant["readableReviewProgress"] = json!(true);
    let (binding, authority, authority_task) = progress_review_binding().await;
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(project),
        clerk(),
        move |service| service.with_review_result_source(binding),
    )
    .await;
    let (_, target) = seed(&fixture).await;
    let (code, draft, etag) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"target":target,"value":"Proposed"}}),
        Some("progress-start"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{draft}");
    let id = draft["id"].as_str().unwrap();
    let (code, submitted, _) = send(
        &fixture.http,
        Method::POST,
        &format!("/v1/proposals/{id}/submit?accessProfile=clerk"),
        json!({}),
        Some("progress-submit"),
        etag.as_deref(),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{submitted}");
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT create_request,expected_policy,expected_submission_digest
               FROM registry_internal.registry_proposal_review_submissions",
            &[],
        )
        .await
        .unwrap();
    let create: registry_review_client::ReviewCreateRequest =
        serde_json::from_value(row.get(0)).unwrap();
    let accepted = registry_review_client::ReviewRequestAccepted {
        request_id: uuid::Uuid::new_v4(),
        subject: create.subject,
        policy: serde_json::from_value(row.get(1)).unwrap(),
        submission_digest: registry_review_client::SubmissionDigest::parse(
            &row.get::<_, String>(2),
        )
        .unwrap(),
    };
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET state='accepted',accepted_binding=$1",
            &[&serde_json::to_value(&accepted).unwrap()],
        )
        .await
        .unwrap();
    *authority.accepted.lock().unwrap() = Some(accepted);
    let path = format!("/v1/proposals/{id}/review-status?include=progress&accessProfile=clerk");

    let (read, withdrawal) = tokio::join!(
        send(&fixture.http, Method::GET, &path, Value::Null, None, None),
        async {
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                authority.entered.notified(),
            )
            .await
            .expect("progress provider was called after the first local authorization");
            let changed = fixture
                .database
                .admin
                .execute(
                    "UPDATE registry_internal.registry_proposal_review_submissions
                    SET state='cancelling',withdrawn=true",
                    &[],
                )
                .await;
            authority.resume.notify_one();
            changed
        }
    );
    assert_eq!(withdrawal.unwrap(), 1);
    assert_eq!(read.0, StatusCode::OK, "{}", read.1);
    assert!(read.1.get("progressCode").is_none());
    assert_eq!(read.1["handoff"]["state"], "accepted");
    assert!(
        read.2.is_none(),
        "opt-in progress representation has no Proposal ETag"
    );

    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
            SET state='accepted',withdrawn=false",
            &[],
        )
        .await
        .unwrap();
    let (code, progress, etag) =
        send(&fixture.http, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(code, StatusCode::OK, "{progress}");
    assert_eq!(progress["progressCode"], "institution-check");
    assert!(progress.get("activeStage").is_none());
    assert!(etag.is_none());
    let terminal = fixture.audit_capture.entries().pop().unwrap();
    assert_eq!(
        terminal["record"]["fieldSetReference"],
        "proposal-review-progress"
    );

    fixture.audit_capture.fail_after(1);
    let failed = registry_platform_httputil::reqwest_client()
        .get(format!("{}{}", fixture.http.base_url, path))
        .send()
        .await
        .unwrap();
    assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!failed.text().await.unwrap().contains("institution-check"));
    assert_eq!(authority.calls.load(Ordering::SeqCst), 3);
    authority_task.abort();
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_status_service_reads_only_its_exact_frozen_review_binding() {
    let mut source = source(true);
    source["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"]["fields"]
        ["changes"] = json!({"type":"changes","recordType":"target","fields":["name"]});
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"] = json!([
        "get",
        "edit",
        "submit",
        "cancel",
        "get-review-status",
        "get-review-context"
    ]);
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableContextFields"] =
        json!(["changes", "currentName", "proposedName"]);
    source["reviewAuthorities"] =
        json!({"casework": {"protocol":"id.registrystack.org/protocols/review/v1"}});
    source["actions"]["correct-name"]["execution"]["proposal"]["review"] = json!({"type":"required","authority":"casework","source":"proposal-security",
        "policy":{"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))}});
    source["accessProfiles"].as_object_mut().unwrap().insert("review-status".to_owned(), json!({"principalClaim":"registry_principal",
        "actorKind":"service","requesterClients":["agent-client"],"requiredScopes":["proposal:review-status"],
        "requiredPurposes":["registry-administration"],"permissions":{"proposals":[{"action":"correct-name",
            "reviewAuthority":"casework","operations":["get-review-status"]}]}}));
    source["accessProfiles"].as_object_mut().unwrap().insert("task-context".to_owned(), json!({"principalClaim":"registry_principal",
        "actorKind":"service","requesterClients":["agent-client"],"requiredScopes":["proposal:task-context"],
        "requiredPurposes":["registry-administration"],"permissions":{"records":[{
            "recordType":"target","operations":["get"],"readableFields":["name"],"rowBoundaries":"unrestricted"
        }],"proposals":[{"action":"correct-name",
            "operations":["get","get-task-grant-context"],"party":"owner",
            "readableContextFields":["changes","currentName","proposedName"],
            "targets":[{"recordType":"target","rowBoundaries":[{"field":"organization","membership":"membership"}]}]}]}}));
    list_membership_profile(&mut source, "task-context");
    let fixture =
        client_http::ClientFixture::start_with_mutations(compile(source), clerk(), |service| {
            service.with_review_result_source(review_binding())
        })
        .await;
    let (organization, target) = seed(&fixture).await;
    let (code, draft, etag) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"target":target,"value":"Proposed"}}),
        Some("status-start"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{draft}");
    let id = draft["id"].as_str().unwrap();
    let (code, value, _) = send(
        &fixture.http,
        Method::POST,
        &format!("/v1/proposals/{id}/submit?accessProfile=clerk"),
        json!({}),
        Some("status-submit"),
        etag.as_deref(),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{value}");
    let idp = MockIdp::start().await;
    let auth = authenticator(&fixture.registry, &idp).await;
    let token = json!({"aud":"urn:example:breg","sub":"review-service","azp":"agent-client","registry_principal":"review-service",
        "registry_actor_kind":"service","registry_purpose":"registry-administration","scope":"proposal:review-status"});
    let service = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(token.clone()))
                .await
                .unwrap(),
        )
        .await;
    let mut task_token = token.clone();
    task_token["scope"] = json!("proposal:task-context");
    task_token["jurisdiction"] = json!("zone-a");
    let task_claims = auth
        .authenticate(&idp.mint_token(task_token))
        .await
        .unwrap();
    let task_service = fixture.client_for(task_claims.clone()).await;
    let path = format!("/v1/proposals/{id}/review-status?accessProfile=review-status");
    let (code, value, _) = send(&service, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(
        code,
        StatusCode::OK,
        "target-free service status read: {value}"
    );
    assert_eq!(value["authority"], "casework");
    assert_eq!(value["subject"]["id"], id);
    assert_eq!(value["result"]["state"], "pending");
    assert!(
        value.get("requestId").is_none(),
        "no correlation before acceptance"
    );
    assert_review_contract(&fixture.registry, &value);
    let mut task_request = json!({
        "expected":{"actionId":"correct-name","subject":value["subject"],"contract":value["context"]["contract"]},
        "requestId":uuid::Uuid::new_v4(),"taskId":uuid::Uuid::new_v4(),"taskRevision":3,
        "policy":{"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))},
        "purpose":"task-grant","fields":["proposedName"]
    });
    let task_path = format!("/v1/proposals/{id}/task-grant-context?accessProfile=task-context");
    assert_eq!(
        send(
            &task_service,
            Method::POST,
            &task_path,
            task_request.clone(),
            None,
            None,
        )
        .await
        .0,
        StatusCode::NOT_FOUND,
        "task context must not precede the source's accepted review binding"
    );
    assert!(value["context"].get("fields").is_none());
    assert!(!value.to_string().contains("current-name-canary"));
    let metadata = service
        .client
        .registry_contract(Some("review-status"))
        .await
        .unwrap()
        .value;
    let binding = metadata
        .select_proposal_review_status("review-status", "correct-name")
        .unwrap();
    let purpose_read = service
        .client
        .read_proposal_review_by_id(&binding, id)
        .await
        .unwrap()
        .value;
    assert_eq!(purpose_read.subject.id, id);
    assert!(purpose_read.context.fields.is_none());
    assert_eq!(purpose_read.result.unwrap().state, "pending");
    for suffix in ["", "/review-context"] {
        let (code, value, _) = send(
            &service,
            Method::GET,
            &format!("/v1/proposals/{id}{suffix}?accessProfile=review-status"),
            Value::Null,
            None,
            None,
        )
        .await;
        assert_eq!(
            code,
            StatusCode::FORBIDDEN,
            "status service gained another surface: {value}"
        );
    }
    let mut human = token;
    human["registry_actor_kind"] = json!("human");
    let human = fixture
        .client_for(auth.authenticate(&idp.mint_token(human)).await.unwrap())
        .await;
    assert_eq!(
        send(&human, Method::GET, &path, Value::Null, None, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let row=fixture.database.admin.query_one("SELECT create_request,expected_policy,expected_submission_digest FROM registry_internal.registry_proposal_review_submissions",&[]).await.unwrap();
    let stored: Value = row.get(0);
    let policy: Value = row.get(1);
    let digest: String = row.get(2);
    for field in [
        "authority",
        "subject",
        "context",
        "policy",
        "policy-id",
        "policy-version",
        "policy-digest",
    ] {
        match field {
            "authority" => {
                fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET authority='other-review'",&[]).await.unwrap();
            }
            "policy" => {
                fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET expected_policy=jsonb_set(expected_policy,'{version}','\"different\"')",&[]).await.unwrap();
            }
            _ => {
                let mut changed = stored.clone();
                if field == "subject" {
                    changed["subject"]["id"] = json!(uuid::Uuid::new_v4());
                } else if let Some(policy_field) = field.strip_prefix("policy-") {
                    changed["policy"][policy_field] = match policy_field {
                        "id" => json!("other-policy"),
                        "version" => json!("2"),
                        "digest" => json!(registry_review_client::ContentDigest::for_bytes(
                            b"other-policy"
                        )),
                        _ => unreachable!(),
                    };
                } else {
                    changed["context"]["binding"]["reference"] = json!("breg:different:context");
                }
                let request: registry_review_client::ReviewCreateRequest =
                    serde_json::from_value(changed.clone()).unwrap();
                let recomputed = registry_review_client::submission_digest(
                    "proposal-producer",
                    "proposal-security",
                    &request,
                )
                .unwrap();
                fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET create_request=$1,expected_submission_digest=$2",&[&changed,&recomputed.as_str()]).await.unwrap();
            }
        }
        let (code, value, _) = send(&service, Method::GET, &path, Value::Null, None, None).await;
        assert_eq!(
            code,
            StatusCode::NOT_FOUND,
            "substituted {field} disclosed status: {value}"
        );
        fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET authority='casework',create_request=$1,expected_policy=$2,expected_submission_digest=$3",
            &[&stored,&policy,&digest]).await.unwrap();
    }
    let create_request: registry_review_client::ReviewCreateRequest =
        serde_json::from_value(stored).unwrap();
    let accepted = registry_review_client::ReviewRequestAccepted {
        request_id: uuid::Uuid::new_v4(),
        subject: create_request.subject,
        policy: serde_json::from_value(policy).unwrap(),
        submission_digest: registry_review_client::SubmissionDigest::parse(&digest).unwrap(),
    };
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET state='accepted',accepted_binding=$1",&[&serde_json::to_value(&accepted).unwrap()]).await.unwrap();
    let accepted_value = serde_json::to_value(&accepted).unwrap();
    task_request["requestId"] = json!(accepted.request_id);
    let (code, body, _) = send(
        &task_service,
        Method::GET,
        &format!("/v1/proposals/{id}?accessProfile=task-context"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(code, StatusCode::NOT_FOUND, "caller-owned Get: {body}");
    let metadata = task_service
        .client
        .registry_contract(Some("task-context"))
        .await
        .unwrap()
        .value;
    let task_binding = metadata
        .select_proposal_task_grant_context("task-context", "correct-name")
        .unwrap();
    let membership = create(
        &fixture.http,
        "memberships",
        json!({"organization":organization,"principal":"review-service","active":true}),
        "task-context-membership",
    )
    .await;
    let typed_task_request: registry_breg_client::BRegProposalTaskContextRequest =
        serde_json::from_value(task_request.clone()).unwrap();
    let task_document = task_service
        .client
        .read_proposal_task_grant_context(&task_binding, &typed_task_request)
        .await
        .unwrap()
        .value;
    assert_eq!(task_document.request, typed_task_request);
    assert_eq!(
        task_document.proposal.context.fields.unwrap(),
        BTreeMap::from([("proposedName".into(), json!("Proposed"))])
    );
    let record_path = format!("/v1/records/targets/{target}?accessProfile=task-context");
    let context_fields = [
        ("currentName", json!("current-name-canary")),
        (
            "changes",
            json!([{"recordId":target,"operation":"patch",
                "before":{"name":"current-name-canary"},"after":{"name":"Proposed"}}]),
        ),
    ];
    for (field, expected_value) in &context_fields {
        let mut selected = task_request.clone();
        selected["fields"] = json!([field]);
        let selected = serde_json::from_value(selected).unwrap();
        let document = task_service
            .client
            .read_proposal_task_grant_context(&task_binding, &selected)
            .await
            .unwrap()
            .value;
        assert_eq!(document.request, selected);
        assert_eq!(
            document.proposal.context.fields.unwrap(),
            BTreeMap::from([(field.to_string(), expected_value.clone())])
        );
    }
    set_membership_active(&fixture.http, &membership, false).await;
    assert_eq!(
        send(
            &task_service,
            Method::GET,
            &record_path,
            Value::Null,
            None,
            None
        )
        .await
        .0,
        StatusCode::OK,
        "the ordinary Record grant is independent of the Proposal target scope"
    );
    for (field, _) in context_fields {
        let mut selected = task_request.clone();
        selected["fields"] = json!([field]);
        let (code, problem, _) = send(
            &task_service,
            Method::POST,
            &task_path,
            selected,
            None,
            None,
        )
        .await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        assert_eq!(problem["code"], "resource.not-found");
        assert!(problem.get("proposal").is_none());
    }
    set_membership_active(&fixture.http, &membership, true).await;
    let mut substituted_request = task_request.clone();
    substituted_request["requestId"] = json!(uuid::Uuid::new_v4());
    let (code, value, _) = send(
        &task_service,
        Method::POST,
        &task_path,
        substituted_request,
        None,
        None,
    )
    .await;
    assert_eq!(code, StatusCode::NOT_FOUND, "substituted request: {value}");
    assert!(!value.to_string().contains("Proposed"));
    let loaded = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let concurrent_task_service = fixture
        .client_with_mutations(
            task_claims.clone(),
            (*fixture.mutations)
                .clone()
                .with_task_context_barrier_for_test(loaded.clone(), resume.clone()),
        )
        .await;
    let (task_read, withdrawal) = tokio::join!(
        async {
            send(
                &concurrent_task_service,
                Method::POST,
                &task_path,
                task_request.clone(),
                None,
                None,
            )
            .await
        },
        async {
            tokio::time::timeout(std::time::Duration::from_secs(30), loaded.notified())
                .await
                .expect("task context resolved the current accepted source binding");
            let withdrawal = fixture.database.admin.execute(
                "UPDATE registry_internal.registry_proposal_review_submissions SET state='cancelling',withdrawn=true",
                &[],
            );
            tokio::pin!(withdrawal);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(100), withdrawal.as_mut(),)
                    .await
                    .is_err(),
                "source withdrawal must wait for an admitted task context read"
            );
            resume.notify_one();
            withdrawal.await
        }
    );
    assert_eq!(
        task_read.0,
        StatusCode::OK,
        "task read won race: {}",
        task_read.1
    );
    assert_eq!(withdrawal.unwrap(), 1);
    fixture.database.admin.execute(
        "UPDATE registry_internal.registry_proposal_review_submissions SET state='accepted',withdrawn=false",
        &[],
    ).await.unwrap();
    let loaded = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let concurrent_task_service = fixture
        .client_with_mutations(
            task_claims,
            (*fixture.mutations)
                .clone()
                .with_proposal_read_barrier_for_test(loaded.clone(), resume.clone()),
        )
        .await;
    let (task_read, withdrawal) = tokio::join!(
        async {
            send(
                &concurrent_task_service,
                Method::POST,
                &task_path,
                task_request.clone(),
                None,
                None,
            )
            .await
        },
        async {
            tokio::time::timeout(std::time::Duration::from_secs(30), loaded.notified())
                .await
                .expect("task context loaded the frozen proposal");
            let withdrawal = fixture.database.admin.execute(
                "UPDATE registry_internal.registry_proposal_review_submissions SET state='cancelling',withdrawn=true",
                &[],
            ).await;
            resume.notify_one();
            withdrawal
        }
    );
    assert_eq!(withdrawal.unwrap(), 1);
    assert_eq!(
        task_read.0,
        StatusCode::NOT_FOUND,
        "withdrawal won race: {}",
        task_read.1
    );
    assert!(!task_read.1.to_string().contains("Proposed"));
    for state in ["accepted", "cancelling", "cancelled"] {
        fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET state=$1,withdrawn=($1<>'accepted')", &[&state]).await.unwrap();
        for (http, selected) in [(&service, "review-status"), (&fixture.http, "clerk")] {
            let (code, value, _) = send(
                http,
                Method::GET,
                &format!("/v1/proposals/{id}/review-status?accessProfile={selected}"),
                Value::Null,
                None,
                None,
            )
            .await;
            assert_eq!(code, StatusCode::OK, "{state} correlation: {value}");
            assert_eq!(value["requestId"], accepted.request_id.to_string());
        }
        let purpose_read = service
            .client
            .read_proposal_review_by_id(&binding, id)
            .await
            .unwrap()
            .value;
        assert_eq!(
            purpose_read.request_id.as_deref(),
            Some(accepted.request_id.to_string().as_str())
        );
        let (task_code, task_value, _) = send(
            &task_service,
            Method::POST,
            &task_path,
            task_request.clone(),
            None,
            None,
        )
        .await;
        assert_eq!(
            task_code,
            if state == "accepted" {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            },
            "{state} task context: {task_value}"
        );
        if state != "accepted" {
            assert!(!task_value.to_string().contains("Proposed"));
        }
    }
    let (code, context, _) = send(
        &fixture.http,
        Method::GET,
        &format!("/v1/proposals/{id}/review-context?accessProfile=clerk"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{context}");
    assert!(
        context.get("requestId").is_none(),
        "context does not expose status correlation"
    );
    let (code, denied, _) = send(&human, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    assert!(!denied
        .to_string()
        .contains(&accepted.request_id.to_string()));
    for field in ["id", "version", "digest", "submissionDigest", "requestId"] {
        let mut changed = accepted_value.clone();
        match field {
            "id" => changed["subject"][field] = json!(uuid::Uuid::new_v4()),
            "version" => changed["subject"][field] = json!("2"),
            "digest" => changed["subject"][field] = json!(format!("sha256:{}", "f".repeat(64))),
            "submissionDigest" => changed[field] = json!(format!("sha256:{}", "f".repeat(64))),
            "requestId" => changed[field] = json!(uuid::Uuid::nil()),
            _ => unreachable!(),
        }
        fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET accepted_binding=$1", &[&changed]).await.unwrap();
        for (http, selected) in [(&service, "review-status"), (&fixture.http, "clerk")] {
            let (code, value, _) = send(
                http,
                Method::GET,
                &format!("/v1/proposals/{id}/review-status?accessProfile={selected}"),
                Value::Null,
                None,
                None,
            )
            .await;
            assert_eq!(
                code,
                StatusCode::NOT_FOUND,
                "substituted accepted {field}: {value}"
            );
            assert!(value.get("requestId").is_none());
        }
    }
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET state='accepted',withdrawn=false,accepted_binding=$1", &[&accepted_value]).await.unwrap();
    let now = chrono::Utc::now();
    let result = registry_review_client::ReviewResult {
        result_id: uuid::Uuid::new_v4(),
        request_id: accepted.request_id,
        subject: accepted.subject,
        policy: accepted.policy,
        submission_digest: accepted.submission_digest,
        status: registry_review_client::ReviewResultStatus::Approved,
        outcome: Some("approved".to_owned()),
        public_reason: None,
        result: None,
        completed_at: now - chrono::Duration::seconds(1),
        available_until: now + chrono::Duration::minutes(5),
    };
    let result = serde_json::to_value(result).unwrap();
    let parsed: registry_review_client::ReviewResult =
        serde_json::from_value(result.clone()).unwrap();
    fixture.database.admin.execute("INSERT INTO registry_internal.registry_proposal_review_results
        (action_id,proposal_id,submission_version,authority,result_id,result,status,completed_at,available_until)
        VALUES ('correct-name',$1::text::uuid,1,'casework',$2,$3,'approved',$4,$5)",
        &[&id,&parsed.result_id,&result,&parsed.completed_at,&parsed.available_until]).await.unwrap();
    let (code, value, _) = send(&service, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(code, StatusCode::OK, "{value}");
    assert_eq!(value["result"]["state"], "approved");
    assert_eq!(value["requestId"], parsed.request_id.to_string());
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_results SET status='cancelled'",
            &[],
        )
        .await
        .unwrap();
    let (code, value, _) = send(&service, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(
        code,
        StatusCode::NOT_FOUND,
        "substituted status column disclosed a result: {value}"
    );
    drop(service);
    drop(human);
    fixture.finish().await;
}

const TASK_CONTEXT_CANARY_HEADER: &str = "x-task-context-canary";
const TASK_CONTEXT_CANARY_HEADER_VALUE: &str = "task-context-header-canary";

#[derive(Clone, Copy)]
enum TaskContextFieldPath<'a> {
    Exact(Option<&'a str>),
    AbsentOrContainer(&'a str),
}

struct TaskContextRefusalExpect<'a> {
    code: registry_breg::problem::ProblemCode,
    field_path: TaskContextFieldPath<'a>,
    admitted_action: bool,
    audit_phases: &'static [&'static str],
    canaries: &'a [&'a str],
}

impl<'a> TaskContextRefusalExpect<'a> {
    const fn admitted(
        code: registry_breg::problem::ProblemCode,
        field_path: TaskContextFieldPath<'a>,
        canaries: &'a [&'a str],
    ) -> Self {
        Self {
            code,
            field_path,
            admitted_action: true,
            audit_phases: &["refusal"],
            canaries,
        }
    }

    const fn invalid_at(field_path: TaskContextFieldPath<'a>, canaries: &'a [&'a str]) -> Self {
        Self::admitted(
            registry_breg::problem::ProblemCode::RequestInvalid,
            field_path,
            canaries,
        )
    }

    const fn route_refusal(
        code: registry_breg::problem::ProblemCode,
        canaries: &'a [&'a str],
    ) -> Self {
        Self {
            code,
            field_path: TaskContextFieldPath::Exact(None),
            admitted_action: false,
            audit_phases: &["refusal"],
            canaries,
        }
    }

    const fn unaudited(code: registry_breg::problem::ProblemCode, canaries: &'a [&'a str]) -> Self {
        Self {
            code,
            field_path: TaskContextFieldPath::Exact(None),
            admitted_action: false,
            audit_phases: &[],
            canaries,
        }
    }
}

struct TaskContextCheck<'a> {
    fixture: &'a client_http::ClientFixture,
    http: reqwest::Client,
}

impl TaskContextCheck<'_> {
    async fn assert_fixed_member(
        &self,
        url: &str,
        valid: &Value,
        field_path: &str,
        case: &str,
        replacement: Option<Value>,
        canary: Option<&str>,
    ) {
        let body = mutate_pointer(valid, field_path, replacement);
        let expect = TaskContextRefusalExpect::invalid_at(
            TaskContextFieldPath::Exact(Some(field_path)),
            canary.as_slice(),
        );
        self.assert_refusal(
            url,
            Some("application/json"),
            &body,
            &expect,
            &format!("fixed member {field_path}: {case}"),
        )
        .await;
    }

    async fn assert_refusal(
        &self,
        url: &str,
        content_type: Option<&str>,
        body: &str,
        expect: &TaskContextRefusalExpect<'_>,
        label: &str,
    ) -> reqwest::header::HeaderMap {
        let before = self.fixture.audit_capture.entries().len();
        let mut request = self
            .http
            .post(url)
            .header(TASK_CONTEXT_CANARY_HEADER, TASK_CONTEXT_CANARY_HEADER_VALUE);
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        let response = request.body(body.to_owned()).send().await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let problem: Value = response.json().await.unwrap();
        assert_task_context_problem(status, &problem, expect, label);
        let entries = self.fixture.audit_capture.entries();
        let added = &entries[before..];
        let phases = added
            .iter()
            .map(|entry| entry["record"]["phase"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(phases, expect.audit_phases, "{label}: audit phases");
        if let Some(refusal) = added.last() {
            assert_eq!(refusal["phase"], "response", "{label}: audit phase");
            assert_eq!(refusal["record"]["method"], "POST", "{label}: method");
            if expect.admitted_action {
                assert_eq!(
                    refusal["record"]["actionId"], "correct-name",
                    "{label}: actionId"
                );
                assert_eq!(
                    refusal["record"]["operationId"],
                    "proposals.correct-name.get-task-grant-context",
                    "{label}: operationId"
                );
            } else {
                assert_eq!(
                    refusal["record"]["operationId"], "proposals.get-task-grant-context",
                    "{label}: route operationId"
                );
                assert!(
                    refusal["record"].get("actionId").is_none(),
                    "{label}: route refusal must not disclose actionId"
                );
            }
            let journal = serde_json::to_string(added).unwrap();
            assert_task_context_canaries_absent(&journal, expect.canaries, label, "audit");
        }
        headers
    }
}

fn mutate_pointer(base: &Value, pointer: &str, replacement: Option<Value>) -> String {
    let mut root = base.clone();
    let segments = pointer
        .strip_prefix('/')
        .expect("JSON pointer starts with /")
        .split('/')
        .collect::<Vec<_>>();
    let (last, parents) = segments.split_last().expect("non-empty JSON pointer");
    let mut cursor = &mut root;
    for key in parents {
        cursor = cursor
            .as_object_mut()
            .expect("parent is JSON object")
            .get_mut(*key)
            .expect("parent member exists");
    }
    let object = cursor
        .as_object_mut()
        .expect("target parent is JSON object");
    match replacement {
        Some(value) => {
            object.insert((*last).to_owned(), value);
        }
        None => {
            object.remove(*last);
        }
    }
    root.to_string()
}

fn assert_task_context_canaries_absent(haystack: &str, extra: &[&str], label: &str, surface: &str) {
    const BASELINE_CANARIES: &[&str] = &[
        TASK_CONTEXT_CANARY_HEADER,
        TASK_CONTEXT_CANARY_HEADER_VALUE,
        "current-name-canary",
        "Proposed",
        "source-value-canary",
        "version-value-canary",
        "contract-id-canary",
        "policy-id-canary",
        "policy-version-canary",
        "purpose-value-canary",
    ];
    for canary in BASELINE_CANARIES
        .iter()
        .copied()
        .chain(extra.iter().copied())
    {
        assert!(
            !haystack.contains(canary),
            "{label}: {surface} echoed canary {canary:?}"
        );
    }
}

fn assert_task_context_problem(
    status: StatusCode,
    problem: &Value,
    expect: &TaskContextRefusalExpect<'_>,
    label: &str,
) {
    assert_eq!(status.as_u16(), expect.code.status(), "{label}: status");
    assert_eq!(
        problem["code"].as_str(),
        Some(expect.code.code()),
        "{label}: code"
    );
    assert_eq!(
        problem["detail"].as_str(),
        Some(expect.code.description()),
        "{label}: detail"
    );
    match expect.field_path {
        TaskContextFieldPath::Exact(expected) => assert_eq!(
            problem.get("fieldPath"),
            expected.map(Value::from).as_ref(),
            "{label}: fieldPath ({problem})"
        ),
        TaskContextFieldPath::AbsentOrContainer(container) => match problem.get("fieldPath") {
            None => {}
            Some(Value::String(actual)) if actual == container => {}
            other => panic!(
                "{label}: expected absent fieldPath or fixed container {container:?}, got {other:?}"
            ),
        },
    }
    assert_task_context_canaries_absent(&problem.to_string(), expect.canaries, label, "problem");
}

async fn assert_task_context_fixed_members(
    check: &TaskContextCheck<'_>,
    path: &str,
    valid: &Value,
    policy_digest: &str,
) {
    for (field_path, str_canary, arr_canary) in [
        ("/expected", "expected-str-canary", "expected-arr-canary"),
        (
            "/expected/subject",
            "subject-str-canary",
            "subject-arr-canary",
        ),
        (
            "/expected/contract",
            "contract-str-canary",
            "contract-arr-canary",
        ),
        ("/policy", "policy-str-canary", "policy-arr-canary"),
    ] {
        for (case, replacement, canary) in [
            ("missing", None, None),
            ("string", Some(json!(str_canary)), Some(str_canary)),
            ("null", Some(Value::Null), None),
            ("array", Some(json!([arr_canary])), Some(arr_canary)),
        ] {
            check
                .assert_fixed_member(path, valid, field_path, case, replacement, canary)
                .await;
        }
    }

    let expected = &valid["expected"];
    let subject = &expected["subject"];
    let contract = &expected["contract"];
    let policy = &valid["policy"];
    for (field_path, positional) in [
        (
            "/expected",
            json!([expected["actionId"], subject, contract]),
        ),
        (
            "/expected/subject",
            json!([
                subject["source"],
                subject["subjectType"],
                subject["id"],
                subject["version"],
                subject["digest"],
            ]),
        ),
        (
            "/expected/contract",
            json!([
                contract["id"],
                contract["revision"],
                contract["schemaDigest"]
            ]),
        ),
        (
            "/policy",
            json!([policy["id"], policy["version"], policy["digest"]]),
        ),
    ] {
        check
            .assert_fixed_member(
                path,
                valid,
                field_path,
                "complete positional array",
                Some(positional),
                None,
            )
            .await;
    }

    for (field_path, arr_canary) in [
        ("/expected/actionId", "action-id-arr-canary"),
        ("/purpose", "purpose-arr-canary"),
    ] {
        for (case, replacement, canary) in [
            ("missing", None, None),
            ("number", Some(json!(42)), None),
            ("null", Some(Value::Null), None),
            ("array", Some(json!([arr_canary])), Some(arr_canary)),
        ] {
            check
                .assert_fixed_member(path, valid, field_path, case, replacement, canary)
                .await;
        }
    }

    for (field_path, wrong) in [
        ("/expected/subject/source", json!(123)),
        ("/expected/subject/subjectType", json!(true)),
        ("/expected/subject/id", json!(123)),
        ("/expected/subject/version", json!(1)),
        ("/expected/subject/digest", json!(123)),
        ("/expected/contract/id", json!(123)),
        ("/expected/contract/revision", json!(1)),
        ("/expected/contract/schemaDigest", json!(123)),
    ] {
        for (case, replacement) in [
            ("missing", None),
            ("wrong type", Some(wrong)),
            ("null", Some(Value::Null)),
        ] {
            check
                .assert_fixed_member(path, valid, field_path, case, replacement, None)
                .await;
        }
    }

    for (field_path, bad_uuid) in [
        ("/requestId", "bad-request-uuid-canary"),
        ("/taskId", "bad-task-uuid-canary"),
    ] {
        for (case, replacement, canary) in [
            ("missing", None, None),
            ("number", Some(json!(123)), None),
            ("null", Some(Value::Null), None),
            ("malformed uuid", Some(json!(bad_uuid)), Some(bad_uuid)),
        ] {
            check
                .assert_fixed_member(path, valid, field_path, case, replacement, canary)
                .await;
        }
    }

    for (field_path, case, replacement, canary) in [
        ("/taskRevision", "missing", None, None),
        (
            "/taskRevision",
            "string",
            Some(json!("three-rev-canary")),
            Some("three-rev-canary"),
        ),
        ("/taskRevision", "float", Some(json!(1.5)), None),
        ("/taskRevision", "bool", Some(json!(true)), None),
        ("/taskRevision", "null", Some(Value::Null), None),
        (
            "/policy",
            "missing nested id",
            Some(json!({"version": "policy-version-canary", "digest": policy_digest})),
            None,
        ),
        (
            "/policy",
            "malformed nested digest",
            Some(json!({
                "id": "policy-id-canary",
                "version": "policy-version-canary",
                "digest": "bad-policy-digest-canary",
            })),
            Some("bad-policy-digest-canary"),
        ),
        ("/fields", "missing", None, None),
        (
            "/fields",
            "string",
            Some(json!("fields-str-canary")),
            Some("fields-str-canary"),
        ),
        ("/fields", "null", Some(Value::Null), None),
        (
            "/fields",
            "object",
            Some(json!({"field": "fields-obj-canary"})),
            Some("fields-obj-canary"),
        ),
        (
            "/fields",
            "numeric element",
            Some(json!(["proposedName", 42])),
            None,
        ),
        (
            "/fields",
            "object element",
            Some(json!([{"nested": "fields-elem-canary"}])),
            Some("fields-elem-canary"),
        ),
    ] {
        check
            .assert_fixed_member(path, valid, field_path, case, replacement, canary)
            .await;
    }
}

async fn assert_task_context_unlocated_and_unknown(
    check: &TaskContextCheck<'_>,
    path: &str,
    valid: &Value,
) {
    const EMPTY: &[&str] = &[];

    let valid_json = valid.to_string();
    let positional = json!([
        valid["expected"],
        valid["requestId"],
        valid["taskId"],
        valid["taskRevision"],
        valid["policy"],
        valid["purpose"],
        valid["fields"],
    ])
    .to_string();
    let duplicate_root = format!(
        r#"{},"purpose":"duplicate-purpose-canary"}}"#,
        valid_json
            .strip_suffix('}')
            .expect("JSON object ends with closing brace")
    );
    let unknown_root = mutate_pointer(
        valid,
        "/unknownRootKeyCanary",
        Some(json!("unknown-root-val-canary")),
    );
    let mut unknown_root_with_bad_member = valid.clone();
    let root_obj = unknown_root_with_bad_member.as_object_mut().unwrap();
    root_obj.insert(
        "zzzUnknownRootCanary".to_owned(),
        json!("zzz-root-val-canary"),
    );
    root_obj.insert("purpose".to_owned(), json!(42));
    let unknown_root_with_bad_member = unknown_root_with_bad_member.to_string();

    for (label, body, canaries) in [
        ("empty body", "", EMPTY),
        (
            "malformed json",
            r#"{"expected":"malformed-body-canary"#,
            &["malformed-body-canary"][..],
        ),
        (
            "duplicate top-level key",
            duplicate_root.as_str(),
            &["duplicate-purpose-canary"][..],
        ),
        (
            "array root",
            r#"["array-root-canary"]"#,
            &["array-root-canary"][..],
        ),
        ("complete positional array root", positional.as_str(), EMPTY),
        (
            "string root",
            r#""scalar-root-canary""#,
            &["scalar-root-canary"][..],
        ),
        ("null root", "null", EMPTY),
        ("number root", "42", EMPTY),
        (
            "unknown top-level key",
            unknown_root.as_str(),
            &["unknownRootKeyCanary", "unknown-root-val-canary"][..],
        ),
        (
            "unknown top-level key alongside bad member",
            unknown_root_with_bad_member.as_str(),
            &["zzzUnknownRootCanary", "zzz-root-val-canary"][..],
        ),
    ] {
        let expect =
            TaskContextRefusalExpect::invalid_at(TaskContextFieldPath::Exact(None), canaries);
        check
            .assert_refusal(
                path,
                Some("application/json"),
                body,
                &expect,
                &format!("unlocated root: {label}"),
            )
            .await;
    }

    for (container, key_canary, val_canary) in [
        (
            "/expected",
            "unknownExpectedKeyCanary",
            "unknown-expected-val-canary",
        ),
        (
            "/expected/subject",
            "unknownSubjectKeyCanary",
            "unknown-subject-val-canary",
        ),
        (
            "/expected/contract",
            "unknownContractKeyCanary",
            "unknown-contract-val-canary",
        ),
        (
            "/policy",
            "unknownPolicyKeyCanary",
            "unknown-policy-val-canary",
        ),
    ] {
        let body = mutate_pointer(
            valid,
            &format!("{container}/{key_canary}"),
            Some(json!(val_canary)),
        );
        let canaries = [key_canary, val_canary];
        let expect = TaskContextRefusalExpect::invalid_at(
            TaskContextFieldPath::AbsentOrContainer(container),
            &canaries,
        );
        check
            .assert_refusal(
                path,
                Some("application/json"),
                &body,
                &expect,
                &format!("unknown key in {container}"),
            )
            .await;
    }
}

async fn assert_task_context_controls(
    check: &TaskContextCheck<'_>,
    task_base_url: &str,
    id: &str,
    valid: &Value,
) {
    use registry_breg::problem::ProblemCode;
    const EMPTY: &[&str] = &[];

    let task_path =
        format!("{task_base_url}/v1/proposals/{id}/task-grant-context?accessProfile=task-context");
    for (label, content_type, body, canary) in [
        (
            "text/plain media type",
            Some("text/plain"),
            r#"{"malformed-media-canary":true}"#,
            Some("malformed-media-canary"),
        ),
        (
            "wrong media type with parameter precedes missing members",
            Some("text/plain; boundary=media-header-canary"),
            "{}",
            Some("media-header-canary"),
        ),
        (
            "missing content-type precedes missing members",
            None,
            "{}",
            None,
        ),
    ] {
        let expect = TaskContextRefusalExpect::admitted(
            ProblemCode::UnsupportedMediaType,
            TaskContextFieldPath::Exact(None),
            canary.as_slice(),
        );
        check
            .assert_refusal(&task_path, content_type, body, &expect, label)
            .await;
    }

    let unknown_proposal_id = uuid::Uuid::new_v4().to_string();
    let unknown_proposal_canaries = [unknown_proposal_id.as_str()];
    let id_canaries = [id];
    let missing_profile_canaries = ["missing-profile-canary", id];
    for (label, url, expect) in [
        (
            "unknown profile conceals missing members",
            format!(
                "{task_base_url}/v1/proposals/{id}/task-grant-context?accessProfile=missing-profile-canary"
            ),
            TaskContextRefusalExpect::route_refusal(
                ProblemCode::ProfileNotAuthorized,
                &missing_profile_canaries,
            ),
        ),
        (
            "unauthorized clerk caller conceals missing members",
            format!(
                "{}/v1/proposals/{id}/task-grant-context?accessProfile=task-context",
                check.fixture.http.base_url
            ),
            TaskContextRefusalExpect::route_refusal(
                ProblemCode::ProfileNotAuthorized,
                &id_canaries,
            ),
        ),
        (
            "unknown proposal uuid conceals missing members",
            format!(
                "{task_base_url}/v1/proposals/{unknown_proposal_id}/task-grant-context?accessProfile=task-context"
            ),
            TaskContextRefusalExpect::route_refusal(
                ProblemCode::ResourceNotFound,
                &unknown_proposal_canaries,
            ),
        ),
        (
            "non-uuid proposal path conceals missing members",
            format!(
                "{task_base_url}/v1/proposals/bad-proposal-id-canary/task-grant-context?accessProfile=task-context"
            ),
            TaskContextRefusalExpect::unaudited(
                ProblemCode::ResourceNotFound,
                &["bad-proposal-id-canary"][..],
            ),
        ),
    ] {
        check
            .assert_refusal(&url, Some("application/json"), "{}", &expect, label)
            .await;
    }

    // Unauthenticated callers receive 401 before body parsing or location reporting.
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let unauth_url = format!(
        "http://{}/v1/proposals/{id}/task-grant-context?accessProfile=task-context",
        listener.local_addr().unwrap()
    );
    let unauth_app = registry_breg::api::router(check.fixture.service());
    let unauth_task = tokio::spawn(async move {
        axum::serve(listener, unauth_app).await.unwrap();
    });
    for (label, body, canaries) in [
        ("unauthenticated missing members", "{}", EMPTY),
        (
            "unauthenticated wrong-typed member",
            r#"{"expected":"unauth-expected-canary"}"#,
            &["unauth-expected-canary"][..],
        ),
    ] {
        let expect =
            TaskContextRefusalExpect::unaudited(ProblemCode::AuthenticationRefused, canaries);
        let headers = check
            .assert_refusal(&unauth_url, Some("application/json"), body, &expect, label)
            .await;
        assert!(
            headers
                .get("www-authenticate")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.contains("Bearer")),
            "{label}: missing Bearer challenge"
        );
    }
    unauth_task.abort();

    // Semantic validity, identity mismatch, and unauthorized field requests remain concealed 404s.
    let other_proposal_id = uuid::Uuid::new_v4().to_string();
    let semantic_string_cases = [
        (
            "mismatched actionId",
            "/expected/actionId",
            "other-action-canary",
        ),
        (
            "invalid LocalId actionId",
            "/expected/actionId",
            "INVALID ACTION CANARY",
        ),
        (
            "wrong subjectType",
            "/expected/subject/subjectType",
            "record-canary",
        ),
        (
            "mismatched subject id uuid",
            "/expected/subject/id",
            other_proposal_id.as_str(),
        ),
        (
            "non-uuid subject id string",
            "/expected/subject/id",
            "bad-subject-id-canary",
        ),
        (
            "malformed subject digest string",
            "/expected/subject/digest",
            "bad-subject-digest-canary",
        ),
        (
            "bad contract id prefix",
            "/expected/contract/id",
            "bad-contract-id-canary",
        ),
        (
            "malformed contract revision string",
            "/expected/contract/revision",
            "bad-contract-rev-canary",
        ),
        (
            "malformed contract schemaDigest string",
            "/expected/contract/schemaDigest",
            "bad-schema-digest-canary",
        ),
    ];
    let semantic_value_cases = [
        (
            "nil requestId",
            "/requestId",
            json!(uuid::Uuid::nil()),
            None,
        ),
        ("nil taskId", "/taskId", json!(uuid::Uuid::nil()), None),
        ("zero taskRevision", "/taskRevision", json!(0), None),
        ("negative taskRevision", "/taskRevision", json!(-1), None),
        ("empty policy id", "/policy/id", json!(""), None),
        ("empty purpose", "/purpose", json!(""), None),
        ("empty fields", "/fields", json!([]), None),
        (
            "duplicate fields",
            "/fields",
            json!(["proposedName", "proposedName"]),
            None,
        ),
        (
            "invalid field apiName",
            "/fields",
            json!(["bad-field-canary"]),
            Some("bad-field-canary"),
        ),
        (
            "unauthorized review-context field",
            "/fields",
            json!(["currentName"]),
            Some("currentName"),
        ),
    ];
    for (case, pointer, value, canary) in semantic_string_cases
        .into_iter()
        .map(|(case, pointer, text)| (case, pointer, json!(text), Some(text)))
        .chain(semantic_value_cases)
    {
        let body = mutate_pointer(valid, pointer, Some(value));
        let expect = TaskContextRefusalExpect::admitted(
            ProblemCode::ResourceNotFound,
            TaskContextFieldPath::Exact(None),
            canary.as_slice(),
        );
        check
            .assert_refusal(
                &task_path,
                Some("application/json"),
                &body,
                &expect,
                &format!("semantic 404 concealment: {case}"),
            )
            .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn task_grant_context_malformed_requests_are_audited_and_fail_closed() {
    use registry_breg::problem::ProblemCode;

    let mut source = source(false);
    let proposal_targets =
        source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["targets"].clone();
    source["accessProfiles"].as_object_mut().unwrap().insert(
        "task-context".to_owned(),
        json!({
            "principalClaim":"registry_principal",
            "actorKind":"service",
            "requesterClients":["agent-client"],
            "requiredScopes":["proposal:task-context"],
            "requiredPurposes":["registry-administration"],
            "permissions":{"proposals":[{
                "action":"correct-name",
                "operations":["get-task-grant-context"],
                "readableContextFields":["proposedName"],
                "targets":proposal_targets
            }]}
        }),
    );
    let fixture = client_http::ClientFixture::start(compile(source), clerk()).await;
    let (_, target) = seed(&fixture).await;
    let (code, draft, _) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"target":target,"value":"Proposed"}}),
        Some("malformed-context-start"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{draft}");
    let id = draft["id"].as_str().unwrap();

    let idp = MockIdp::start().await;
    let auth = authenticator(&fixture.registry, &idp).await;
    let task_service = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(json!({
                "aud":"urn:example:breg",
                "sub":"review-service",
                "azp":"agent-client",
                "registry_principal":"review-service",
                "registry_actor_kind":"service",
                "registry_purpose":"registry-administration",
                "scope":"proposal:task-context",
                "jurisdiction":"zone-a"
            })))
            .await
            .unwrap(),
        )
        .await;
    let path = format!(
        "{}/v1/proposals/{id}/task-grant-context?accessProfile=task-context",
        task_service.base_url
    );
    let subject_digest = format!("sha256:{}", "b".repeat(64));
    let contract_revision = format!("sha256:{}", "c".repeat(64));
    let schema_digest = format!("sha256:{}", "d".repeat(64));
    let policy_digest = format!("sha256:{}", "e".repeat(64));
    let valid = json!({
        "expected": {
            "actionId": "correct-name",
            "subject": {
                "source": "source-value-canary",
                "subjectType": "proposal",
                "id": id,
                "version": "version-value-canary",
                "digest": subject_digest,
            },
            "contract": {
                "id": "urn:registry:breg:review-context:contract-id-canary",
                "revision": contract_revision,
                "schemaDigest": schema_digest,
            },
        },
        "requestId": uuid::Uuid::new_v4(),
        "taskId": uuid::Uuid::new_v4(),
        "taskRevision": 3,
        "policy": {
            "id": "policy-id-canary",
            "version": "policy-version-canary",
            "digest": &policy_digest,
        },
        "purpose": "purpose-value-canary",
        "fields": ["proposedName"],
    });

    let check = TaskContextCheck {
        fixture: &fixture,
        http: registry_platform_httputil::reqwest_client(),
    };
    // The valid object starts a read before the unbound draft is refused.
    let expect = TaskContextRefusalExpect {
        audit_phases: &["attempt", "refusal"],
        ..TaskContextRefusalExpect::admitted(
            ProblemCode::ResourceNotFound,
            TaskContextFieldPath::Exact(None),
            &[],
        )
    };
    check
        .assert_refusal(
            &path,
            Some("application/json"),
            &valid.to_string(),
            &expect,
            "valid object for unbound draft",
        )
        .await;
    assert_task_context_fixed_members(&check, &path, &valid, &policy_digest).await;
    assert_task_context_unlocated_and_unknown(&check, &path, &valid).await;
    assert_task_context_controls(&check, &task_service.base_url, id, &valid).await;
    postgres_harness::assert_every_audit_request_answered_once(&fixture.audit_capture.entries());

    fixture
        .audit_capture
        .fail_on(registry_breg::audit::AUDIT_SCHEMA, "refusal");
    for (label, body) in [
        ("unaudited malformed json", "{"),
        ("unaudited missing required members", "{}"),
    ] {
        let expect = TaskContextRefusalExpect::unaudited(ProblemCode::SourceUnavailable, &[]);
        check
            .assert_refusal(&path, Some("application/json"), body, &expect, label)
            .await;
    }
    postgres_harness::assert_every_audit_request_answered_once(&fixture.audit_capture.entries());
    drop(task_service);
    fixture.finish().await;
}

fn assert_review_contract(registry: &registry_breg::CompiledRegistry, value: &Value) {
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "correct-name")
        .unwrap();
    let exported = registry_breg::compiler::review_context::compile_schema(registry, action)
        .unwrap()
        .unwrap();
    assert_eq!(
        value["context"]["contract"],
        json!({"id":exported.id,"revision":exported.revision,"schemaDigest":exported.digest})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frozen_changes_inspection_covers_patch_and_create_without_applying_or_rerunning_plan() {
    let mut project = source(false);
    project["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .retain(|id, _| id == "clerk");
    project["recordTypes"].as_object_mut().unwrap().insert("notice".to_owned(), json!({"primaryDataset":"directory","route":"notices","mutationMode":"mutable",
        "fields":[{"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"},
            {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"}]
    }));
    project["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"]["fields"] = json!({
        "changes":{"type":"changes","recordType":"target","fields":["name"]},
        "notices":{"type":"changes","recordType":"notice","fields":["name"]}
    });
    project["actions"]["correct-name"]["plan"]["effects"][0]["set"]["name"] =
        json!({"value":"Computed frozen patch"});
    project["actions"]["correct-name"]["plan"]["effects"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"notice","target":{"recordType":"notice"},"operation":"create",
            "set":{"name":{"value":"Computed frozen notice"},"jurisdiction":{"value":"zone-a"}}
        }));
    let permissions = &mut project["accessProfiles"]["clerk"]["permissions"];
    permissions["records"].as_array_mut().unwrap().push(json!({"recordType":"notice","operations":["get"],
        "readableFields":["name"],"rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}));
    let target = json!({"recordType":"notice","rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]});
    permissions["actions"][0]["targets"]
        .as_array_mut()
        .unwrap()
        .push(target.clone());
    permissions["proposals"][0]["targets"]
        .as_array_mut()
        .unwrap()
        .push(target);
    permissions["proposals"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("get-review-context"));
    permissions["proposals"][0]["readableContextFields"] = json!(["changes", "notices"]);
    let fixture = client_http::ClientFixture::start(compile(project), clerk()).await;
    let (_, target) = seed(&fixture).await;
    let (code, draft, etag) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"target":target,"value":"Unprocessed input"}}),
        Some("inspect-start"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{draft}");
    let id = draft["id"].as_str().unwrap();
    let (code, submitted, _) = send(
        &fixture.http,
        Method::POST,
        &format!("/v1/proposals/{id}/submit?accessProfile=clerk"),
        json!({}),
        Some("inspect-submit"),
        etag.as_deref(),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{submitted}");
    let path = format!("/v1/proposals/{id}/review-context?accessProfile=clerk");
    let (code, context, _) = send(&fixture.http, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(code, StatusCode::OK, "{context}");
    assert_eq!(context["effectDigest"], submitted["effectDigest"]);
    assert_eq!(context["submissionVersion"], submitted["submissionVersion"]);
    assert_review_contract(&fixture.registry, &context);
    assert_eq!(
        context["context"]["fields"]["changes"],
        json!([{
            "recordId":target,"operation":"patch","before":{"name":"current-name-canary"},"after":{"name":"Computed frozen patch"}
        }])
    );
    let notice = &context["context"]["fields"]["notices"][0];
    assert!(uuid::Uuid::parse_str(notice["recordId"].as_str().unwrap()).is_ok());
    assert_eq!(notice["operation"], "create");
    assert!(notice["before"].is_null());
    assert_eq!(notice["after"], json!({"name":"Computed frozen notice"}));
    for hidden in ["Unprocessed input", "jurisdiction", "organization"] {
        assert!(!context["context"]["fields"].to_string().contains(hidden));
    }
    let notice_record = &fixture.registry.entities()["notice"];
    let count: i64 = fixture
        .database
        .admin
        .query_one(
            &format!(
                "SELECT count(*) FROM registry_data.\"{}\"",
                notice_record.physical_table
            ),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0, "inspection does not apply the proposed create");
    let (_, replay, _) = send(&fixture.http, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(
        replay, context,
        "inspection reads the stored submission unchanged"
    );
    let record = &fixture.registry.entities()["target"];
    fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.\"{}\" SET \"{}\"='zone-b' WHERE record_id=$1::text::uuid",
                record.physical_table, record.fields["jurisdiction"].physical_name
            ),
            &[&target],
        )
        .await
        .unwrap();
    let (code, concealed, _) =
        send(&fixture.http, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(
        code,
        StatusCode::NOT_FOUND,
        "current row disclosure still governs the frozen projection: {concealed}"
    );
    assert!(!concealed.to_string().contains("Computed frozen"));
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_context_checks_each_frozen_membership_and_saved_document() {
    let mut project = source(true);
    remove_profile(&mut project, "task-reviewer");
    list_membership_profile(&mut project, "member-review");
    let profiles = project["accessProfiles"].as_object_mut().unwrap();
    let clerk_permissions = &mut profiles.get_mut("clerk").unwrap()["permissions"];
    clerk_permissions["actions"][0]["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"recordType":"organization","rowBoundaries":"unrestricted"}));
    clerk_permissions["proposals"][0]["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"recordType":"organization","rowBoundaries":"unrestricted"}));
    clerk_permissions["proposals"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("apply"));
    clerk_permissions["proposals"][0]["readableInputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("destination"));
    clerk_permissions["proposals"][0]["writableAttachments"] = json!(["support"]);
    profiles.insert("member-review".into(), json!({
        "principalClaim":"registry_principal","actorKind":"human",
        "requiredScopes":["proposal:manage"],"requiredPurposes":["registry-administration"],
        "permissions":{
            "records":[{"recordType":"target","operations":["get"],
                "readableFields":["name"],"rowBoundaries":"unrestricted"}],
            "proposals":[{"action":"correct-name","operations":["get-review-context"],
                "readableContextFields":["changes","currentName","document"],"targets":[
                    {"recordType":"target","rowBoundaries":[{"field":"organization","membership":"membership"}]},
                    {"recordType":"organization","rowBoundaries":"unrestricted"}
                ]}]
        }
    }));
    let action = &mut project["actions"]["correct-name"];
    action["inputs"].as_array_mut().unwrap().push(json!({
        "id":"destination","type":"reference","target":"organization","required":true,
        "classification":"internal"
    }));
    action["plan"]["effects"][0]["set"]["organization"] = json!({"fromInput":"destination"});
    let proposal = &mut action["execution"]["proposal"];
    proposal["attachments"] = json!([
        {"id":"support","required":false,"maximumBytes":64,"contentTypes":["text/plain"],"classification":"restricted"}
    ]);
    proposal["reviewContext"]["fields"] = json!({
        "changes":{"type":"changes","recordType":"target","fields":["name"]},
        "currentName":{"type":"record","input":"target","field":"name"},
        "document":{"type":"document","slot":"support"}
    });
    let fixture = client_http::ClientFixture::start(compile(project), human_clerk()).await;
    let (origin, target) = seed(&fixture).await;
    let destination = create(
        &fixture.http,
        "organizations",
        json!({"name":"Destination"}),
        "destination",
    )
    .await;
    let original_membership = create(
        &fixture.http,
        "memberships",
        json!({"organization":origin,"principal":"author","active":true}),
        "original-membership",
    )
    .await;
    let destination_membership = create(
        &fixture.http,
        "memberships",
        json!({"organization":destination,"principal":"author","active":true}),
        "destination-membership",
    )
    .await;
    let (status, draft, etag) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"target":target,"value":"Proposed","destination":destination}}),
        Some("start-move"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = draft["id"].as_str().unwrap();
    let support = format!("/v1/proposals/{id}/attachments/support?accessProfile=clerk");
    let response = registry_platform_httputil::reqwest_client()
        .patch(format!("{}{support}", fixture.http.base_url))
        .header("content-type", "text/plain")
        .header("if-match", etag.unwrap())
        .header("idempotency-key", "move-document")
        .body("Synthetic review document")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let (status, submitted, etag) = send(
        &fixture.http,
        Method::POST,
        &format!("/v1/proposals/{id}/submit?accessProfile=clerk"),
        json!({}),
        Some("submit-move"),
        response.headers()["etag"].to_str().ok(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let scalar = format!("/v1/proposals/{id}/review-context?accessProfile=member-review");
    let batch = format!("/v1/proposals/review-context?accessProfile=member-review&ids={id}");
    let (status, context, _) =
        send(&fixture.http, Method::GET, &scalar, Value::Null, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(context["effectDigest"], submitted["effectDigest"]);
    assert_eq!(
        context["context"]["fields"]["currentName"],
        "current-name-canary"
    );
    assert_eq!(
        context["context"]["fields"]["changes"],
        json!([{
            "recordId":target,"operation":"patch","before":{"name":"current-name-canary"},"after":{"name":"Proposed"}
        }])
    );
    let (status, page, _) = send(&fixture.http, Method::GET, &batch, Value::Null, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        page,
        json!({"items":[{"id":id,"status":"visible","context":context}]})
    );
    let saved = context["context"]["fields"]["document"]["download"]["path"]
        .as_str()
        .unwrap();
    let download = format!(
        "{}{saved}&accessProfile=member-review",
        fixture.http.base_url
    );
    let http = registry_platform_httputil::reqwest_client();
    let response = http.get(&download).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.bytes().await.unwrap().as_ref() == b"Synthetic review document");

    for (membership, apply_after) in [
        (&destination_membership, true),
        (&original_membership, false),
    ] {
        set_membership_active(&fixture.http, membership, false).await;
        let (status, problem, _) =
            send(&fixture.http, Method::GET, &scalar, Value::Null, None, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(problem["code"], "resource.not-found");
        assert!(problem.get("context").is_none());
        let (status, page, _) =
            send(&fixture.http, Method::GET, &batch, Value::Null, None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page, json!({"items":[{"id":id,"status":"concealed"}]}));
        let response = http.get(&download).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.json::<Value>().await.unwrap()["code"],
            "resource.not-found"
        );
        if apply_after {
            set_membership_active(&fixture.http, membership, true).await;
            let (status, value, _) = send(
                &fixture.http, Method::POST, &format!("/v1/proposals/{id}/apply?accessProfile=clerk"),
                json!({"submissionVersion":submitted["submissionVersion"],"effectDigest":submitted["effectDigest"]}),
                Some("apply-move"), etag.as_deref()
            ).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(value["state"], "applied");
            assert_eq!(
                send(&fixture.http, Method::GET, &scalar, Value::Null, None, None)
                    .await
                    .0,
                StatusCode::OK
            );
        }
    }
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attachment_membership_accounting_requires_accepted_refusal_audit() {
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use registry_breg::metrics::{metrics_app, Metrics};
    use registry_platform_config::Posture;
    use tower::ServiceExt as _;

    // Isolate the process-wide counter from other tests in this target.
    const CHILD: &str = "BREG_TEST_ATTACHMENT_MEMBERSHIP_ACCOUNTING_CHILD";
    const TEST: &str = "attachment_membership_accounting_requires_accepted_refusal_audit";
    if std::env::var_os(CHILD).is_none() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            result.status.success()
                && String::from_utf8_lossy(&result.stdout).contains("1 passed; 0 failed"),
            "isolated attachment accounting check failed"
        );
        return;
    }

    async fn membership_refusals() -> u64 {
        let response = metrics_app(
            Arc::new(Metrics::without_pool_for_test()),
            Posture::Production,
        )
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
        let body = to_bytes(response.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        std::str::from_utf8(&body)
            .unwrap()
            .lines()
            .find_map(|line| {
                line.strip_prefix("breg_request_refusals_total{check=\"membership\"} ")
            })
            .expect("membership refusal counter is present")
            .parse()
            .expect("membership refusal counter is numeric")
    }

    let mut project = source(true);
    remove_profile(&mut project, "task-reviewer");
    // A submitted Create checks membership against the frozen after-image.
    // Loading an existing target can return a generic 412 before that probe.
    let action = &mut project["actions"]["correct-name"];
    action.as_object_mut().unwrap().remove("commitGuards");
    action["inputs"][0] = json!({"id":"organization","type":"reference","target":"organization",
        "required":true,"classification":"internal"});
    action["plan"]["effects"] = json!([{
        "id":"record","target":{"recordType":"target"},"operation":"create",
        "set":{"name":{"fromInput":"value"},"jurisdiction":{"value":"zone-a"},
            "organization":{"fromInput":"organization"}}
    }]);
    let proposal = &mut action["execution"]["proposal"];
    proposal["reviewContext"]["fields"] = json!({"proposedName":{"type":"input","input":"value"}});
    proposal["attachments"] = json!([
        {"id":"support","required":false,"maximumBytes":64,
            "contentTypes":["text/plain"],"classification":"restricted"}
    ]);
    let permissions = &mut project["accessProfiles"]["clerk"]["permissions"];
    let mut targets = permissions["actions"][0]["targets"].clone();
    targets[0]["rowBoundaries"]
        .as_array_mut()
        .unwrap()
        .push(json!({"field":"organization","membership":"membership"}));
    targets
        .as_array_mut()
        .unwrap()
        .push(json!({"recordType":"organization","rowBoundaries":"unrestricted"}));
    permissions["actions"][0]["targets"] = targets.clone();
    let grant = &mut permissions["proposals"][0];
    grant["readableInputs"] = json!(["organization", "value"]);
    grant["writableAttachments"] = json!(["support"]);
    grant["targets"] = targets;

    for method in [Method::PATCH, Method::DELETE] {
        let fixture = client_http::ClientFixture::start(compile(project.clone()), clerk()).await;
        let organization = create(
            &fixture.http,
            "organizations",
            json!({"name":"Unit"}),
            "organization",
        )
        .await;
        let membership = create(
            &fixture.http,
            "memberships",
            json!({"organization":organization,"principal":"author","active":true}),
            "attachment-accounting-membership",
        )
        .await;
        let (status, draft, etag) = send(
            &fixture.http,
            Method::POST,
            "/v1/actions/correct-name/proposals?accessProfile=clerk",
            json!({"input":{"organization":organization,"value":"Proposed"}}),
            Some("attachment-accounting-start"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let id = draft["id"].as_str().unwrap();
        let (status, _, etag) = send(
            &fixture.http,
            Method::POST,
            &format!("/v1/proposals/{id}/submit?accessProfile=clerk"),
            json!({}),
            Some("attachment-accounting-submit"),
            etag.as_deref(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let etag = etag.unwrap();
        set_membership_active(&fixture.http, &membership, false).await;
        let url = format!(
            "{}/v1/proposals/{id}/attachments/support?accessProfile=clerk",
            fixture.http.base_url
        );
        let http = registry_platform_httputil::reqwest_client();
        for (reject_audit, expected_status, expected_code, expected_delta) in [
            (
                false,
                StatusCode::PRECONDITION_FAILED,
                "precondition.failed",
                1,
            ),
            (
                true,
                StatusCode::SERVICE_UNAVAILABLE,
                "source.unavailable",
                0,
            ),
        ] {
            let before_count = membership_refusals().await;
            let before_entries = fixture.audit_capture.entries().len();
            let before_rejections = fixture.audit_capture.matched_refusal_count();
            if reject_audit {
                fixture
                    .audit_capture
                    .fail_on(registry_breg::audit::AUDIT_SCHEMA, "refusal");
            }
            let request = http
                .request(method.clone(), &url)
                .header("if-match", etag.as_str())
                .header(
                    "idempotency-key",
                    format!("attachment-accounting-{reject_audit}"),
                );
            let request = if method == Method::PATCH {
                request
                    .header("content-type", "text/plain")
                    .body("Synthetic document")
            } else {
                request
            };
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), expected_status, "{method}");
            let problem: Value = response.json().await.unwrap();
            assert_eq!(problem["code"], expected_code, "{method}");
            assert!(problem.get("failedCheck").is_none(), "{method}");
            assert!(problem.get("guardReason").is_none(), "{method}");
            let accepted = fixture.audit_capture.entries()[before_entries..]
                .iter()
                .any(|entry| {
                    entry["record"]["phase"] == "refusal"
                        && entry["record"]["method"] == method.as_str()
                });
            let rejected = fixture.audit_capture.matched_refusal_count() > before_rejections;
            assert_eq!(
                (accepted, rejected),
                (!reject_audit, reject_audit),
                "{method}"
            );
            assert_eq!(
                membership_refusals().await - before_count,
                expected_delta,
                "{method}"
            );
        }
        fixture.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn submitted_create_membership_controls_attachments_answers_and_commands() {
    let mut project = source(true);
    remove_profile(&mut project, "task-reviewer");
    project["reviewAuthorities"] =
        json!({"casework":{"protocol":"id.registrystack.org/protocols/review/v1"}});
    let action = &mut project["actions"]["correct-name"];
    action.as_object_mut().unwrap().remove("commitGuards");
    action["inputs"][0] = json!({"id":"organization","type":"reference","target":"organization",
        "required":true,"classification":"internal"});
    action["plan"]["effects"] = json!([{
        "id":"record","target":{"recordType":"target"},"operation":"create",
        "set":{"name":{"fromInput":"value"},"jurisdiction":{"value":"zone-a"},
            "organization":{"fromInput":"organization"}}
    }]);
    let proposal = &mut action["execution"]["proposal"];
    proposal["review"] = json!({"type":"required","authority":"casework","source":"proposal-security",
        "policy":{"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))}});
    proposal["reviewContext"]["fields"] = json!({"proposedName":{"type":"input","input":"value"}});
    proposal["attachments"] = json!([
        {"id":"support","required":false,"maximumBytes":64,"contentTypes":["text/plain"],"classification":"restricted"}
    ]);
    proposal["additions"] = json!({"id":"other","maximumBytes":64,"maximumCount":3,
        "contentTypes":["text/plain"],"classification":"restricted"});
    let permissions = &mut project["accessProfiles"]["clerk"]["permissions"];
    let targets = json!([
        {"recordType":"target","rowBoundaries":[{"field":"organization","membership":"membership"}]},
        {"recordType":"organization","rowBoundaries":"unrestricted"}
    ]);
    permissions["actions"][0]["targets"] = targets.clone();
    permissions["proposals"][0] = json!({
        "action":"correct-name","party":"owner","targets":targets,
        "operations":["get","list","get-review-context","get-review-status","edit","submit","revise","rebase","cancel","retry","answer","add"],
        "readableInputs":["organization","value"],"readableContextFields":["proposedName"],
        "readableAttachments":["support","other"],"writableAttachments":["support","other"]
    });
    project["accessProfiles"]["task-context"] = json!({
        "principalClaim":"registry_principal","actorKind":"service","requesterClients":["agent-client"],
        "requiredScopes":["proposal:task-context"],"requiredPurposes":["registry-administration"],
        "permissions":{"proposals":[{"action":"correct-name","operations":["get-task-grant-context"],
            "readableContextFields":["proposedName"],"targets":targets}]}
    });
    list_membership_profile(&mut project, "task-context");
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(project),
        human_clerk(),
        |service| service.with_review_result_source(review_binding()),
    )
    .await;
    let organization = create(
        &fixture.http,
        "organizations",
        json!({"name":"Unit"}),
        "attachment-unit",
    )
    .await;
    let membership = create(
        &fixture.http,
        "memberships",
        json!({"organization":organization,"principal":"author","active":true}),
        "attachment-membership",
    )
    .await;
    let input = json!({"organization":organization,"value":"Proposed"});
    let (status, draft, etag) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":input}),
        Some("start-attachments"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = uuid::Uuid::parse_str(draft["id"].as_str().unwrap()).unwrap();
    let base = format!("/v1/proposals/{id}");
    let attachment = format!("{base}/attachments/support?accessProfile=clerk");
    let addition_upload = format!("{base}/additions/other?accessProfile=clerk");
    let http = registry_platform_httputil::reqwest_client();
    let document = |method: Method, path: &str, key: &str, etag: &str| {
        let sends_bytes = method != Method::DELETE;
        let request = http
            .request(method, format!("{}{path}", fixture.http.base_url))
            .header("if-match", etag)
            .header("idempotency-key", key);
        if sends_bytes {
            request
                .header("content-type", "text/plain")
                .body("Synthetic document")
        } else {
            request
        }
    };
    let mut etag = etag.unwrap();
    for (method, key) in [
        (Method::PATCH, "attach-draft-file"),
        (Method::DELETE, "remove-draft-file"),
        (Method::PATCH, "restore-draft-file"),
    ] {
        let response = document(method, &attachment, key, &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        etag = response.headers()["etag"].to_str().unwrap().to_owned();
    }
    let (status, _, submitted_etag) = send(
        &fixture.http,
        Method::POST,
        &format!("{base}/submit?accessProfile=clerk"),
        json!({}),
        Some("submit-attachments"),
        Some(&etag),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let response = document(
        Method::POST,
        &addition_upload,
        "add-document",
        &submitted_etag.unwrap(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let etag = response.headers()["etag"].to_str().unwrap().to_owned();
    let value: Value = response.json().await.unwrap();
    let addition = value["additions"]["other"]["items"][0]["id"]
        .as_str()
        .unwrap();
    let addition_download =
        format!("{base}/additions/{addition}?submissionVersion=1&accessProfile=clerk");
    let attachment_download = format!("{attachment}&submissionVersion=1");
    for path in [&attachment_download, &addition_download] {
        let response = http
            .get(format!("{}{path}", fixture.http.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.bytes().await.unwrap().as_ref() == b"Synthetic document");
    }
    // Install the synthetic review acceptance and mirrored ask. The maintained
    // review-delivery suite independently exercises their provider transport.
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT create_request,expected_policy,expected_submission_digest
         FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap();
    let create: registry_review_client::ReviewCreateRequest =
        serde_json::from_value(row.get(0)).unwrap();
    let accepted = registry_review_client::ReviewRequestAccepted {
        request_id: uuid::Uuid::new_v4(),
        subject: create.subject,
        policy: serde_json::from_value(row.get(1)).unwrap(),
        submission_digest: registry_review_client::SubmissionDigest::parse(
            row.get::<_, String>(2).as_str(),
        )
        .unwrap(),
    };
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
         SET state='accepted',accepted_binding=$1 WHERE proposal_id=$2",
            &[&serde_json::to_value(&accepted).unwrap(), &id],
        )
        .await
        .unwrap();
    let as_of = chrono::Utc::now();
    let ask = uuid::Uuid::new_v4();
    fixture.database.admin.execute(
        "INSERT INTO registry_internal.registry_proposal_review_asks
         (authority,review_request_id,ask_id,action_id,proposal_id,submission_version,text,wants,asked_at,asked_at_wire,state)
         VALUES ('casework',$1,$2,'correct-name',$3,1,'Synthetic question',$4,$5,$6,'open')",
        &[&accepted.request_id,&ask,&id,&json!([{"kind":"answer"}]),&as_of,&as_of.to_rfc3339()]
    ).await.unwrap();
    let answer = format!("{base}/asks/{ask}/answer?accessProfile=clerk");
    let (status, _, answered_etag) = send(
        &fixture.http,
        Method::POST,
        &answer,
        json!({"text":"Synthetic answer"}),
        Some("answer-ask"),
        Some(&etag),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let etag = answered_etag.unwrap();
    let (status, context, _) = send(
        &fixture.http,
        Method::GET,
        &format!("{base}/review-context?accessProfile=clerk"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        context["context"]["fields"],
        json!({"proposedName":"Proposed"})
    );
    let (status, _, _) = send(
        &fixture.http,
        Method::GET,
        &format!("{base}/review-status?accessProfile=clerk"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let idp = MockIdp::start().await;
    let auth = authenticator(&fixture.registry, &idp).await;
    let task_caller = fixture.client_for(auth.authenticate(&idp.mint_token(json!({
        "aud":"urn:example:breg","sub":"author","azp":"agent-client","registry_principal":"author",
        "registry_actor_kind":"service","registry_purpose":"registry-administration","scope":"proposal:task-context"
    }))).await.unwrap()).await;
    let task_path = format!("{base}/task-grant-context?accessProfile=task-context");
    let task_request = json!({
        "expected":{"actionId":"correct-name","subject":context["subject"],"contract":context["context"]["contract"]},
        "requestId":accepted.request_id,"taskId":uuid::Uuid::new_v4(),"taskRevision":1,
        "policy":accepted.policy,"purpose":"task-grant","fields":["proposedName"]
    });
    let (status, task_context, _) = send(
        &task_caller,
        Method::POST,
        &task_path,
        task_request.clone(),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        task_context["proposal"]["context"]["fields"],
        json!({"proposedName":"Proposed"})
    );
    set_membership_active(&fixture.http, &membership, false).await;
    let (status, problem, _) = send(
        &task_caller,
        Method::POST,
        &task_path,
        task_request,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(problem["code"], "resource.not-found");
    assert!(problem.get("proposal").is_none());
    for path in [&attachment_download, &addition_download] {
        let response = http
            .get(format!("{}{path}", fixture.http.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.json::<Value>().await.unwrap()["code"],
            "resource.not-found"
        );
    }
    for (method, path, key, expected, problem) in [
        (
            Method::PATCH,
            &attachment,
            "deny-attachment-replace",
            StatusCode::PRECONDITION_FAILED,
            "precondition.failed",
        ),
        (
            Method::DELETE,
            &attachment,
            "remove-draft-file",
            StatusCode::PRECONDITION_FAILED,
            "precondition.failed",
        ),
        (
            Method::POST,
            &addition_upload,
            "deny-addition",
            StatusCode::NOT_FOUND,
            "resource.not-found",
        ),
    ] {
        let response = document(method, path, key, &etag).send().await.unwrap();
        assert_eq!(response.status(), expected);
        let body = response.json::<Value>().await.unwrap();
        assert_eq!(body["code"], problem);
        assert!(body.get("failedCheck").is_none());
    }
    let (status, problem, _) = send(
        &fixture.http,
        Method::POST,
        &answer,
        json!({"text":"Synthetic answer"}),
        Some("answer-ask"),
        Some(&etag),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(problem["code"], "resource.not-found");
    for operation in ["review-context", "review-status"] {
        let (status, problem, _) = send(
            &fixture.http,
            Method::GET,
            &format!("{base}/{operation}?accessProfile=clerk"),
            Value::Null,
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(problem["code"], "resource.not-found");
    }
    for operation in ["revise", "rebase", "cancel", "retry"] {
        let (status, problem, _) = send(
            &fixture.http,
            Method::POST,
            &format!("{base}/{operation}?accessProfile=clerk"),
            if matches!(operation, "revise" | "rebase") {
                json!({"input":input})
            } else {
                json!({})
            },
            Some(operation),
            Some(&etag),
        )
        .await;
        assert_eq!(status, StatusCode::PRECONDITION_FAILED);
        assert_eq!(problem["code"], "precondition.failed");
        assert!(problem.get("failedCheck").is_none());
    }
    fixture.finish().await;
}

fn caller(subject: &str) -> VerifiedRequestClaims {
    caller_in(subject, "zone-a")
}

fn caller_in(subject: &str, jurisdiction: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        subject,
        BTreeSet::from(["proposal:manage".into()]),
        Some("registry-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string(jurisdiction).unwrap(),
        )]),
    )
    .unwrap()
}

/// The Proposal source plus record history, an immediate Action and a profile
/// that reads history but holds no Proposal grant.
fn link_source() -> Value {
    let boundary = json!([{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]);
    let mut project = source(false);
    let clerk = &mut project["accessProfiles"]["clerk"]["permissions"];
    clerk["records"][0]["operations"] = json!(["create", "get", "revisions"]);
    clerk["records"][0]["revisionAccess"] = json!(true);
    clerk["records"][2]["operations"] = json!(["create", "get", "revisions"]);
    clerk["records"][2]["revisionAccess"] = json!(true);
    clerk["actions"].as_array_mut().unwrap().push(
        json!({"action":"rename-organization","operations":["invoke"],
            "targets":[{"recordType":"organization","rowBoundaries":"unrestricted"}]}),
    );
    clerk["proposals"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("apply"));
    project["actions"]["rename-organization"] = json!({"execution":{"mode":"immediate"},
        "inputs":[{"id":"organization","type":"reference","target":"organization","required":true,"classification":"internal"},
            {"id":"value","type":"string","required":true,"maximumLength":64,"classification":"internal"}],
        "plan":{"type":"fixed","effects":[{"id":"rename","target":{"fromInput":"organization"},
            "operation":"patch","set":{"name":{"fromInput":"value"}}}]}});
    project["accessProfiles"]["history-only"] = json!({"principalClaim":"registry_principal",
        "requiredScopes":["proposal:manage"],"requiredPurposes":["registry-administration"],
        "permissions":{"records":[
            {"recordType":"target","operations":["revisions"],"revisionAccess":true,
                "readableFields":["name","jurisdiction","organization"],"rowBoundaries":boundary}]}});
    project
}

/// One organization renamed by an immediate Action, and one target whose
/// name changed through an applied Proposal. Returns (organization, target,
/// Proposal id).
async fn linked_history(fixture: &client_http::ClientFixture) -> (String, String, String) {
    let (organization, target) = seed(fixture).await;
    let id = apply_and_link_history(fixture, &organization, &target).await;
    (organization, target, id)
}

async fn apply_and_link_history(
    fixture: &client_http::ClientFixture,
    organization: &str,
    target: &str,
) -> String {
    let (code, condition, _) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/rename-organization/target-conditions?accessProfile=clerk",
        json!({"input":{"organization":organization}}),
        None,
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{condition}");
    let (code, renamed, _) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/rename-organization?accessProfile=clerk",
        json!({"input":{"organization":organization,"value":"Renamed"},
            "preconditions":condition["preconditions"]}),
        Some("rename-organization"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{renamed}");
    let (code, draft, etag) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"target":target,"value":"After"}}),
        Some("link-start"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{draft}");
    let id = draft["id"].as_str().unwrap().to_owned();
    let (code, submitted, etag) = send(
        &fixture.http,
        Method::POST,
        &format!("/v1/proposals/{id}/submit?accessProfile=clerk"),
        json!({}),
        Some("link-submit"),
        etag.as_deref(),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{submitted}");
    let (code, applied, _) = send(
        &fixture.http,
        Method::POST,
        &format!("/v1/proposals/{id}/apply?accessProfile=clerk"),
        json!({"submissionVersion":submitted["submissionVersion"],
            "effectDigest":submitted["effectDigest"]}),
        Some("link-apply"),
        etag.as_deref(),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{applied}");
    id
}

async fn history(
    http: &client_http::ClientHttp,
    route: &str,
    record: &str,
    profile: &str,
) -> Value {
    let (code, value, _) = send(
        http,
        Method::GET,
        &format!("/v1/records/{route}/{record}/revisions?accessProfile={profile}"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{value}");
    value
}

fn proposal_member(id: &str) -> Value {
    json!({"actionId":"correct-name","proposalId":id,"submissionVersion":1})
}

/// The response status and the exact body bytes, for byte comparisons.
async fn raw_get(http: &client_http::ClientHttp, path: &str) -> (StatusCode, String) {
    let response = registry_platform_httputil::reqwest_client()
        .get(format!("{}{path}", http.base_url))
        .send()
        .await
        .unwrap();
    (response.status(), response.text().await.unwrap())
}

/// The revision paths a link appears on: the history list and the
/// single-revision read of the revision the Proposal wrote.
fn linked_paths(target: &str, profile: &str) -> [String; 2] {
    [
        format!("/v1/records/targets/{target}/revisions?accessProfile={profile}"),
        format!("/v1/records/targets/{target}/revisions/2?accessProfile={profile}"),
    ]
}

async fn assert_no_link(http: &client_http::ClientHttp, target: &str, profile: &str) {
    for path in linked_paths(target, profile) {
        let (code, value, _) = send(http, Method::GET, &path, Value::Null, None, None).await;
        assert_eq!(code, StatusCode::OK, "{path}: {value}");
        assert!(
            !value.to_string().contains("\"proposal\":"),
            "{path}: {value}"
        );
    }
}

async fn assert_link(http: &client_http::ClientHttp, target: &str, profile: &str, id: &str) {
    let [list, single] = linked_paths(target, profile);
    let (code, value, _) = send(http, Method::GET, &list, Value::Null, None, None).await;
    assert_eq!(code, StatusCode::OK, "{value}");
    assert_eq!(
        value["items"][0]["proposal"],
        proposal_member(id),
        "{value}"
    );
    let (code, value, _) = send(http, Method::GET, &single, Value::Null, None, None).await;
    assert_eq!(code, StatusCode::OK, "{value}");
    assert_eq!(value["data"]["proposal"], proposal_member(id), "{value}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_history_names_the_proposal_for_a_caller_who_can_read_it() {
    let fixture = client_http::ClientFixture::start(compile(link_source()), clerk()).await;
    let (_, target, id) = linked_history(&fixture).await;
    let list = history(&fixture.http, "targets", &target, "clerk").await;
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{list}");
    assert_eq!(items[0]["revisionId"], "2");
    assert_eq!(items[0]["proposal"], proposal_member(&id), "{list}");
    assert!(items[1].get("proposal").is_none(), "{list}");
    let (code, detail, _) = send(
        &fixture.http,
        Method::GET,
        &format!("/v1/records/targets/{target}/revisions/2?accessProfile=clerk"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{detail}");
    assert_eq!(detail["data"]["proposal"], proposal_member(&id), "{detail}");
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_history_links_proposals_over_a_single_connection_pool() {
    let fixture =
        client_http::ClientFixture::start_with_pool(compile(link_source()), clerk(), 1, |m| m)
            .await;
    let (_, target, id) = linked_history(&fixture).await;
    let list = history(&fixture.http, "targets", &target, "clerk").await;
    assert_eq!(
        list["items"][0]["proposal"],
        proposal_member(&id),
        "the record connection is back in the pool before the link check: {list}"
    );
    let (code, detail, _) = send(
        &fixture.http,
        Method::GET,
        &format!("/v1/records/targets/{target}/revisions/2?accessProfile=clerk"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{detail}");
    assert_eq!(detail["data"]["proposal"], proposal_member(&id), "{detail}");
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_history_omits_the_proposal_from_a_profile_without_a_proposal_grant() {
    let fixture = client_http::ClientFixture::start(compile(link_source()), clerk()).await;
    let (_, target, id) = linked_history(&fixture).await;
    let with_link = history(&fixture.http, "targets", &target, "clerk").await;
    assert_eq!(
        with_link["items"][0]["proposal"],
        proposal_member(&id),
        "the same fixture names the Proposal to a caller who can read it: {with_link}"
    );
    let without = history(&fixture.http, "targets", &target, "history-only").await;
    let mut expected = with_link["items"].clone();
    for item in expected.as_array_mut().unwrap() {
        item.as_object_mut().unwrap().remove("proposal");
    }
    assert_eq!(
        without["items"], expected,
        "a profile that cannot read the Proposal sees exactly the unlinked history"
    );
    assert_no_link(&fixture.http, &target, "history-only").await;
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_history_rechecks_proposal_membership_without_hiding_the_revision() {
    let mut project = link_source();
    project["recordTypes"]["membership"]["membership"] = json!({"key":"organization","principal":"principal","active":"active","profiles":["clerk"]});
    let clerk_permissions = &mut project["accessProfiles"]["clerk"]["permissions"];
    clerk_permissions["proposals"][0]["targets"][0]["rowBoundaries"]
        .as_array_mut()
        .unwrap()
        .push(json!({"field":"organization","membership":"membership"}));
    clerk_permissions["actions"][0]["targets"][0]["rowBoundaries"]
        .as_array_mut()
        .unwrap()
        .push(json!({"field":"organization","membership":"membership"}));
    separate_membership_admin(&mut project);
    let fixture = client_http::ClientFixture::start(compile(project), clerk()).await;
    let (organization, target) = seed(&fixture).await;
    let membership = create(
        &fixture.http,
        "memberships",
        json!({"organization":organization,"principal":"author","active":true}),
        "history-membership",
    )
    .await;
    let id = apply_and_link_history(&fixture, &organization, &target).await;
    assert_link(&fixture.http, &target, "clerk", &id).await;
    set_membership_active(&fixture.http, &membership, false).await;
    assert_no_link(&fixture.http, &target, "clerk").await;
    let (status, problem, _) = send(
        &fixture.http,
        Method::GET,
        &format!("/v1/proposals/{id}?accessProfile=clerk"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(problem["code"], "resource.not-found");
    let (status, problem, _) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"target":target,"value":"Proposed"}}),
        Some("start-without-membership"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(problem["code"], "precondition.failed");
    assert!(problem.get("failedCheck").is_none());
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_history_omits_the_proposal_when_ownership_does_not_match() {
    let fixture = client_http::ClientFixture::start(compile(link_source()), clerk()).await;
    let (_, target, id) = linked_history(&fixture).await;
    assert_link(&fixture.http, &target, "clerk", &id).await;
    let other = fixture.client_for(caller("another-clerk")).await;
    let list = history(&other, "targets", &target, "clerk").await;
    assert_eq!(list["items"].as_array().unwrap().len(), 2, "{list}");
    assert_no_link(&other, &target, "clerk").await;
    // The refused caller gets the exact bytes the owner gets, less the member.
    let member = format!(
        r#""proposal":{{"actionId":"correct-name","proposalId":"{id}","submissionVersion":1}}"#
    );
    for path in linked_paths(&target, "clerk") {
        let (code, linked) = raw_get(&fixture.http, &path).await;
        assert_eq!(code, StatusCode::OK, "{linked}");
        let (code, unlinked) = raw_get(&other, &path).await;
        assert_eq!(code, StatusCode::OK, "{unlinked}");
        assert_eq!(linked.matches(&member).count(), 1, "{path}: {linked}");
        let expected = if linked.contains(&format!(",{member}")) {
            linked.replacen(&format!(",{member}"), "", 1)
        } else {
            linked.replacen(&format!("{member},"), "", 1)
        };
        assert_eq!(
            unlinked, expected,
            "{path}: the omission is byte-identical to an unlinked revision"
        );
    }
    fixture.finish().await;
}

/// The link source with a profile that reads every target's history and holds
/// a Proposal get grant bounded to the caller's jurisdiction.
fn row_boundary_link_source() -> Value {
    let mut project = link_source();
    project["accessProfiles"]["auditor"] = json!({"principalClaim":"registry_principal",
        "requiredScopes":["proposal:manage"],"requiredPurposes":["registry-administration"],
        "permissions":{"records":[
            {"recordType":"target","operations":["get","revisions"],"revisionAccess":true,
                "readableFields":["name","jurisdiction","organization"],"rowBoundaries":"unrestricted"}],
            "proposals":[{"action":"correct-name","operations":["get"],"party":"owner",
                "targets":[{"recordType":"target","rowBoundaries":
                    [{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}]}]}});
    project
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_history_omits_the_proposal_outside_the_proposal_row_boundary() {
    let fixture =
        client_http::ClientFixture::start(compile(row_boundary_link_source()), clerk()).await;
    let (_, target, id) = linked_history(&fixture).await;
    let inside = fixture.client_for(caller_in("author", "zone-a")).await;
    assert_link(&inside, &target, "auditor", &id).await;
    let outside = fixture.client_for(caller_in("author", "zone-b")).await;
    let list = history(&outside, "targets", &target, "auditor").await;
    assert_eq!(
        list["items"].as_array().unwrap().len(),
        2,
        "the record grant still shows the history: {list}"
    );
    assert_no_link(&outside, &target, "auditor").await;
    fixture.finish().await;
}

/// The link source with the task-grant profile allowed to read target
/// history, so only the task-grant exclusion keeps the link from it.
fn task_grant_link_source() -> Value {
    let mut project = link_source();
    let reader = &mut project["accessProfiles"]["task-reviewer"]["permissions"]["records"][0];
    reader["operations"] = json!(["get", "list", "revisions"]);
    reader["revisionAccess"] = json!(true);
    project
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_history_never_names_the_proposal_to_a_task_grant_caller() {
    let status = Arc::new(Status {
        active: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    let checker = status.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(task_grant_link_source()),
        clerk(),
        move |service| service.with_task_status(checker),
    )
    .await;
    let (_, target, id) = linked_history(&fixture).await;
    assert_link(&fixture.http, &target, "clerk", &id).await;
    let idp = MockIdp::start().await;
    let auth = authenticator(&fixture.registry, &idp).await;
    let agent = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(token(
                9,
                json!([
                    {"collection":format!("proposal:{id}"),"operations":["get"]},
                    {"collection":"targets","operations":["get","list","revisions"]}
                ]),
            )))
            .await
            .unwrap(),
        )
        .await;
    let (code, proposal, _) = send(
        &agent,
        Method::GET,
        &format!("/v1/proposals/{id}?accessProfile=task-reviewer"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(
        code,
        StatusCode::OK,
        "the task grant reads the Proposal itself: {proposal}"
    );
    let list = history(&agent, "targets", &target, "task-reviewer").await;
    assert_eq!(list["items"].as_array().unwrap().len(), 2, "{list}");
    assert_no_link(&agent, &target, "task-reviewer").await;
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_history_never_names_the_proposal_to_a_standing_agent() {
    let fixture = client_http::ClientFixture::start(compile(link_source()), clerk()).await;
    let (_, target, id) = linked_history(&fixture).await;
    assert_link(&fixture.http, &target, "clerk", &id).await;
    // The Proposal's own author acting as an agent without a task grant is a
    // standing agent. Its profile still reads the history and owns the
    // Proposal, so only the standing-agent ceiling keeps the link from it.
    let agent = fixture
        .client_for(
            VerifiedRequestClaims::authenticated_with_actor_kind(
                "registry_principal",
                "author",
                BTreeSet::from(["proposal:manage".into()]),
                Some("registry-administration".into()),
                BTreeMap::from([(
                    "jurisdiction".into(),
                    VerifiedClaimValue::direct_string("zone-a").unwrap(),
                )]),
                registry_platform_oidc::ActorKind::Agent,
            )
            .unwrap(),
        )
        .await;
    let (code, proposal, _) = send(
        &agent,
        Method::GET,
        &format!("/v1/proposals/{id}?accessProfile=clerk"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(
        code,
        StatusCode::FORBIDDEN,
        "a standing agent cannot read the Proposal itself: {proposal}"
    );
    let list = history(&agent, "targets", &target, "clerk").await;
    assert_eq!(list["items"].as_array().unwrap().len(), 2, "{list}");
    assert_no_link(&agent, &target, "clerk").await;
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_history_reads_the_link_while_another_session_locks_the_proposal_row() {
    let fixture = client_http::ClientFixture::start(compile(link_source()), clerk()).await;
    let (_, target, id) = linked_history(&fixture).await;
    let (holder, holder_task) = fixture.database.connect_admin().await;
    holder.batch_execute("BEGIN").await.unwrap();
    holder
        .query_one(
            "SELECT proposal_id FROM registry_internal.registry_proposal_state
              WHERE proposal_id=$1 FOR UPDATE",
            &[&uuid::Uuid::parse_str(&id).unwrap()],
        )
        .await
        .unwrap();
    assert_link(&fixture.http, &target, "clerk", &id).await;
    holder.batch_execute("ROLLBACK").await.unwrap();
    drop(holder);
    holder_task.await.unwrap();
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_history_is_unavailable_when_the_proposal_link_check_fails() {
    let fixture = client_http::ClientFixture::start(compile(link_source()), clerk()).await;
    let (_, target, id) = linked_history(&fixture).await;
    let (holder, holder_task) = fixture.database.connect_admin().await;
    holder
        .batch_execute(
            "BEGIN; LOCK TABLE registry_internal.registry_proposal_state IN ACCESS EXCLUSIVE MODE",
        )
        .await
        .unwrap();
    for path in linked_paths(&target, "clerk") {
        let (code, value, _) =
            send(&fixture.http, Method::GET, &path, Value::Null, None, None).await;
        assert_eq!(
            code,
            StatusCode::SERVICE_UNAVAILABLE,
            "{path}: a failed link check fails the read instead of hiding the link: {value}"
        );
        assert!(!value.to_string().contains("After"), "{path}: {value}");
    }
    // A caller with no Proposal link access never reaches the locked table.
    assert_no_link(&fixture.http, &target, "history-only").await;
    holder.batch_execute("ROLLBACK").await.unwrap();
    drop(holder);
    holder_task.await.unwrap();
    assert_link(&fixture.http, &target, "clerk", &id).await;
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_discovery_declares_the_proposal_link_only_to_a_caller_who_can_receive_it() {
    let fixture = client_http::ClientFixture::start(compile(link_source()), clerk()).await;
    let revision_operations = |profile: &'static str| {
        let http = &fixture.http;
        async move {
            let (code, document, _) = send(
                http,
                Method::GET,
                &format!("/openapi.json?accessProfile={profile}"),
                Value::Null,
                None,
                None,
            )
            .await;
            assert_eq!(code, StatusCode::OK, "{profile}: {document}");
            let operations = document["paths"]
                .as_object()
                .unwrap()
                .iter()
                .filter(|(path, _)| path.starts_with("/v1/records/targets/"))
                .filter(|(path, _)| path.contains("/revisions"))
                .map(|(path, item)| (path.clone(), item["get"].to_string()))
                .collect::<Vec<_>>();
            assert_eq!(operations.len(), 2, "{profile}: {document}");
            operations
        }
    };
    for (path, operation) in revision_operations("clerk").await {
        assert!(
            operation.contains("\"proposal\":"),
            "{path}: a caller who receives the link sees it declared: {operation}"
        );
    }
    for (path, operation) in revision_operations("history-only").await {
        assert!(
            !operation.contains("\"proposal\":"),
            "{path}: a caller without Proposal link access never sees it declared: {operation}"
        );
    }
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_history_has_no_proposal_on_immediate_action_revisions() {
    let fixture = client_http::ClientFixture::start(compile(link_source()), clerk()).await;
    let (organization, _, _) = linked_history(&fixture).await;
    let list = history(&fixture.http, "organizations", &organization, "clerk").await;
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{list}");
    assert_eq!(items[0]["domainData"]["name"], "Renamed", "{list}");
    assert!(!list.to_string().contains("\"proposal\":"), "{list}");
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_history_keeps_the_proposal_after_operator_erasure() {
    let fixture = client_http::ClientFixture::start(compile(link_source()), clerk()).await;
    let (_, target, id) = linked_history(&fixture).await;
    use registry_breg::postgres::{ExpectedManagedCatalog, RegistryLockKey};
    registry_breg::proposal_retention::ProposalRetentionOperatorService::new_for_test(
        (*fixture.registry).clone(),
        fixture.identity.clone(),
        ExpectedManagedCatalog::compiled(&fixture.registry),
        RegistryLockKey::derive(fixture.registry.registry_id()).unwrap(),
        fixture.database.migration_config.clone(),
        fixture.database.migration_role.clone(),
        fixture.database.runtime_role.clone(),
        fixture.database.activation_audit(),
    )
    .with_attachment_storage_for_test(
        registry_breg::attachment_storage::AttachmentStorage::Database,
    )
    .erase(
        registry_breg::proposal_retention::ProposalDetailErasureScope {
            action_id: "correct-name",
            proposal_id: uuid::Uuid::parse_str(&id).unwrap(),
            submission_version: 1,
        },
    )
    .await
    .unwrap();
    let list = history(&fixture.http, "targets", &target, "clerk").await;
    assert_eq!(
        list["items"][0]["proposal"],
        proposal_member(&id),
        "the identifier and link survive erasure of the Proposal detail: {list}"
    );
    let (code, proposal, _) = send(
        &fixture.http,
        Method::GET,
        &format!("/v1/proposals/{id}?accessProfile=clerk"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{proposal}");
    assert_eq!(proposal["state"], "applied", "{proposal}");
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposal_admission_failure_is_byte_identical_for_existing_and_unknown_ids() {
    use axum::body::{to_bytes, Body};
    use axum::http::{Method as AxumMethod, Request as AxumRequest, StatusCode as AxumStatus};
    use tower::ServiceExt as _;

    let fixture = client_http::ClientFixture::start(registry(false), clerk()).await;
    let (_, target) = seed(&fixture).await;
    let (status, proposal, _) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input": {"target": target, "value": "Beta"}}),
        Some("proposal-1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposal}");
    let existing_id = proposal["id"].as_str().unwrap().to_owned();
    let unknown_id = "00000000-0000-4000-8000-00000000dead";

    let app = registry_breg::api::router(fixture.service());
    let unpermitted = VerifiedRequestClaims::authenticated(
        "registry_principal",
        "other-caller",
        BTreeSet::from(["unrelated:scope".to_owned()]),
        Some("registry-administration".to_owned()),
        BTreeMap::from([(
            "jurisdiction".to_owned(),
            VerifiedClaimValue::direct_string("zone-a").unwrap(),
        )]),
    )
    .unwrap();

    for (method, path_existing, path_unknown, body_bytes) in [
        (
            AxumMethod::GET,
            format!("/v1/proposals/{existing_id}"),
            format!("/v1/proposals/{unknown_id}"),
            Vec::new(),
        ),
        (
            AxumMethod::POST,
            format!("/v1/proposals/{existing_id}/submit"),
            format!("/v1/proposals/{unknown_id}/submit"),
            b"{}".to_vec(),
        ),
    ] {
        let mut req_existing = AxumRequest::builder()
            .method(method.clone())
            .uri(&path_existing)
            .header("content-type", "application/json")
            .header("idempotency-key", "prop-admit-existing")
            .body(Body::from(body_bytes.clone()))
            .unwrap();
        req_existing.extensions_mut().insert(unpermitted.clone());
        let resp_existing = app.clone().oneshot(req_existing).await.unwrap();
        assert_eq!(resp_existing.status(), AxumStatus::FORBIDDEN);
        let bytes_existing = to_bytes(resp_existing.into_body(), 64 * 1024)
            .await
            .unwrap();

        let mut req_unknown = AxumRequest::builder()
            .method(method)
            .uri(&path_unknown)
            .header("content-type", "application/json")
            .header("idempotency-key", "prop-admit-unknown")
            .body(Body::from(body_bytes))
            .unwrap();
        req_unknown.extensions_mut().insert(unpermitted.clone());
        let resp_unknown = app.clone().oneshot(req_unknown).await.unwrap();
        assert_eq!(resp_unknown.status(), AxumStatus::FORBIDDEN);
        let bytes_unknown = to_bytes(resp_unknown.into_body(), 64 * 1024).await.unwrap();

        let mut existing_problem: Value = serde_json::from_slice(&bytes_existing).unwrap();
        let mut unknown_problem: Value = serde_json::from_slice(&bytes_unknown).unwrap();
        assert!(existing_problem["traceId"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        assert!(unknown_problem["traceId"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        existing_problem.as_object_mut().unwrap().remove("traceId");
        unknown_problem.as_object_mut().unwrap().remove("traceId");
        assert_eq!(
            serde_json::to_vec(&existing_problem).unwrap(),
            serde_json::to_vec(&unknown_problem).unwrap(),
            "Proposal admission refusal must not distinguish existing ({path_existing}) and unknown ({path_unknown}) ids"
        );
        assert_eq!(existing_problem["code"], "profile.not-authorized");
    }

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposal_target_refusals_are_identical_across_routes_and_postures() {
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};

    let mut source = source(false);
    let targets =
        source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["targets"].clone();
    source["reviewAuthorities"] =
        json!({"casework":{"protocol":"id.registrystack.org/protocols/review/v1"}});
    let proposal = &mut source["actions"]["correct-name"]["execution"]["proposal"];
    proposal["review"] = json!({"type":"required","authority":"casework","source":"proposal-test",
        "policy":{"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))}});
    proposal["attachments"] = json!([
        {"id":"support","required":false,"maximumBytes":4096,"contentTypes":["text/plain"],"classification":"restricted"}
    ]);
    proposal["additions"] = json!({"id":"other","maximumBytes":32,"maximumCount":2,
        "contentTypes":["text/plain"],"classification":"restricted"});
    source["actions"]["alternate-name"] = source["actions"]["correct-name"].clone();
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["operations"] = json!([
        "get",
        "get-review-context",
        "get-review-status",
        "edit",
        "submit",
        "revise",
        "rebase",
        "cancel",
        "apply",
        "retry",
        "answer",
        "add"
    ]);
    grant["readableAttachments"] = json!(["support", "other"]);
    grant["writableAttachments"] = json!(["support", "other"]);
    grant["readableContextFields"] = json!(["currentName", "proposedName"]);
    let mut alternate = source["accessProfiles"]["clerk"].clone();
    alternate["default"] = json!(false);
    alternate["requiredScopes"] = json!(["proposal:alternate"]);
    alternate["permissions"]
        .as_object_mut()
        .unwrap()
        .remove("records");
    alternate["permissions"]["actions"][0]["action"] = json!("alternate-name");
    alternate["permissions"]["proposals"][0] = json!({
        "action":"alternate-name", "operations":["get"], "party":"owner", "targets":targets,
    });
    source["accessProfiles"]["alternate"] = alternate.clone();
    alternate["permissions"]
        .as_object_mut()
        .unwrap()
        .remove("actions");
    source["accessProfiles"]["alternate-reader"] = alternate;
    source["accessProfiles"]["task-context"] = json!({
        "principalClaim":"registry_principal", "actorKind":"service", "requesterClients":["agent-client"],
        "requiredScopes":["proposal:task-context"], "requiredPurposes":["registry-administration"],
        "permissions":{"proposals":[{"action":"correct-name","operations":["get-task-grant-context"],
            "readableContextFields":["proposedName"], "targets":targets}]}
    });
    let fixture =
        client_http::ClientFixture::start_with_mutations(compile(source), clerk(), |service| {
            service.with_review_result_source(review_binding())
        })
        .await;
    let (_, target) = seed(&fixture).await;
    let make_claims = |subject: &str, scopes: &[&str]| {
        VerifiedRequestClaims::authenticated_with_actor_kind(
            "registry_principal",
            subject,
            scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            Some("registry-administration".to_owned()),
            BTreeMap::from([(
                "jurisdiction".to_owned(),
                VerifiedClaimValue::direct_string("zone-a").unwrap(),
            )]),
            registry_platform_oidc::ActorKind::Human,
        )
        .unwrap()
    };
    let owner = fixture
        .client_for(make_claims(
            "author",
            &["proposal:manage", "proposal:alternate"],
        ))
        .await;
    let stranger = fixture
        .client_for(make_claims("another-author", &["proposal:manage"]))
        .await;
    let mut drafts = Vec::new();
    for (client, action, profile, key) in [
        (&owner, "correct-name", "clerk", "owner-start"),
        (&owner, "alternate-name", "alternate", "alternate-start"),
        (&stranger, "correct-name", "clerk", "stranger-start"),
    ] {
        let (code, draft, etag) = send(
            client,
            Method::POST,
            &format!("/v1/actions/{action}/proposals?accessProfile={profile}"),
            json!({"input":{"target":target,"value":"Proposed"}}),
            Some(key),
            None,
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{draft}");
        drafts.push((draft["id"].as_str().unwrap().to_owned(), etag.unwrap()));
    }
    let (visible, etag) = &drafts[0];
    let different_action = &drafts[1].0;
    let different_owner = &drafts[2].0;
    let missing = uuid::Uuid::new_v4().to_string();
    let (code, body, _) = send(
        &owner,
        Method::POST,
        &format!("/v1/proposals/{visible}/submit?accessProfile=clerk"),
        json!({}),
        Some("visible-submit"),
        Some(etag),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{body}");

    let idp = MockIdp::start().await;
    let auth = authenticator(&fixture.registry, &idp).await;
    let task_service = auth.authenticate(&idp.mint_token(json!({
        "aud":"urn:example:breg", "sub":"review-service", "azp":"agent-client",
        "registry_principal":"review-service", "registry_actor_kind":"service",
        "registry_purpose":"registry-administration", "scope":"proposal:task-context", "jurisdiction":"zone-a"
    }))).await.unwrap();
    let ask = uuid::Uuid::new_v4();
    let file = uuid::Uuid::new_v4();
    let routes = [
        (Method::GET, "".to_owned(), ""),
        (Method::GET, "/submissions/1".to_owned(), ""),
        (Method::GET, "/review-context".to_owned(), ""),
        (Method::GET, "/review-status".to_owned(), ""),
        (Method::POST, format!("/asks/{ask}/answer"), ""),
        (
            Method::GET,
            "/attachments/support".to_owned(),
            "&submissionVersion=1",
        ),
        (Method::PATCH, "/attachments/support".to_owned(), ""),
        (Method::DELETE, "/attachments/support".to_owned(), ""),
        (
            Method::GET,
            format!("/additions/{file}"),
            "&submissionVersion=1",
        ),
        (Method::POST, "/additions/other".to_owned(), ""),
    ]
    .into_iter()
    .chain(
        [
            "edit", "submit", "revise", "rebase", "cancel", "apply", "retry",
        ]
        .into_iter()
        .map(|op| (Method::POST, format!("/{op}"), "")),
    );
    let http = registry_platform_httputil::reqwest_client();
    for posture in [Posture::Production, Posture::Development] {
        let service = Arc::new((*fixture.service()).clone().with_declared_posture_for_test(
            DeclaredPosture {
                posture,
                source: PostureSource::Flag,
            },
        ));
        let router = registry_breg::api::router(service);
        let human = client_http::ClientHttp::start(
            router.clone(),
            make_claims("author", &["proposal:manage", "proposal:alternate"]),
        )
        .await;
        let service = client_http::ClientHttp::start(router, task_service.clone()).await;
        for (method, suffix, query) in routes.clone() {
            let mut bodies = Vec::new();
            for id in [&missing, different_action, different_owner] {
                let response = http
                    .request(
                        method.clone(),
                        format!(
                            "{}/v1/proposals/{id}{suffix}?accessProfile=clerk{query}",
                            human.base_url
                        ),
                    )
                    .header(
                        "traceparent",
                        "00-11111111111111111111111111111111-2222222222222222-01",
                    )
                    .send()
                    .await
                    .unwrap();
                bodies.push((response.status(), response.bytes().await.unwrap()));
            }
            for (status, body) in &bodies {
                assert_eq!(
                    (*status, body),
                    (StatusCode::NOT_FOUND, &bodies[0].1),
                    "{posture:?} {method} {suffix}"
                );
                assert_eq!(
                    serde_json::from_slice::<Value>(body).unwrap()["code"],
                    "resource.not-found"
                );
            }
        }
        for (client, method, suffix) in [
            (&human, Method::GET, ""), // No selection: the alternate Action has two admitting profiles.
            (
                &service,
                Method::POST,
                "/task-grant-context?accessProfile=task-context",
            ),
        ] {
            let mut bodies = Vec::new();
            for id in [&missing, different_action] {
                let response = http
                    .request(
                        method.clone(),
                        format!("{}/v1/proposals/{id}{suffix}", client.base_url),
                    )
                    .header(
                        "traceparent",
                        "00-11111111111111111111111111111111-2222222222222222-01",
                    )
                    .send()
                    .await
                    .unwrap();
                bodies.push((response.status(), response.bytes().await.unwrap()));
            }
            assert_eq!(bodies[0].0, StatusCode::NOT_FOUND, "{posture:?} {suffix}");
            assert_eq!(bodies[0], bodies[1], "{posture:?} {suffix}");
        }
        for selection in ["", "&accessProfile=clerk"] {
            let batch = format!("/v1/proposals/review-context?ids={visible},{different_action},{missing}{selection}");
            let (code, body, _) = send(&human, Method::GET, &batch, Value::Null, None, None).await;
            assert_eq!(code, StatusCode::OK, "{posture:?} {batch}: {body}");
            let items = body["items"].as_array().unwrap();
            assert_eq!(items.len(), 3);
            assert_eq!(items[0]["id"], visible.as_str());
            assert_eq!(items[0]["status"], "visible");
            assert_eq!(
                items[0]["context"]["context"]["fields"]["proposedName"],
                "Proposed"
            );
            for (item, id) in items[1..].iter().zip([different_action, &missing]) {
                assert_eq!(*item, json!({"id":id,"status":"concealed"}));
            }
        }
    }
    drop((owner, stranger));
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_identity_only_token_reaches_only_its_own_rows_when_anyone_can_sign_up() {
    use axum::body::{to_bytes, Body};
    use axum::http::{Method as AxumMethod, Request as AxumRequest, StatusCode as AxumStatus};
    use registry_breg::auth::AuthenticatorIssuer;
    use registry_platform_oidc::{ActorKind, DeclaredKinds};
    use tower::ServiceExt as _;

    let project = json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "self-service-notes",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://notes.example.test"
        },
        "datasets": {"notes": {}},
        "recordTypes": {
            "note": {
                "primaryDataset": "notes",
                "route": "notes",
                "mutationMode": "mutable",
                "fields": [
                    {"id": "owner", "type": "string", "required": true, "maximumLength": 64, "classification": "internal"},
                    {"id": "body", "type": "string", "required": true, "maximumLength": 128, "classification": "internal"}
                ]
            }
        },
        "accessProfiles": {
            "self-service": {
                "default": true,
                "principalClaim": "sub",
                "actorKind": "human",
                "requiredScopes": "unrestricted",
                "permissions": {
                    "records": [{
                        "recordType": "note",
                        "operations": ["create", "get", "list", "patch"],
                        "readableFields": ["owner", "body"],
                        "writableFields": ["owner", "body"],
                        "rowBoundaries": [{"field": "owner", "operator": "equals", "claim": "sub"}]
                    }]
                }
            }
        }
    });

    let compiled = compile(project);
    let placeholder_claims = VerifiedRequestClaims::authenticated(
        "sub",
        "bootstrap",
        BTreeSet::new(),
        None,
        BTreeMap::new(),
    )
    .unwrap();
    let fixture = client_http::ClientFixture::start(compiled, placeholder_claims).await;

    let idp = MockIdp::start().await;
    let verifier = oidc_verifier_config(idp.issuer(), vec!["urn:example:breg".into()]);
    assert!(
        verifier.allowed_clients.is_empty(),
        "allowedClients is unrestricted"
    );
    let key_source = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        idp.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let auth = Arc::new(
        RegistryAuthenticator::with_issuers(
            &fixture.registry,
            vec![
                AuthenticatorIssuer::new("citizen-idp", verifier, key_source)
                    .with_declared_kinds(DeclaredKinds::Issuer(ActorKind::Human)),
            ],
            AuthorityClaimConfig::new("sub", None),
        )
        .unwrap(),
    );
    let app = registry_breg::api::authenticated_router(fixture.service(), auth);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mint = |sub: &str, client: &str| {
        idp.mint_token(json!({
            "iss": idp.issuer(),
            "aud": "urn:example:breg",
            "sub": sub,
            "client_id": client,
            "iat": now.saturating_sub(5),
            "exp": now + 600
        }))
    };
    let alice_token = mint("alice", "mobile-client-1");
    let bob_token = mint("bob", "web-client-2");

    let send_bearer = |method: AxumMethod,
                       uri: &str,
                       token: &str,
                       key: Option<&str>,
                       etag: Option<&str>,
                       content_type: Option<&str>,
                       body: Option<Value>| {
        let mut builder = AxumRequest::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"));
        if let Some(key) = key {
            builder = builder.header("idempotency-key", key);
        }
        if let Some(etag) = etag {
            builder = builder.header("if-match", etag);
        }
        let body = match body {
            Some(payload) => {
                builder =
                    builder.header("content-type", content_type.unwrap_or("application/json"));
                Body::from(serde_json::to_vec(&payload).unwrap())
            }
            None => Body::empty(),
        };
        builder.body(body).unwrap()
    };

    // Alice and Bob each create one note inside their own subject boundary.
    let resp = app
        .clone()
        .oneshot(send_bearer(
            AxumMethod::POST,
            "/v1/records/notes",
            &alice_token,
            Some("alice-create-1"),
            None,
            None,
            Some(json!({"data": {"owner": "alice", "body": "alice-note"}})),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), AxumStatus::CREATED);
    let alice_etag = resp
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let alice_note: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    let alice_id = alice_note["data"]["recordId"].as_str().unwrap().to_owned();

    let resp = app
        .clone()
        .oneshot(send_bearer(
            AxumMethod::POST,
            "/v1/records/notes",
            &bob_token,
            Some("bob-create-1"),
            None,
            None,
            Some(json!({"data": {"owner": "bob", "body": "bob-note"}})),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), AxumStatus::CREATED);
    let bob_note: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    let bob_id = bob_note["data"]["recordId"].as_str().unwrap().to_owned();

    // List returns only Alice's row.
    let resp = app
        .clone()
        .oneshot(send_bearer(
            AxumMethod::GET,
            "/v1/records/notes",
            &alice_token,
            None,
            None,
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), AxumStatus::OK);
    let list: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{list}");
    assert_eq!(items[0]["recordId"], alice_id, "{list}");

    // Bob's record id is concealed as 404.
    let resp = app
        .clone()
        .oneshot(send_bearer(
            AxumMethod::GET,
            &format!("/v1/records/notes/{bob_id}"),
            &alice_token,
            None,
            None,
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), AxumStatus::NOT_FOUND);
    let problem: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(problem["code"], "resource.not-found");

    // Creating a row outside Alice's subject boundary is refused 403 write.outside-boundary.
    let resp = app
        .clone()
        .oneshot(send_bearer(
            AxumMethod::POST,
            "/v1/records/notes",
            &alice_token,
            Some("alice-create-bob"),
            None,
            None,
            Some(json!({"data": {"owner": "bob", "body": "forged"}})),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), AxumStatus::FORBIDDEN);
    let problem: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(problem["code"], "write.outside-boundary");

    // Patching Alice's own row to move it outside her boundary is refused 403 write.outside-boundary.
    let resp = app
        .clone()
        .oneshot(send_bearer(
            AxumMethod::PATCH,
            &format!("/v1/records/notes/{alice_id}"),
            &alice_token,
            Some("alice-patch-bob"),
            Some(&alice_etag),
            Some("application/json-patch+json"),
            Some(json!([{"op": "replace", "path": "/data/owner", "value": "bob"}])),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), AxumStatus::FORBIDDEN);
    let problem: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(problem["code"], "write.outside-boundary");

    fixture.finish().await;
}

/// Send with an optional `Registry-Acting-For` header.
async fn send_for(
    http: &client_http::ClientHttp,
    method: Method,
    path: &str,
    body: Value,
    key: Option<&str>,
    etag: Option<&str>,
    party: Option<&str>,
) -> (StatusCode, Value, Option<String>) {
    let mut request = registry_platform_httputil::reqwest_client()
        .request(method, format!("{}{path}", http.base_url))
        .header("content-type", "application/json");
    if let Some(key) = key {
        request = request.header("idempotency-key", key);
    }
    if let Some(etag) = etag {
        request = request.header("if-match", etag);
    }
    if let Some(party) = party {
        request = request.header("registry-acting-for", party);
    }
    if !body.is_null() {
        request = request.json(&body);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    let etag = response
        .headers()
        .get("etag")
        .map(|value| value.to_str().unwrap().to_owned());
    let value = response.json::<Value>().await.unwrap_or(Value::Null);
    (status, value, etag)
}

#[tokio::test]
async fn party_recorded_proposal_serves_asks_forms_and_additions_to_the_named_party_only() {
    let mut project = source(true);
    remove_profile(&mut project, "task-reviewer");
    project["reviewAuthorities"] =
        json!({"casework":{"protocol":"id.registrystack.org/protocols/review/v1"}});
    let action = &mut project["actions"]["correct-name"];
    action.as_object_mut().unwrap().remove("commitGuards");
    action["inputs"][0] = json!({"id":"organization","type":"reference","target":"organization",
        "required":true,"classification":"internal"});
    action["plan"]["effects"] = json!([{
        "id":"record","target":{"recordType":"target"},"operation":"create",
        "set":{"name":{"fromInput":"value"},"jurisdiction":{"value":"zone-a"},
            "organization":{"fromInput":"organization"}}
    }]);
    let proposal = &mut action["execution"]["proposal"];
    proposal["review"] = json!({"type":"required","authority":"casework","source":"proposal-security",
        "policy":{"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))}});
    proposal["reviewContext"]["fields"] = json!({"proposedName":{"type":"input","input":"value"}});
    proposal["additions"] = json!({"id":"other","maximumBytes":64,"maximumCount":3,
        "contentTypes":["text/plain"],"classification":"restricted"});
    proposal["additionalForms"] = json!({"household-details":{"maximumCount":1,
        "inputs":[{"id":"household-size","type":"int64","required":true,"classification":"restricted"}]}});
    let targets = json!([
        {"recordType":"target","rowBoundaries":[{"field":"organization","membership":"membership"}]},
        {"recordType":"organization","rowBoundaries":[{"field":"id","membership":"membership"}]}
    ]);
    let permissions = &mut project["accessProfiles"]["clerk"]["permissions"];
    permissions["actions"][0]["targets"] = targets.clone();
    permissions["proposals"][0] = json!({
        "action":"correct-name","party":"owner","targets":targets,
        "operations":["get","list","edit","submit","answer","add"],
        "readableInputs":["organization","value"],
        "readableAttachments":["other"],"writableAttachments":["other"],
        "readableForms":["household-details"],"writableForms":["household-details"]
    });
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(project),
        human_clerk(),
        |service| service.with_review_result_source(review_binding()),
    )
    .await;
    let party_a = create(
        &fixture.http,
        "organizations",
        json!({"name":"Unit A"}),
        "party-a",
    )
    .await;
    let party_b = create(
        &fixture.http,
        "organizations",
        json!({"name":"Unit B"}),
        "party-b",
    )
    .await;
    for (party, key) in [(&party_a, "party-a-member"), (&party_b, "party-b-member")] {
        create(
            &fixture.http,
            "memberships",
            json!({"organization":party,"principal":"author","active":true}),
            key,
        )
        .await;
    }
    let (status, draft, etag) = send_for(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"organization":party_a,"value":"Proposed"}}),
        Some("party-start"),
        None,
        Some(&party_a),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{draft}");
    assert_eq!(draft["actingFor"], party_a.as_str());
    let id = uuid::Uuid::parse_str(draft["id"].as_str().unwrap()).unwrap();
    let base = format!("/v1/proposals/{id}");
    let (status, submitted, _) = send_for(
        &fixture.http,
        Method::POST,
        &format!("{base}/submit?accessProfile=clerk"),
        json!({}),
        Some("party-submit"),
        etag.as_deref(),
        Some(&party_a),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{submitted}");
    // Install the synthetic review acceptance and a mirrored ask, as the
    // attachment test above does.
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT create_request,expected_policy,expected_submission_digest
         FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap();
    let create_request: registry_review_client::ReviewCreateRequest =
        serde_json::from_value(row.get(0)).unwrap();
    let accepted = registry_review_client::ReviewRequestAccepted {
        request_id: uuid::Uuid::new_v4(),
        subject: create_request.subject,
        policy: serde_json::from_value(row.get(1)).unwrap(),
        submission_digest: registry_review_client::SubmissionDigest::parse(
            row.get::<_, String>(2).as_str(),
        )
        .unwrap(),
    };
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
         SET state='accepted',accepted_binding=$1 WHERE proposal_id=$2",
            &[&serde_json::to_value(&accepted).unwrap(), &id],
        )
        .await
        .unwrap();
    let as_of = chrono::Utc::now();
    let ask = uuid::Uuid::new_v4();
    fixture.database.admin.execute(
        "INSERT INTO registry_internal.registry_proposal_review_asks
         (authority,review_request_id,ask_id,action_id,proposal_id,submission_version,text,wants,asked_at,asked_at_wire,state)
         VALUES ('casework',$1,$2,'correct-name',$3,1,'Synthetic question',$4,$5,$6,'open')",
        &[&accepted.request_id,&ask,&id,&json!([{"kind":"answer"}]),&as_of,&as_of.to_rfc3339()]
    ).await.unwrap();

    let get = |party: Option<String>| {
        let http = &fixture.http;
        let path = format!("{base}?accessProfile=clerk");
        async move {
            send_for(
                http,
                Method::GET,
                &path,
                Value::Null,
                None,
                None,
                party.as_deref(),
            )
            .await
        }
    };
    // Without the header, or for another party, the Proposal stays concealed.
    for party in [None, Some(party_b.clone())] {
        let (status, hidden, etag) = get(party).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{hidden}");
        assert_eq!(hidden["code"], "resource.not-found");
        assert!(etag.is_none());
    }
    // With the recorded party, the ask, the additional form and the addition
    // slot appear with their write links.
    let (status, value, _) = get(Some(party_a.clone())).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let answer = &value["asks"][0]["links"]["answer"];
    assert!(answer.is_object(), "{value}");
    assert!(
        value["additionalForms"]["household-details"]["links"]["add"].is_object(),
        "{value}"
    );
    assert!(
        value["additions"]["other"]["links"]["add"].is_object(),
        "{value}"
    );

    let answer_path = format!("{base}/asks/{ask}/answer?accessProfile=clerk");
    let answer_etag = answer["ifMatch"].as_str().unwrap().to_owned();
    for (party, key) in [(None, "answer-none"), (Some(party_b.as_str()), "answer-b")] {
        let (status, refused, _) = send_for(
            &fixture.http,
            Method::POST,
            &answer_path,
            json!({"text":"Synthetic answer"}),
            Some(key),
            Some(&answer_etag),
            party,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");
        assert_eq!(refused["code"], "resource.not-found");
    }
    let (status, answered, _) = send_for(
        &fixture.http,
        Method::POST,
        &answer_path,
        json!({"text":"Synthetic answer"}),
        Some("answer-a"),
        Some(&answer_etag),
        Some(&party_a),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answered}");

    let (status, value, _) = get(Some(party_a.clone())).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let form_etag = value["additionalForms"]["household-details"]["links"]["add"]["ifMatch"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, added, _) = send_for(
        &fixture.http,
        Method::POST,
        &format!("{base}/additional-forms/household-details?accessProfile=clerk"),
        json!({"input":{"householdSize":4}}),
        Some("form-a"),
        Some(&form_etag),
        Some(&party_a),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");

    let (status, value, _) = get(Some(party_a.clone())).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let addition_etag = value["additions"]["other"]["links"]["add"]["ifMatch"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = registry_platform_httputil::reqwest_client()
        .post(format!(
            "{}{base}/additions/other?accessProfile=clerk",
            fixture.http.base_url
        ))
        .header("if-match", &addition_etag)
        .header("idempotency-key", "addition-a")
        .header("registry-acting-for", &party_a)
        .header("content-type", "text/plain")
        .body("Synthetic document")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: Value = response.json().await.unwrap();
    assert_eq!(
        value["additions"]["other"]["items"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "{value}"
    );
}

/// `target` keeps a subject access log keyed on its name. The review
/// context releases the current name and the frozen change set, and maps the
/// `support` file. `reviewer` reads it with a Record Get grant on the target;
/// `subject` reads the target's access log. A profile that requires an access
/// reason cannot hold a Proposal grant, so no Proposal read records one.
fn access_log_review_source() -> Value {
    let mut source = source(false);
    source["recordTypes"]["target"]["accessLog"] = json!({"subjectField":"name"});
    let proposal = &mut source["actions"]["correct-name"]["execution"]["proposal"];
    proposal["attachments"] = json!([{"id":"support","required":false,"maximumBytes":4096,
        "contentTypes":["text/plain"],"classification":"restricted"}]);
    proposal["reviewContext"]["fields"]["changes"] =
        json!({"type":"changes","recordType":"target","fields":["name"]});
    proposal["reviewContext"]["fields"]["document"] = json!({"type":"document","slot":"support"});
    let fields = json!(["currentName", "proposedName", "changes", "document"]);
    let clerk = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    clerk["operations"] = json!(["get", "edit", "submit", "cancel", "get-review-context"]);
    clerk["readableContextFields"] = fields.clone();
    clerk["readableAttachments"] = json!(["support"]);
    clerk["writableAttachments"] = json!(["support"]);
    let unrestricted = json!([{"recordType":"target","rowBoundaries":"unrestricted"}]);
    let reader = json!({"recordType":"target","operations":["get"],"readableFields":["name"],
        "rowBoundaries":"unrestricted"});
    source["accessProfiles"]["reviewer"] = json!({"principalClaim":"registry_principal",
        "requiredScopes":["proposal:review"],"requiredPurposes":["registry-administration"],
        "permissions":{"records":[reader.clone()],
            "proposals":[{"action":"correct-name","operations":["get-review-context"],
                "readableContextFields":fields,"targets":unrestricted}]}});
    source["accessProfiles"]["subject"] = json!({"principalClaim":"registry_principal",
        "requiredScopes":["records:subject"],"requiredPurposes":["registry-administration"],
        "permissions":{"records":[reader]}});
    source
}

fn person(principal: &str, scope: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        principal,
        BTreeSet::from([scope.to_owned()]),
        Some("registry-administration".into()),
        BTreeMap::new(),
    )
    .unwrap()
}

/// A GET answering the status and the body as text.
async fn get_text(http: &client_http::ClientHttp, path: &str) -> (StatusCode, String) {
    let response = registry_platform_httputil::reqwest_client()
        .get(format!("{}{path}", http.base_url))
        .send()
        .await
        .unwrap();
    (response.status(), response.text().await.unwrap())
}

/// Requester, purpose, reason and operation of each subject access entry of
/// `target` a Proposal read wrote.
async fn proposal_entries(
    fixture: &client_http::ClientFixture,
    target: &str,
) -> Vec<(String, Option<String>, Option<String>, String)> {
    fixture
        .database
        .admin
        .query(
            "SELECT requester, purpose, access_reason, operation_id
               FROM registry_internal.registry_subject_access_log
              WHERE entity_id = 'target' AND record_id = $1::text::uuid
                AND operation_id LIKE 'proposals.%' ORDER BY accessed_at, event_id",
            &[&target],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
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

/// Start, attach `support` and submit a `correct-name` Proposal as the clerk.
async fn submitted_with_document(fixture: &client_http::ClientFixture, target: &str) -> String {
    let (code, draft, etag) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=clerk",
        json!({"input":{"target":target,"value":"Proposed"}}),
        Some("access-log-start"),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{draft}");
    let id = draft["id"].as_str().unwrap().to_owned();
    let upload = registry_platform_httputil::reqwest_client()
        .patch(format!(
            "{}/v1/proposals/{id}/attachments/support?accessProfile=clerk",
            fixture.http.base_url
        ))
        .header("if-match", etag.as_deref().unwrap())
        .header("idempotency-key", "access-log-upload")
        .header("content-type", "text/plain")
        .body("frozen-review-document")
        .send()
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::OK);
    let etag = upload.headers()["etag"].to_str().unwrap().to_owned();
    let (code, value, _) = send(
        &fixture.http,
        Method::POST,
        &format!("/v1/proposals/{id}/submit?accessProfile=clerk"),
        json!({}),
        Some("access-log-submit"),
        Some(&etag),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{value}");
    id
}

/// The review-context read is a read of each Record it releases: one subject
/// access entry per released Record, with the requester and purpose, shown on
/// the subject's access log. The context's document download writes
/// the same entry, and a failed entry refuses either read whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_context_reads_and_downloads_write_the_released_records_subject_entries() {
    let fixture =
        client_http::ClientFixture::start(compile(access_log_review_source()), clerk()).await;
    let (_, target) = seed(&fixture).await;
    let id = submitted_with_document(&fixture, &target).await;
    let reviewer = fixture
        .client_for(person("reviewer-person", "proposal:review"))
        .await;
    let context_path = format!("/v1/proposals/{id}/review-context?accessProfile=reviewer");

    // `currentName` and `changes` both read the target: one entry.
    let (code, body) = get_text(&reviewer, &context_path).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let context: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        context["context"]["fields"]["currentName"],
        "current-name-canary"
    );
    let entry = (
        "reviewer-person".to_owned(),
        Some("registry-administration".to_owned()),
        None,
        "proposals.correct-name.get-review-context".to_owned(),
    );
    assert_eq!(
        proposal_entries(&fixture, &target).await,
        vec![entry.clone()]
    );
    let subject = fixture
        .client_for(person("current-name-canary", "records:subject"))
        .await;
    let (code, body) = get_text(
        &subject,
        &format!("/v1/records/targets/{target}/access-log?accessProfile=subject"),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let page: Value = serde_json::from_str(&body).unwrap();
    let events = page["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "{page}");
    assert_eq!(
        events[0]["operationId"],
        "proposals.correct-name.get-review-context"
    );
    assert_eq!(events[0]["requester"], "reviewer-person");
    assert_eq!(events[0]["purpose"], "registry-administration");
    assert!(events[0]["accessReason"].is_null(), "{page}");

    // The mapped document runs the whole context disclosure first.
    let download = format!(
        "{}&accessProfile=reviewer",
        context["context"]["fields"]["document"]["download"]["path"]
            .as_str()
            .unwrap()
    );
    let (code, body) = get_text(&reviewer, &download).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body, "frozen-review-document");
    assert_eq!(
        proposal_entries(&fixture, &target).await,
        vec![entry.clone(), entry.clone()]
    );

    // A failed entry refuses the context and the document whole.
    set_access_log_insert(&fixture, false).await;
    for path in [&context_path, &download] {
        let (code, body) = get_text(&reviewer, path).await;
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
        assert!(!body.contains("current-name-canary"), "{path}");
        assert!(!body.contains("frozen-review-document"), "{path}");
    }
    set_access_log_insert(&fixture, true).await;
    assert_eq!(proposal_entries(&fixture, &target).await.len(), 2);
    fixture.finish().await;
}

/// The Casework task-context read releases Record values like the review
/// context: it writes the subject entry under the service's attribution, and
/// a failed entry refuses it whole, never a trimmed context.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn task_context_reads_write_subject_entries_and_are_refused_whole_without_them() {
    let mut project = access_log_review_source();
    project["reviewAuthorities"] =
        json!({"casework": {"protocol":"id.registrystack.org/protocols/review/v1"}});
    let policy =
        json!({"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))});
    project["actions"]["correct-name"]["execution"]["proposal"]["review"] = json!({
        "type":"required","authority":"casework","source":"proposal-security","policy":policy});
    project["accessProfiles"]["task-context"] = json!({"principalClaim":"registry_principal",
        "actorKind":"service","requesterClients":["agent-client"],"requiredScopes":["proposal:task-context"],
        "requiredPurposes":["registry-administration"],"permissions":{
            "records":[{"recordType":"target","operations":["get"],"readableFields":["name"],
                "rowBoundaries":"unrestricted"}],
            "proposals":[{"action":"correct-name","operations":["get-task-grant-context"],
                "readableContextFields":["currentName","proposedName"],
                "targets":[{"recordType":"target","rowBoundaries":"unrestricted"}]}]}});
    let fixture =
        client_http::ClientFixture::start_with_mutations(compile(project), clerk(), |service| {
            service.with_review_result_source(review_binding())
        })
        .await;
    let (_, target) = seed(&fixture).await;
    let id = submitted_with_document(&fixture, &target).await;
    let (code, context, _) = send(
        &fixture.http,
        Method::GET,
        &format!("/v1/proposals/{id}/review-context?accessProfile=clerk"),
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{context}");
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT create_request,expected_submission_digest
               FROM registry_internal.registry_proposal_review_submissions",
            &[],
        )
        .await
        .unwrap();
    let create: registry_review_client::ReviewCreateRequest =
        serde_json::from_value(row.get(0)).unwrap();
    let accepted = registry_review_client::ReviewRequestAccepted {
        request_id: uuid::Uuid::new_v4(),
        subject: create.subject,
        policy: serde_json::from_value(policy.clone()).unwrap(),
        submission_digest: registry_review_client::SubmissionDigest::parse(
            &row.get::<_, String>(1),
        )
        .unwrap(),
    };
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET state='accepted',accepted_binding=$1",
            &[&serde_json::to_value(&accepted).unwrap()],
        )
        .await
        .unwrap();
    let idp = MockIdp::start().await;
    let auth = authenticator(&fixture.registry, &idp).await;
    let task_claims = auth
        .authenticate(&idp.mint_token(json!({"aud":"urn:example:breg","sub":"task-service",
            "azp":"agent-client","registry_principal":"task-service","registry_actor_kind":"service",
            "registry_purpose":"registry-administration","scope":"proposal:task-context"})))
        .await
        .unwrap();
    let task_service = fixture.client_for(task_claims).await;
    let request = json!({
        "expected":{"actionId":"correct-name","subject":context["subject"],
            "contract":context["context"]["contract"]},
        "requestId":accepted.request_id,"taskId":uuid::Uuid::new_v4(),"taskRevision":1,
        "policy":policy,"purpose":"task-grant","fields":["currentName"]
    });
    let path = format!("/v1/proposals/{id}/task-grant-context?accessProfile=task-context");
    let before = proposal_entries(&fixture, &target).await.len();
    let (code, document, _) = send(
        &task_service,
        Method::POST,
        &path,
        request.clone(),
        None,
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{document}");
    assert_eq!(
        document["proposal"]["context"]["fields"]["currentName"],
        "current-name-canary"
    );
    let entries = proposal_entries(&fixture, &target).await;
    assert_eq!(entries.len(), before + 1);
    assert_eq!(
        entries.last().unwrap(),
        &(
            "agent-client".to_owned(),
            Some("registry-administration".to_owned()),
            None,
            "proposals.correct-name.get-task-grant-context".to_owned(),
        )
    );

    set_access_log_insert(&fixture, false).await;
    let refused = registry_platform_httputil::reqwest_client()
        .post(format!("{}{path}", task_service.base_url))
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = refused.text().await.unwrap();
    assert!(!body.contains("current-name-canary"), "{body}");
    assert!(!body.contains("\"fields\""), "{body}");
    set_access_log_insert(&fixture, true).await;
    assert_eq!(proposal_entries(&fixture, &target).await.len(), before + 1);
    fixture.finish().await;
}

/// `target` sends Patch and Tombstone to a Proposal. Three callers differ in
/// what they may start: the clerk starts `correct-name` and
/// `rename-organization`, the registrar starts `relocate`, and the writer
/// holds the write grants and starts nothing.
fn governed_write_source() -> Value {
    let boundary = json!([{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]);
    let mut source = source(false);
    let target = &mut source["recordTypes"]["target"];
    target["mutationPolicy"] = json!({"patch":"proposal-required","tombstone":"proposal-required"});
    target["tombstone"] = json!(true);
    target["batch"] = json!({"maximumItems":3,"maximumBytes":8192});

    let mut relocate = source["actions"]["correct-name"].clone();
    relocate["execution"]["proposal"]["reviewContext"]["id"] = json!("review-relocation");
    relocate["plan"]["effects"][0]["set"] = json!({"jurisdiction":{"fromInput":"value"}});
    let mut rename = source["actions"]["correct-name"].clone();
    rename["execution"]["proposal"]["reviewContext"]["id"] = json!("review-organization");
    rename["inputs"][0]["target"] = json!("organization");
    source["actions"]["relocate"] = relocate;
    source["actions"]["rename-organization"] = rename;

    let clerk = &mut source["accessProfiles"]["clerk"]["permissions"];
    clerk["records"][2]["operations"] = json!(["create", "get", "patch", "tombstone", "batch"]);
    clerk["actions"].as_array_mut().unwrap().push(json!({
        "action":"rename-organization","operations":["start"],
        "targets":[{"recordType":"organization","rowBoundaries":"unrestricted"}]}));
    source["accessProfiles"]["registrar"] = json!({
        "principalClaim":"registry_principal","requiredScopes":["proposal:relocate"],
        "requiredPurposes":["registry-administration"],"permissions":{
            "records":[{"recordType":"target","operations":["get"],"readableFields":["name"],
                "rowBoundaries":boundary}],
            "actions":[{"action":"relocate","operations":["start"],
                "targets":[{"recordType":"target","rowBoundaries":boundary}]}]}});
    source["accessProfiles"]["writer"] = json!({
        "principalClaim":"registry_principal","requiredScopes":["target:write"],
        "requiredPurposes":["registry-administration"],"permissions":{
            "records":[{"recordType":"target","operations":["get","patch","tombstone","batch"],
                "readableFields":["name"],"writableFields":["name"],"rowBoundaries":boundary}]}});
    source
}

fn governed_write_caller(scope: &str, jurisdiction: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        format!("caller-{scope}"),
        BTreeSet::from([scope.to_owned()]),
        Some("registry-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string(jurisdiction).unwrap(),
        )]),
    )
    .unwrap()
}

/// One direct write of each governed kind against `record`.
fn governed_writes(record: &str, etag: &str) -> [(&'static str, Method, String, Value); 3] {
    let patch = json!([{"op":"replace","path":"/data/name","value":"direct-write-canary"}]);
    [
        (
            "patch",
            Method::PATCH,
            format!("/v1/records/targets/{record}"),
            patch.clone(),
        ),
        (
            "tombstone",
            Method::DELETE,
            format!("/v1/records/targets/{record}"),
            Value::Null,
        ),
        (
            "batch patch",
            Method::POST,
            "/v1/records/targets:batch".to_owned(),
            json!({"items":[{"operation":"patch","recordId":record,"ifMatch":etag,"patch":patch}]}),
        ),
    ]
}

/// The status, the response headers and the body of one direct write, without
/// the members that identify the request itself.
async fn direct_write(
    http: &client_http::ClientHttp,
    (kind, method, path, body): (&str, Method, String, Value),
    etag: &str,
) -> (StatusCode, BTreeMap<String, String>, Value) {
    let mut request = registry_platform_httputil::reqwest_client()
        .request(method, format!("{}{path}", http.base_url))
        .header("idempotency-key", uuid::Uuid::new_v4().to_string());
    if kind != "batch patch" {
        request = request.header("if-match", etag);
    }
    request = match kind {
        "patch" => request
            .header("content-type", "application/json-patch+json")
            .body(body.to_string()),
        "batch patch" => request.json(&body),
        _ => request,
    };
    let response = request.send().await.unwrap();
    let status = response.status();
    let headers = response
        .headers()
        .iter()
        .filter(|(name, _)| !matches!(name.as_str(), "traceparent" | "date" | "x-request-id"))
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect();
    let mut body: Value = response.json().await.unwrap();
    body.as_object_mut().unwrap().remove("traceId").unwrap();
    (status, headers, body)
}

async fn started_actions(http: &client_http::ClientHttp, record_type: &str) -> Vec<String> {
    let (status, metadata, _) =
        send(http, Method::GET, "/v1/registry", Value::Null, None, None).await;
    assert_eq!(status, StatusCode::OK, "{metadata}");
    metadata["actions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|action| {
            action["referenceInputs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|input| input["targetRecordType"] == record_type)
        })
        .map(|action| action["id"].as_str().unwrap().to_owned())
        .collect()
}

async fn governed_write_counts(fixture: &client_http::ClientFixture) -> Vec<i64> {
    let table = &fixture.registry.entities()["target"].physical_table;
    let row = fixture
        .database
        .admin
        .query_one(
            &format!(
                "SELECT (SELECT count(*) FROM registry_data.\"{table}\"),
                        (SELECT count(*) FROM registry_internal.registry_revisions),
                        (SELECT count(*) FROM registry_internal.registry_outbox),
                        (SELECT count(*) FROM registry_internal.registry_idempotency),
                        (SELECT count(*) FROM registry_internal.registry_proposal_state)"
            ),
            &[],
        )
        .await
        .unwrap();
    (0..row.len()).map(|column| row.get(column)).collect()
}

async fn target_etag(http: &client_http::ClientHttp, target: &str) -> String {
    let path = format!("/v1/records/targets/{target}");
    let (status, body, etag) = send(http, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    etag.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_governed_direct_write_names_only_the_actions_its_caller_may_start() {
    let fixture =
        client_http::ClientFixture::start(compile(governed_write_source()), clerk()).await;
    let (_, target) = seed(&fixture).await;
    let etag = target_etag(&fixture.http, &target).await;
    let writer = fixture
        .client_for(governed_write_caller("target:write", "zone-a"))
        .await;
    let registrar = fixture
        .client_for(governed_write_caller("proposal:relocate", "zone-a"))
        .await;
    let before = governed_write_counts(&fixture).await;

    // The clerk could start this Action from its own metadata document.
    assert_eq!(
        started_actions(&fixture.http, "target").await,
        ["correct-name"]
    );
    for write in governed_writes(&target, &etag) {
        let kind = write.0;
        let (status, _, problem) = direct_write(&fixture.http, write, &etag).await;
        assert_eq!(status, StatusCode::CONFLICT, "{kind}: {problem}");
        assert_eq!(
            problem,
            json!({
                "type": "https://id.registrystack.org/problems/registry-breg/mutation/proposal-required",
                "title": "Conflict",
                "status": 409,
                "detail": "This change needs a Proposal. The Record type does not accept it as a direct write. The actions member lists the Actions you may start instead.",
                "code": "mutation.proposal-required",
                // No Action the clerk starts tombstones the Record type, and
                // `rename-organization` changes another one.
                "actions": if kind == "tombstone" { json!([]) } else { json!(["correct-name"]) },
            }),
            "{kind}"
        );
    }

    // The same refusal reaches a caller who may write and start nothing. It
    // names no Action, so another profile's Actions stay undisclosed.
    for write in governed_writes(&target, &etag) {
        let kind = write.0;
        let (status, _, problem) = direct_write(&writer, write, &etag).await;
        assert_eq!(status, StatusCode::CONFLICT, "{kind}: {problem}");
        assert_eq!(problem["code"], "mutation.proposal-required", "{kind}");
        assert_eq!(problem["actions"], json!([]), "{kind}");
    }

    // A caller without the write grant learns nothing about the policy, even
    // one who may start an Action on the Record type.
    assert_eq!(started_actions(&registrar, "target").await, ["relocate"]);
    for write in governed_writes(&target, &etag) {
        let kind = write.0;
        let (status, _, problem) = direct_write(&registrar, write, &etag).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{kind}: {problem}");
        assert_eq!(problem["code"], "profile.not-authorized", "{kind}");
        assert!(problem.get("actions").is_none(), "{kind}: {problem}");
    }
    assert_eq!(governed_write_counts(&fixture).await, before);
    fixture.finish().await;
}

/// `enrol` creates an organization and a target. Its start grant covers both
/// Record types and reports only the organization. The write grant on `target`
/// sits in another profile.
fn hidden_effect_source() -> Value {
    let boundary = json!([{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]);
    let mut source = source(false);
    source["recordTypes"]["target"]["mutationPolicy"] = json!({"create":"proposal-required"});
    let mut enrol = source["actions"]["correct-name"].clone();
    enrol.as_object_mut().unwrap().remove("commitGuards");
    enrol["execution"]["proposal"]["reviewContext"] =
        json!({"id":"review-enrolment","fields":{"proposedName":{"type":"input","input":"value"}}});
    enrol["inputs"].as_array_mut().unwrap().remove(0);
    enrol["plan"]["effects"] = json!([
        {"id":"unit","target":{"recordType":"organization"},"operation":"create",
            "set":{"name":{"fromInput":"value"}}},
        {"id":"member","target":{"recordType":"target"},"operation":"create",
            "set":{"name":{"fromInput":"value"},"jurisdiction":{"value":"zone-a"},
                "organization":{"fromEffect":"unit"}}}]);
    source["actions"] = json!({"enrol":enrol});
    source["accessProfiles"] = json!({
        "starter":{"default":true,"principalClaim":"registry_principal",
            "requiredScopes":["proposal:enrol"],
            "requiredPurposes":["registry-administration"],"permissions":{
                "actions":[{"action":"enrol","operations":["start"],"results":["unit"],"targets":[
                    {"recordType":"organization","rowBoundaries":"unrestricted"},
                    {"recordType":"target","rowBoundaries":boundary}]}]}},
        "writer":{"principalClaim":"registry_principal","requiredScopes":["target:write"],
            "requiredPurposes":["registry-administration"],"permissions":{
                "records":[{"recordType":"target","operations":["create"],
                    "readableFields":["name"],"writableFields":["name","jurisdiction","organization"],
                    "rowBoundaries":boundary},
                    {"recordType":"organization","operations":["get"],"readableFields":[],
                        "rowBoundaries":"unrestricted"}]}}});
    source
}

/// The refusal goes by what an Action changes. A start grant's `results` limit
/// what a start reports, so the metadata can omit an effect that the refusal
/// implies. That is accepted: the caller holds the write grant, and the
/// compiler refuses a start grant that does not cover the Record type.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_governed_direct_write_names_an_action_whose_result_projection_omits_the_effect() {
    let caller = |scopes: &[&str]| {
        VerifiedRequestClaims::authenticated(
            "registry_principal",
            "enroller",
            scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            Some("registry-administration".into()),
            BTreeMap::from([(
                "jurisdiction".into(),
                VerifiedClaimValue::direct_string("zone-a").unwrap(),
            )]),
        )
        .unwrap()
    };
    let fixture = client_http::ClientFixture::start(
        compile(hidden_effect_source()),
        caller(&["proposal:enrol", "target:write"]),
    )
    .await;
    let writer = fixture.client_for(caller(&["target:write"])).await;
    let write = json!({"data":{"name":"direct-write-canary","jurisdiction":"zone-a",
        "organization":uuid::Uuid::new_v4()}});
    let before = governed_write_counts(&fixture).await;

    let (status, metadata, _) = send(
        &fixture.http,
        Method::GET,
        "/v1/registry",
        Value::Null,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{metadata}");
    let actions = metadata["actions"].as_array().unwrap();
    assert_eq!(actions.len(), 1, "{metadata}");
    assert_eq!(actions[0]["id"], "enrol");
    assert_eq!(
        actions[0]["resultEffects"],
        json!([{"effect":"unit","recordType":"organization","operation":"create"}])
    );

    // The write runs under `writer`, and `enrol` starts under `starter`.
    for (http, expected) in [(&fixture.http, json!(["enrol"])), (&writer, json!([]))] {
        let (status, problem, _) = send(
            http,
            Method::POST,
            "/v1/records/targets?accessProfile=writer",
            write.clone(),
            Some("hidden-effect-create"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{problem}");
        assert_eq!(problem["code"], "mutation.proposal-required");
        assert_eq!(problem["actions"], expected);
    }
    assert_eq!(governed_write_counts(&fixture).await, before);

    let (status, refused, _) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/enrol/proposals?accessProfile=writer",
        json!({"input":{"value":"Proposed"}}),
        Some("hidden-effect-start-as-writer"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    let (status, draft, _) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/enrol/proposals?accessProfile=starter",
        json!({"input":{"value":"Proposed"}}),
        Some("hidden-effect-start"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{draft}");
    fixture.finish().await;

    let mut uncovered = hidden_effect_source();
    uncovered["accessProfiles"]["starter"]["permissions"]["actions"][0]["targets"]
        .as_array_mut()
        .unwrap()
        .pop();
    let failure = compile_project(
        &parse_project_json(&serde_json::to_vec(&uncovered).unwrap()).unwrap(),
        &[],
        CompileProfile::Authoring,
    )
    .expect_err("a start grant covers every Record type its Action changes");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.action.permission-targets-incomplete"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_governed_direct_write_refusal_does_not_reveal_whether_the_record_exists() {
    let fixture =
        client_http::ClientFixture::start(compile(governed_write_source()), clerk()).await;
    let (organization, target) = seed(&fixture).await;
    let etag = target_etag(&fixture.http, &target).await;
    let elsewhere = fixture
        .client_for(governed_write_caller("proposal:manage", "zone-b"))
        .await;
    let outside = create(
        &elsewhere,
        "targets",
        json!({"name":"outside-canary","jurisdiction":"zone-b","organization":organization}),
        "outside-target",
    )
    .await;
    let missing = uuid::Uuid::new_v4().to_string();
    let stale = etag.replace(|digit: char| digit.is_ascii_digit(), "7");
    assert_ne!(stale, etag);
    let before = governed_write_counts(&fixture).await;

    let present = governed_writes(&target, &etag);
    for (index, write) in present.into_iter().enumerate() {
        let kind = write.0;
        let expected = direct_write(&fixture.http, write, &etag).await;
        assert_eq!(expected.0, StatusCode::CONFLICT, "{kind}");
        for (case, record, sent) in [
            ("a stale ETag", &target, &stale),
            ("a missing Record", &missing, &etag),
            ("a Record outside the row boundary", &outside, &etag),
        ] {
            let write = governed_writes(record, sent)[index].clone();
            assert_eq!(
                direct_write(&fixture.http, write, sent).await,
                expected,
                "{kind} answers {case} as it answers a Record the caller may read"
            );
        }
    }
    assert_eq!(governed_write_counts(&fixture).await, before);
    fixture.finish().await;
}

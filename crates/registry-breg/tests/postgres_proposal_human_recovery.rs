// SPDX-License-Identifier: Apache-2.0
//! External automatic recovery requires a verified human and an explicit Apply grant.
#![cfg(feature = "postgres-test")]
#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use registry_breg::{
    api::{VerifiedClaimValue, VerifiedRequestClaims},
    compiler::{compile_project, CompileProfile},
    contract::parse_project_json,
};
use registry_platform_oidc::ActorKind;
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn registry(automatic: bool) -> registry_breg::CompiledRegistry {
    compiled(source(automatic))
}

/// The automatic registry with contact names unique, so an Apply can meet a
/// unique conflict.
fn unique_name_registry() -> registry_breg::CompiledRegistry {
    let mut source = source(true);
    source["recordTypes"]["contact"]["constraints"] =
        json!([{"id":"unique-name","type":"unique","fields":["name"]}]);
    compiled(source)
}

/// The automatic registry with one contact of each name in any period.
fn non_overlapping_name_registry() -> registry_breg::CompiledRegistry {
    let mut source = source(true);
    let contact = &mut source["recordTypes"]["contact"];
    contact["fields"].as_array_mut().unwrap().extend([
        json!({"id":"starts","type":"date","required":true,"classification":"internal"}),
        json!({"id":"ends","type":"date","classification":"internal"}),
    ]);
    contact["temporal"] = json!({"startField":"starts","endField":"ends"});
    contact["constraints"] = json!([{"id":"one-at-a-time","type":"temporal-non-overlap",
        "scopeFields":["name"],"startField":"starts","endField":"ends"}]);
    source["accessProfiles"]["operator"]["permissions"]["records"][0]["writableFields"] =
        json!(["name", "jurisdiction", "starts", "ends"]);
    compiled(source)
}

fn compiled(source: Value) -> registry_breg::CompiledRegistry {
    compile_project(
        &parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap(),
        &[],
        CompileProfile::Authoring,
    )
    .unwrap()
}

fn source(automatic: bool) -> Value {
    let boundary = json!([{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]);
    let targets = json!([{"recordType":"contact","rowBoundaries":boundary}]);
    json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
        "project":{"id":"human-recovery","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://recovery.example.test"},
        "datasets":{"directory": {}},
        "recordTypes":{"contact": {"primaryDataset":"directory","route":"contacts","mutationMode":"mutable",
            "mutationPolicy":{"patch":"proposal-required"},"fields":[
                {"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"}]}},
        "actions":{"correct-name": {"execution":{"mode":"proposal","proposal":{
            "review":{"type":"none"},"retention":{"mode":"operator-erase"},"application":if automatic {json!({"mode":"automatic","maximumAttempts":3})} else {json!({"mode":"manual"})}}},
            "inputs":[{"id":"contact","type":"reference","target":"contact","required":true,"classification":"internal"},
                {"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"}],
            "commitGuards":{"targets":[{"input":"contact","revision":"unchanged"}]},
            "plan":{"type":"fixed","effects":[{"id":"correction","target":{"fromInput":"contact"},"operation":"patch","set":{"name":{"fromInput":"name"}}}]}}},
        // Omitted actorKind must not convert these explicit recovery grants into
        // permission for a service to recover automatic work as a human.
        "accessProfiles":{"operator": {"default":true,"principalClaim":"sub","requiredScopes":["proposal:manage"],
            "requiredPurposes":["registry-administration"],"permissions":{
                "records":[{"recordType":"contact","operations":["create","get"],"readableFields":["name","jurisdiction"],
                    "writableFields":["name","jurisdiction"],"rowBoundaries":boundary}],
                "actions":[{"action":"correct-name","operations":["start"],"targets":targets}],
                "proposals":[{"action":"correct-name","operations":["get","submit","apply","retry"],"party":"owner","targets":targets}]}}}
    })
}

fn claims(kind: Option<ActorKind>) -> VerifiedRequestClaims {
    let scopes = BTreeSet::from(["proposal:manage".into()]);
    let purpose = Some("registry-administration".into());
    let direct = BTreeMap::from([(
        "jurisdiction".into(),
        VerifiedClaimValue::direct_string("zone-a").unwrap(),
    )]);
    // This fixture's documented bearer-admission seam constructs verified
    // claim context, never a ProposalAuthority or a system executor lease.
    match kind {
        Some(kind) => VerifiedRequestClaims::authenticated_with_actor_kind(
            "sub", "operator", scopes, purpose, direct, kind,
        ),
        None => VerifiedRequestClaims::authenticated("sub", "operator", scopes, purpose, direct),
    }
    .unwrap()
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
        .request(method, format!("{}{path}", http.base_url));
    if !body.is_null() {
        request = request.json(&body);
    }
    if let Some(key) = key {
        request = request.header("idempotency-key", key);
    }
    if let Some(etag) = etag {
        request = request.header("if-match", etag);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    let etag = response
        .headers()
        .get("etag")
        .map(|value| value.to_str().unwrap().to_owned());
    (status, response.json().await.unwrap(), etag)
}

async fn submitted(fixture: &client_http::ClientFixture) -> (String, Value, String) {
    submitted_for(fixture, json!({"name":"Before","jurisdiction":"zone-a"})).await
}

/// Create the contact that `data` describes and submit its correction.
async fn submitted_for(
    fixture: &client_http::ClientFixture,
    data: Value,
) -> (String, Value, String) {
    let (status, record, _) = send(
        &fixture.http,
        Method::POST,
        "/v1/records/contacts?accessProfile=operator",
        json!({"data":data}),
        Some("recovery-create"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{record}");
    let target = record["data"]["recordId"].as_str().unwrap().to_owned();
    let (status, draft, etag) = send(
        &fixture.http,
        Method::POST,
        "/v1/actions/correct-name/proposals?accessProfile=operator",
        json!({"input":{"contact":target,"name":"After"}}),
        Some("recovery-start"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{draft}");
    let path = format!(
        "/v1/proposals/{}/submit?accessProfile=operator",
        draft["id"].as_str().unwrap()
    );
    let (status, frozen, etag) = send(
        &fixture.http,
        Method::POST,
        &path,
        json!({}),
        Some("recovery-submit"),
        etag.as_deref(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{frozen}");
    (target, frozen, etag.unwrap())
}

async fn assert_record(
    fixture: &client_http::ClientFixture,
    target: &str,
    name: &str,
    revision: u64,
) {
    let path = format!("/v1/records/contacts/{target}?accessProfile=operator");
    let (status, record, _) =
        send(&fixture.http, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(status, StatusCode::OK, "{record}");
    assert_eq!(record["data"]["domainData"]["name"], name);
    assert_eq!(record["data"]["revisionId"], revision.to_string());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_external_apply_requires_verified_human_even_when_profile_omits_actor_kind() {
    let fixture =
        client_http::ClientFixture::start(registry(true), claims(Some(ActorKind::Human))).await;
    let (target, frozen, etag) = submitted(&fixture).await;
    let id = frozen["id"].as_str().unwrap();
    let path = format!("/v1/proposals/{id}?accessProfile=operator");
    let apply = format!("/v1/proposals/{id}/apply?accessProfile=operator");
    let body = json!({"submissionVersion":frozen["submissionVersion"],"effectDigest":frozen["effectDigest"]});
    for (label, kind) in [
        ("service", Some(ActorKind::Service)),
        ("agent", Some(ActorKind::Agent)),
        ("unspecified", None),
    ] {
        let caller = fixture.client_for(claims(kind)).await;
        let (status, observed, _) =
            send(&caller, Method::GET, &path, Value::Null, None, None).await;
        if label == "agent" {
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "standing agents remain draft-only: {observed}"
            );
        } else {
            assert_eq!(
                status,
                StatusCode::OK,
                "ordinary Get remains authorized: {observed}"
            );
            assert!(
                observed["links"].get("apply").is_none(),
                "{label} gained promoted automatic recovery"
            );
        }
        let (status, refused, _) = send(
            &caller,
            Method::POST,
            &apply,
            body.clone(),
            Some(&format!("refused-{label}")),
            Some(&etag),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{label} borrowed human recovery: {refused}"
        );
        assert_record(&fixture, &target, "Before", 1).await;
        let applications = fixture
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_proposal_applications",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            applications.get::<_, i64>(0),
            0,
            "refusal committed application evidence"
        );
    }
    let (status, applied, _) = send(
        &fixture.http,
        Method::POST,
        &apply,
        body,
        Some("human-recovery-apply"),
        Some(&etag),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "explicit human Apply grant recovers automatic work: {applied}"
    );
    assert_eq!(applied["state"], "applied");
    assert_eq!(
        applied["applicationStatus"]["mode"], "automatic",
        "manual recovery preserves frozen mode"
    );
    assert_eq!(
        applied["application"]["submissionVersion"],
        frozen["submissionVersion"]
    );
    assert_eq!(
        applied["application"]["effectDigest"],
        frozen["effectDigest"]
    );
    assert_record(&fixture, &target, "After", 2).await;
    assert!(
        !fixture
            .mutations
            .run_automatic_proposal_once_for_test()
            .await
            .unwrap(),
        "built-in worker does not duplicate human recovery"
    );
    assert_record(&fixture, &target, "After", 2).await;
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_mode_preserves_explicit_service_apply_authority() {
    let fixture =
        client_http::ClientFixture::start(registry(false), claims(Some(ActorKind::Service))).await;
    let (target, frozen, etag) = submitted(&fixture).await;
    assert!(frozen["links"].get("apply").is_some());
    let apply = format!(
        "/v1/proposals/{}/apply?accessProfile=operator",
        frozen["id"].as_str().unwrap()
    );
    let (status,applied,_) = send(&fixture.http,Method::POST,&apply,
        json!({"submissionVersion":frozen["submissionVersion"],"effectDigest":frozen["effectDigest"]}),
        Some("manual-service-apply"),Some(&etag)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "manual-mode service grant remains authored authority: {applied}"
    );
    assert_eq!(applied["applicationStatus"]["mode"], "manual");
    assert_record(&fixture, &target, "After", 2).await;
    fixture.finish().await;
}

async fn application_job(fixture: &client_http::ClientFixture, id: &str) -> Value {
    let id = uuid::Uuid::parse_str(id).unwrap();
    let row = fixture.database.admin.query_one(
        "SELECT job_id,proposal_digest,system_grant_revision,state,attempt_count,maximum_attempts,
            last_error_code,next_attempt_at::text,next_attempt_at<=clock_timestamp()
         FROM registry_internal.registry_proposal_application_jobs WHERE proposal_id=$1",
        &[&id],
    ).await.unwrap();
    json!({"jobId":row.get::<_,uuid::Uuid>(0).to_string(),
        "effectDigest":row.get::<_,String>(1),"systemGrantRevision":row.get::<_,String>(2),
        "state":row.get::<_,String>(3),"attempts":row.get::<_,i32>(4),
        "maximumAttempts":row.get::<_,i32>(5),"error":row.get::<_,Option<String>>(6),
        "nextAttemptAt":row.get::<_,String>(7),"due":row.get::<_,bool>(8)})
}

async fn set_application_job(
    fixture: &client_http::ClientFixture,
    id: &str,
    state: &str,
    attempts: i32,
    error: &str,
) {
    let id = uuid::Uuid::parse_str(id).unwrap();
    // Establish existing retained worker states. Recovery itself is exercised
    // only through the real HTTP operation; the fixture does not reschedule it.
    assert_eq!(
        fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_application_jobs
         SET state=$2,attempt_count=$3,last_error_code=$4,claim_token=NULL,
             next_attempt_at=clock_timestamp()+interval '1 hour'
         WHERE proposal_id=$1",
                &[&id, &state, &attempts, &error],
            )
            .await
            .unwrap(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_retry_requires_human_and_preserves_the_exact_job_and_budget() {
    let fixture =
        client_http::ClientFixture::start(registry(true), claims(Some(ActorKind::Human))).await;
    let (target, frozen, etag) = submitted(&fixture).await;
    let id = frozen["id"].as_str().unwrap();
    let path = format!("/v1/proposals/{id}?accessProfile=operator");
    let retry = format!("/v1/proposals/{id}/retry?accessProfile=operator");
    for (label, state, attempts, error) in [
        ("already-queued", "queued", 1, "dependency-outage"),
        ("exhausted-refusal", "blocked", 3, "application-refused"),
        ("semantic-refusal", "blocked", 1, "precondition-failed"),
    ] {
        set_application_job(&fixture, id, state, attempts, error).await;
        let before = application_job(&fixture, id).await;
        let (status, observed, _) =
            send(&fixture.http, Method::GET, &path, Value::Null, None, None).await;
        assert_eq!(status, StatusCode::OK, "{observed}");
        if attempts == 3 {
            assert_eq!(
                observed["applicationStatus"]["reason"],
                "attempts-exhausted"
            );
            assert_eq!(observed["applicationStatus"]["recovery"], "correct-input");
            assert_eq!(observed["turn"], "party");
        }
        // A queued job is not blocked, even while it names its last outage.
        assert_eq!(
            observed["blockedReason"],
            match label {
                "already-queued" => Value::Null,
                "exhausted-refusal" => json!("attempts-exhausted"),
                _ => json!("application-refused"),
            },
            "{label}"
        );
        assert_eq!(
            observed["links"]["retry"]["availability"]["available"], false,
            "{label} became retryable"
        );
        let (status, refused, _) = send(
            &fixture.http,
            Method::POST,
            &retry,
            json!({}),
            Some(&format!("human-retry-{label}")),
            Some(&etag),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::PRECONDITION_FAILED,
            "{label} was rescheduled: {refused}"
        );
        assert_eq!(
            application_job(&fixture, id).await,
            before,
            "{label} changed retained job state"
        );
        assert_record(&fixture, &target, "Before", 1).await;
    }
    assert_human_retry(fixture, target, frozen, etag, 1, "dependency-outage").await;
    for code in [
        "dependency-outage",
        "source-unavailable",
        "executor-unavailable",
    ] {
        let fixture =
            client_http::ClientFixture::start(registry(true), claims(Some(ActorKind::Human))).await;
        let (target, frozen, etag) = submitted(&fixture).await;
        assert_human_retry(fixture, target, frozen, etag, 3, code).await;
    }
}

async fn assert_human_retry(
    fixture: client_http::ClientFixture,
    target: String,
    frozen: Value,
    etag: String,
    attempts: i32,
    code: &str,
) {
    let id = frozen["id"].as_str().unwrap();
    let path = format!("/v1/proposals/{id}?accessProfile=operator");
    let retry = format!("/v1/proposals/{id}/retry?accessProfile=operator");
    set_application_job(&fixture, id, "blocked", attempts, code).await;
    let blocked = application_job(&fixture, id).await;
    for (label, kind) in [
        ("service", Some(ActorKind::Service)),
        ("agent", Some(ActorKind::Agent)),
        ("unspecified", None),
    ] {
        let caller = fixture.client_for(claims(kind)).await;
        let (status, observed, _) =
            send(&caller, Method::GET, &path, Value::Null, None, None).await;
        if label == "agent" {
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "standing agent gained observation: {observed}"
            );
        } else {
            assert_eq!(
                status,
                StatusCode::OK,
                "ordinary observation was concealed: {observed}"
            );
            assert!(
                observed["links"].get("retry").is_none(),
                "{label} gained a Retry link"
            );
        }
        let (status, refused, _) = send(
            &caller,
            Method::POST,
            &retry,
            json!({}),
            Some(&format!("nonhuman-retry-{label}")),
            Some(&etag),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{label} borrowed human Retry: {refused}"
        );
        assert_eq!(
            application_job(&fixture, id).await,
            blocked,
            "{label} mutated or rescheduled the job"
        );
        assert_record(&fixture, &target, "Before", 1).await;
    }
    let (status, observed, _) =
        send(&fixture.http, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(status, StatusCode::OK, "{observed}");
    assert_eq!(observed["turn"], "official", "{code}");
    assert_eq!(observed["blockedReason"], "dependency-outage", "{code}");
    assert_eq!(
        observed["applicationStatus"],
        json!({
            "state":"blocked","mode":"automatic","reason":"dependency-outage","recovery":"retry",
            "automaticRetry":{"scheduled":false,"attempts":attempts,"maximumAttempts":3}
        }),
        "{code}"
    );
    assert_eq!(
        observed["links"]["retry"]["availability"]["available"],
        true
    );
    let (status, retried, _) = send(
        &fixture.http,
        Method::POST,
        &retry,
        json!({}),
        Some("human-retry-eligible"),
        Some(&etag),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "granted human could not Retry: {retried}"
    );
    for field in [
        "id",
        "actionId",
        "actionRevision",
        "submissionVersion",
        "effectDigest",
    ] {
        assert_eq!(
            retried[field], frozen[field],
            "Retry changed frozen {field}"
        );
    }
    let queued = application_job(&fixture, id).await;
    for field in ["jobId", "effectDigest", "systemGrantRevision", "attempts"] {
        assert_eq!(
            queued[field], blocked[field],
            "Retry changed retained {field}"
        );
    }
    assert_eq!(queued["state"], "queued");
    assert_eq!(queued["error"], Value::Null);
    assert_eq!(queued["due"], true);
    let retry_status = &retried["applicationStatus"]["automaticRetry"];
    assert_eq!(retry_status["scheduled"], true);
    assert_eq!(retry_status["attempts"], attempts);
    if attempts < 3 {
        assert_eq!(queued["maximumAttempts"], blocked["maximumAttempts"]);
        assert_eq!(
            retry_status,
            &json!({"scheduled":true,"attempts":1,"maximumAttempts":3})
        );
    }
    assert_record(&fixture, &target, "Before", 1).await;
    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    assert_record(&fixture, &target, "After", 2).await;
    let (status, applied, _) =
        send(&fixture.http, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["applicationStatus"]["state"], "applied");
    assert_eq!(
        applied["application"]["submissionVersion"],
        frozen["submissionVersion"]
    );
    assert_eq!(
        applied["application"]["effectDigest"],
        frozen["effectDigest"]
    );
    let committed = application_job(&fixture, id).await;
    assert_eq!(committed["state"], "applied");
    assert_eq!(
        committed["attempts"],
        attempts + 1,
        "Retry must not reset the consumed attempt"
    );
    assert!(!fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    let (status, refused, _) = send(
        &fixture.http,
        Method::POST,
        &retry,
        json!({}),
        Some("stale-human-retry-after-apply"),
        Some(&etag),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::PRECONDITION_FAILED,
        "old submitted Retry was accepted: {refused}"
    );
    assert_eq!(application_job(&fixture, id).await, committed);
    assert_record(&fixture, &target, "After", 2).await;
    fixture.finish().await;
}

/// Move the contact's revision under the frozen submission, as a write the
/// Proposal did not make would, so its Apply meets a moved target.
async fn move_contact(fixture: &client_http::ClientFixture, target: &str) {
    let table = &fixture.registry.entities()["contact"].physical_table;
    assert_eq!(
        fixture
            .database
            .admin
            .execute(
                &format!(
                    "UPDATE registry_data.\"{table}\" SET record_revision=record_revision+1
                      WHERE record_id=$1"
                ),
                &[&uuid::Uuid::parse_str(target).unwrap()],
            )
            .await
            .unwrap(),
        1
    );
}

async fn blocked_reason(fixture: &client_http::ClientFixture, id: &str) -> Option<String> {
    fixture
        .database
        .admin
        .query_one(
            "SELECT blocked_reason FROM registry_internal.registry_proposal_state
              WHERE proposal_id=$1",
            &[&uuid::Uuid::parse_str(id).unwrap()],
        )
        .await
        .unwrap()
        .get(0)
}

async fn operator_retry(
    fixture: &client_http::ClientFixture,
    id: &str,
) -> registry_breg::review_recovery::Result<registry_breg::review_recovery::ReviewRecovery> {
    use registry_breg::review_recovery::{retry_application_for_test, ReviewRecoveryScope};
    let (mut migration, task) = fixture.database.connect_migration().await;
    let tx = migration.transaction().await.unwrap();
    let recovery = retry_application_for_test(
        &tx,
        ReviewRecoveryScope {
            action_id: "correct-name",
            proposal_id: uuid::Uuid::parse_str(id).unwrap(),
            submission_version: 1,
        },
    )
    .await;
    if recovery.is_ok() {
        tx.commit().await.unwrap();
    } else {
        tx.rollback().await.unwrap();
    }
    drop(migration);
    task.abort();
    recovery
}

/// The automatic worker's refusal blocks the Proposal with `code` as a
/// manual Apply refusal does: the job is blocked, Retry is refused over HTTP
/// and by the operator, and the Retry link names the next step.
async fn assert_blocked_for_good(
    fixture: &client_http::ClientFixture,
    id: &str,
    etag: &str,
    code: &str,
    reason: &str,
    recovery: &str,
) {
    assert_eq!(blocked_reason(fixture, id).await.as_deref(), Some(code));
    let job = application_job(fixture, id).await;
    assert_eq!(job["state"], "blocked", "{job}");
    assert_eq!(job["error"], code, "{job}");
    let path = format!("/v1/proposals/{id}?accessProfile=operator");
    let (status, observed, current) =
        send(&fixture.http, Method::GET, &path, Value::Null, None, None).await;
    assert_eq!(status, StatusCode::OK, "{observed}");
    assert_eq!(observed["blockedReason"], code, "{observed}");
    assert_eq!(
        observed["applicationStatus"]["recovery"], recovery,
        "{observed}"
    );
    assert_eq!(
        observed["links"]["retry"]["availability"],
        json!({"available": false,
            "observedRevision": observed["links"]["retry"]["availability"]["observedRevision"],
            "reason": reason, "recovery": recovery}),
        "{observed}"
    );
    for etag in [Some(etag.to_owned()), current] {
        let (status, refused, _) = send(
            &fixture.http,
            Method::POST,
            &format!("/v1/proposals/{id}/retry?accessProfile=operator"),
            json!({}),
            Some(&format!("refused-retry-{code}-{}", etag.is_some())),
            etag.as_deref(),
        )
        .await;
        assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{refused}");
    }
    match operator_retry(fixture, id).await {
        Err(registry_breg::review_recovery::ReviewRecoveryError::Ineligible { reason, .. }) => {
            assert_eq!(
                reason,
                registry_breg::review_recovery::ReviewRecoveryRefusal::ApplicationRefused
            );
        }
        other => panic!("the operator requeued a refused application: {other:?}"),
    }
    assert_eq!(application_job(fixture, id).await, job);
    assert!(!fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_automatic_apply_refused_for_a_moved_target_blocks_for_rebase() {
    let fixture =
        client_http::ClientFixture::start(registry(true), claims(Some(ActorKind::Human))).await;
    let (target, frozen, etag) = submitted(&fixture).await;
    let id = frozen["id"].as_str().unwrap();
    move_contact(&fixture, &target).await;
    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    assert_blocked_for_good(
        &fixture,
        id,
        &etag,
        "application-rebase",
        "stale-revision",
        "rebase",
    )
    .await;
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_automatic_apply_refused_for_a_unique_conflict_blocks_for_revise() {
    a_name_taken_before_the_apply_blocks_for_revise(
        unique_name_registry(),
        json!({"jurisdiction":"zone-a"}),
    )
    .await;
}

/// The period of the other record stays out of the answer, as the value of a
/// unique field does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_automatic_apply_refused_for_an_overlapping_period_blocks_for_revise() {
    a_name_taken_before_the_apply_blocks_for_revise(
        non_overlapping_name_registry(),
        json!({"jurisdiction":"zone-a","starts":"2026-01-01"}),
    )
    .await;
}

async fn a_name_taken_before_the_apply_blocks_for_revise(
    registry: registry_breg::CompiledRegistry,
    data: Value,
) {
    let named = |name: &str| {
        let mut data = data.clone();
        data["name"] = json!(name);
        data
    };
    let fixture = client_http::ClientFixture::start(registry, claims(Some(ActorKind::Human))).await;
    let (_, frozen, etag) = submitted_for(&fixture, named("Before")).await;
    let id = frozen["id"].as_str().unwrap();
    let (status, record, _) = send(
        &fixture.http,
        Method::POST,
        "/v1/records/contacts?accessProfile=operator",
        json!({"data":named("After")}),
        Some("take-the-name"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{record}");
    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    assert_blocked_for_good(
        &fixture,
        id,
        &etag,
        "application-refused",
        "invalid-input",
        "revise",
    )
    .await;
    fixture.finish().await;
}

/// A job an earlier release left blocked with a refusal code and no
/// Proposal block stays as it is: Retry never requeued a refusal, so the
/// operator still refuses it and the worker never claims it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_job_left_unblocked_by_an_earlier_release_stays_refused() {
    let fixture =
        client_http::ClientFixture::start(registry(true), claims(Some(ActorKind::Human))).await;
    let (target, frozen, etag) = submitted(&fixture).await;
    let id = frozen["id"].as_str().unwrap();
    move_contact(&fixture, &target).await;
    set_application_job(&fixture, id, "blocked", 1, "application-rebase").await;
    let job = application_job(&fixture, id).await;
    assert_eq!(blocked_reason(&fixture, id).await, None);
    match operator_retry(&fixture, id).await {
        Err(registry_breg::review_recovery::ReviewRecoveryError::Ineligible { reason, .. }) => {
            assert_eq!(
                reason,
                registry_breg::review_recovery::ReviewRecoveryRefusal::ApplicationState
            );
        }
        other => panic!("the operator requeued an earlier refusal: {other:?}"),
    }
    let (status, refused, _) = send(
        &fixture.http,
        Method::POST,
        &format!("/v1/proposals/{id}/retry?accessProfile=operator"),
        json!({}),
        Some("earlier-refusal-retry"),
        Some(&etag),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{refused}");
    assert!(!fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    assert_eq!(application_job(&fixture, id).await, job);
    assert_eq!(blocked_reason(&fixture, id).await, None);
    fixture.finish().await;
}

/// An error the worker cannot map to a refusal, here frozen targets that no
/// longer match the snapshot, leaves the Proposal unblocked: only a refusal
/// Retry cannot cure blocks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unmapped_automatic_apply_error_leaves_the_proposal_unblocked() {
    let fixture =
        client_http::ClientFixture::start(registry(true), claims(Some(ActorKind::Human))).await;
    let (_, frozen, _) = submitted(&fixture).await;
    let id = frozen["id"].as_str().unwrap();
    assert_eq!(
        fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_targets
                    SET expected_revision=expected_revision+1 WHERE proposal_id=$1",
                &[&uuid::Uuid::parse_str(id).unwrap()],
            )
            .await
            .unwrap(),
        1
    );
    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    let job = application_job(&fixture, id).await;
    assert_eq!(job["state"], "blocked", "{job}");
    assert_eq!(job["error"], "application-refused", "{job}");
    assert_eq!(blocked_reason(&fixture, id).await, None);
    fixture.finish().await;
}

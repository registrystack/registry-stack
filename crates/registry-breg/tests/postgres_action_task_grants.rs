// SPDX-License-Identifier: Apache-2.0
//! Signed task authority through the client, Action router, and PostgreSQL RLS.
#![cfg(feature = "postgres-test")]
#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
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
use registry_breg_client::{
    BRegActionInvocationRequest, BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey,
    BRegProblemCode, BRegRecordFormat,
};
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{oidc_verifier_config, MockIdp};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

fn registry() -> registry_breg::CompiledRegistry {
    let mut source: Value = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .expect("canonical fixture uses the supported YAML subset")
        .expect("canonical fixture is nonempty")
        .to_json_value();
    source["actions"] = json!({"create-contact": {"execution":{"mode":"immediate"},"inputs":[
        {"id":"name","type":"string","required":true,"minimumLength":1,"maximumLength":160,"classification":"internal"},
        {"id":"email","type":"string","required":true,"minimumLength":1,"maximumLength":254,"classification":"internal"},
        {"id":"jurisdiction","type":"string","required":true,"minimumLength":1,"maximumLength":40,"classification":"internal"}],
        "plan":{"type":"fixed","effects":[{"id":"contact","target":{"recordType":"contact"},"operation":"create",
            "set":{"name":{"fromInput":"name"},"email":{"fromInput":"email"},"jurisdiction":{"fromInput":"jurisdiction"}}}]}}});
    // The replaced Actions take the canonical profile's Action grants with them.
    let editor = source["accessProfiles"]["directory-editor"]["permissions"]
        .as_object_mut()
        .unwrap();
    editor.remove("actions");
    editor.remove("proposals");
    source["accessProfiles"].as_object_mut().unwrap().insert("task-creator".to_owned(), json!({"actorKind":"agent",
        "requesterClients":["agent-client"],"principalClaim":"registry_principal","requiredScopes":["contact:create"],
        "requiredPurposes":["directory-administration"],"taskGrant":{"sourceIssuer":"https://casework.example"},
        "permissions":{"actions":[{"action":"create-contact","operations":["invoke"],"targets":[{"recordType":"contact",
            "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}],"results":["contact"]}]}}));
    source["accessProfiles"].as_object_mut().unwrap().insert("agent-reader".to_owned(), json!({"actorKind":"agent",
        "requesterClients":["agent-client"],"principalClaim":"registry_principal","requiredScopes":["contact:create"],
        "requiredPurposes":["directory-administration"],"permissions":{"records":[{"recordType":"contact","operations":["get"],
            "readableFields":["name","email","jurisdiction"],"rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}]}}));
    source["accessProfiles"]["task-creator"]["permissions"]["records"] = json!([{"recordType":"contact","operations":["get"],
        "readableFields":["name","email","jurisdiction"],"rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}]);
    compile_project(
        &parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap(),
        &[],
        CompileProfile::Authoring,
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
fn key(value: &str) -> BRegIdempotencyKey {
    BRegIdempotencyKey::parse(value).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn task_action_scope_subjects_replay_and_fresh_revocation_are_enforced() {
    let registry = registry();
    let idp = MockIdp::start().await;
    let audience = "urn:example:breg";
    let mut verifier = oidc_verifier_config(idp.issuer(), vec![audience.into()]);
    verifier.allowed_clients = vec!["agent-client".into()];
    let auth = RegistryAuthenticator::new(
        &registry,
        verifier,
        Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        )),
        AuthorityClaimConfig::new("registry_principal", Some("registry_purpose".into()))
            .with_trusted_actors(BTreeMap::from([(
                "agent-client".into(),
                "00000000-0000-4000-8000-0000000000aa".into(),
            )])),
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = json!({"aud":audience,"sub":"author","azp":"agent-client","registry_principal":"author",
        "registry_actor_kind":"agent","registry_purpose":"directory-administration","scope":"contact:create",
        "registry_grant_id":"00000000-0000-4000-8000-000000000001","registry_approver":"h:approver",
        "registry_grant_source_issuer":"https://casework.example","registry_grant_client":"agent-client",
        "registry_grant_resource":audience,"registry_grant_exp":now+600,"exp":now+900,
        "registry_grant_bounds":{"type":"breg","permissions":[{"collection":"action:create-contact","operations":["invoke"]},{"collection":"contacts","operations":["get"]}]},
        "identity":{"jurisdiction":"zone-a"},"jurisdiction":"zone-b"});
    let caller = auth
        .authenticate(&idp.mint_token(token.clone()))
        .await
        .unwrap();
    let editor = VerifiedRequestClaims::authenticated(
        "registry_principal",
        "editor",
        BTreeSet::from(["registry:directory:write".into()]),
        Some("directory-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string("zone-a").unwrap(),
        )]),
    )
    .unwrap();
    let status = Arc::new(Status {
        active: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    let checker = status.clone();
    let fixture =
        client_http::ClientFixture::start_with_mutations(registry, editor, move |mutations| {
            mutations.with_task_status(checker)
        })
        .await;
    let task = fixture.client_for(caller).await;
    let metadata = task
        .client
        .registry_contract(Some("task-creator"))
        .await
        .unwrap();
    let binding = metadata
        .value
        .select_action("create-contact", "task-creator")
        .unwrap();
    let input = |zone: &str| {
        json!({"name":"Institution","email":"directory@example.test","jurisdiction":zone})
            .as_object()
            .unwrap()
            .clone()
    };
    let request = BRegActionInvocationRequest::new(&binding, input("zone-a"), None).unwrap();
    let first = task
        .client
        .invoke_action(&binding, &request, &key("task-create"))
        .await
        .unwrap();
    let replay = task
        .client
        .invoke_action(&binding, &request, &key("task-create"))
        .await
        .unwrap();
    assert_eq!(first.value, replay.value);
    assert_eq!(
        status.calls.load(Ordering::SeqCst),
        2,
        "replays perform a fresh authority check"
    );
    let table = &fixture.registry.entities()["contact"].physical_table;
    let count = || async {
        fixture
            .database
            .admin
            .query_one(
                &format!("SELECT count(*)::bigint FROM registry_data.\"{table}\""),
                &[],
            )
            .await
            .unwrap()
            .get::<_, i64>(0)
    };
    assert_eq!(count().await, 1);
    let outside = BRegActionInvocationRequest::new(&binding, input("zone-b"), None).unwrap();
    assert!(
        task.client
            .invoke_action(&binding, &outside, &key("outside-grant"))
            .await
            .is_err(),
        "top-level claim cannot widen frozen subjects"
    );
    assert_eq!(count().await, 1);
    let id = first.value.results()["contact"]
        .record_identifier()
        .to_string();
    let options = registry_breg_client::BRegRecordOptions::default()
        .access_profile("task-creator")
        .unwrap();
    task.client
        .get_record("contacts", &id, &options)
        .await
        .unwrap();
    let mut delegated = token.clone();
    delegated
        .as_object_mut()
        .unwrap()
        .retain(|name, _| !name.starts_with("registry_grant_") && name != "registry_approver");
    delegated["act"] = json!({"sub":"00000000-0000-4000-8000-0000000000aa","iss":idp.issuer()});
    delegated["jurisdiction"] = json!("zone-a");
    let delegated = fixture
        .client_for(auth.authenticate(&idp.mint_token(delegated)).await.unwrap())
        .await;
    let options = registry_breg_client::BRegRecordOptions::default()
        .access_profile("agent-reader")
        .unwrap();
    let read = delegated
        .client
        .get_record("contacts", &id, &options)
        .await
        .unwrap();
    assert!(!serde_json::to_string(&read.value)
        .unwrap()
        .contains("00000000-0000-4000-8000-0000000000aa"));
    let refused = registry_platform_httputil::reqwest_client()
        .post(format!(
            "{}{}?accessProfile=task-creator",
            delegated.base_url,
            binding.invoke_path()
        ))
        .header("idempotency-key", "actor-no-task")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        refused.status(),
        reqwest::StatusCode::FORBIDDEN,
        "the router refuses standing actor Invoke before body parsing"
    );
    let entries = fixture.audit_capture.entries();
    let records = entries
        .iter()
        .filter_map(|entry| entry.get("record"))
        .collect::<Vec<_>>();
    for operation in ["actions.create-contact.invoke", "records.contact.get"] {
        assert!(
            records
                .iter()
                .any(|record| record["operationId"] == operation
                    && record["authorization"]["grantPseudonym"].is_string()),
            "task audit {operation}: {records:?}"
        );
    }
    assert!(
        records
            .iter()
            .any(|record| record["operationId"] == "records.contact.get"
                && record["authorization"]["actorPseudonym"].is_string()),
        "trusted actor read audit"
    );
    assert!(
        records.iter().any(
            |record| record["authorization"]["actorPseudonym"].is_string()
                && record["authorization"]["outcome"] == "denied"
        ),
        "trusted actor Action refusal audit"
    );
    let wire = serde_json::to_string(&entries).unwrap();
    for raw in [
        "00000000-0000-4000-8000-0000000000aa",
        "00000000-0000-4000-8000-000000000001",
        "h:approver",
    ] {
        assert!(!wire.contains(raw));
    }
    drop(delegated);
    let mut sibling = token.clone();
    sibling["registry_grant_id"] = json!("00000000-0000-4000-8000-000000000002");
    let sibling = fixture
        .client_for(auth.authenticate(&idp.mint_token(sibling)).await.unwrap())
        .await;
    let sibling_contract = sibling
        .client
        .registry_contract(Some("task-creator"))
        .await
        .unwrap();
    let sibling_binding = sibling_contract
        .value
        .select_action("create-contact", "task-creator")
        .unwrap();
    let sibling_request =
        BRegActionInvocationRequest::new(&sibling_binding, input("zone-a"), None).unwrap();
    let error = sibling
        .client
        .invoke_action(&sibling_binding, &sibling_request, &key("task-create"))
        .await
        .unwrap_err();
    assert_eq!(
        error.problem_code(),
        Some(BRegProblemCode::IdempotencyConflict),
        "{error:?}"
    );
    assert_eq!(count().await, 1);
    let mut short_token = token;
    let expiry = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 8;
    short_token["registry_grant_id"] = json!("00000000-0000-4000-8000-000000000003");
    short_token["registry_grant_exp"] = json!(expiry);
    let short_claims = auth
        .authenticate(&idp.mint_token(short_token))
        .await
        .unwrap();
    let lock =
        registry_breg::postgres::RegistryLockKey::derive(fixture.registry.registry_id()).unwrap();
    let audit = registry_breg::audit::test_support::capturing(
        registry_platform_audit::AuditProfile::production_from_secret_bytes(vec![0x71; 32].into())
            .unwrap(),
    )
    .0;
    let waiting_service = registry_breg::postgres::PostgresRecordMutationService::new(
        fixture.pool.clone(),
        fixture.registry.clone(),
        fixture.identity.clone(),
        "task-expiry",
        lock,
        Duration::from_secs(20),
        audit,
    )
    .with_task_status(status.clone());
    let short = fixture
        .client_with_mutations(short_claims, waiting_service)
        .await;
    let short_contract = short
        .client
        .registry_contract(Some("task-creator"))
        .await
        .unwrap();
    let short_binding = short_contract
        .value
        .select_action("create-contact", "task-creator")
        .unwrap();
    let short_request =
        BRegActionInvocationRequest::new(&short_binding, input("zone-a"), None).unwrap();
    let receipts_before: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*)::bigint FROM registry_internal.registry_idempotency",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    fixture
        .database
        .admin
        .execute("SELECT pg_advisory_lock($1)", &[&lock.get()])
        .await
        .unwrap();
    let expiry_key = key("task-expired-at-lock");
    let waiting = short
        .client
        .invoke_action(&short_binding, &short_request, &expiry_key);
    let release = async {
        tokio::time::timeout(Duration::from_secs(30),async {
            loop {
                let blocked:i64=fixture.database.admin.query_one("SELECT count(*)::bigint FROM pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())",&[]).await.unwrap().get(0);
                if blocked>0 {break;}
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("the Action passed fresh status and waits on the registry transaction lock");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        tokio::time::sleep(Duration::from_millis(
            (u128::from(expiry) * 1000).saturating_sub(now) as u64 + 30,
        ))
        .await;
        fixture
            .database
            .admin
            .execute("SELECT pg_advisory_unlock($1)", &[&lock.get()])
            .await
            .unwrap();
    };
    let (expired, ()) = tokio::join!(waiting, release);
    assert_eq!(
        expired.unwrap_err().problem_code(),
        Some(BRegProblemCode::PreconditionFailed),
        "expiry while waiting cannot commit or release a result"
    );
    assert_eq!(count().await, 1);
    let receipts_after: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*)::bigint FROM registry_internal.registry_idempotency",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        receipts_before, receipts_after,
        "expired authority spends no receipt"
    );
    drop(short);
    status.active.store(false, Ordering::SeqCst);
    // Even a saturated pool cannot delay revocation admission into SQL work.
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(fixture.pool.get_for_test().await.unwrap());
    }
    let refusal = tokio::time::timeout(
        Duration::from_secs(30),
        task.client
            .invoke_action(&binding, &request, &key("task-create")),
    )
    .await
    .expect("revoked authority is checked before waiting for PostgreSQL")
    .unwrap_err();
    assert_eq!(
        refusal.problem_code(),
        Some(BRegProblemCode::PreconditionFailed)
    );
    drop(held);
    assert_eq!(count().await, 1);
    drop(task);
    drop(sibling);
    fixture.finish().await;
}

/// A grant whose signed `identity` names one jurisdiction reads only records of
/// that jurisdiction, because the profile authors a row boundary on that key.
/// A record of another jurisdiction is concealed, not disclosed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn task_record_read_is_bound_to_the_grant_identity_by_the_profile_row_boundary() {
    let registry = registry();
    let idp = MockIdp::start().await;
    let audience = "urn:example:breg";
    let mut verifier = oidc_verifier_config(idp.issuer(), vec![audience.into()]);
    verifier.allowed_clients = vec!["agent-client".into()];
    let auth = RegistryAuthenticator::new(
        &registry,
        verifier,
        Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        )),
        AuthorityClaimConfig::new("registry_principal", Some("registry_purpose".into()))
            .with_trusted_actors(BTreeMap::from([(
                "agent-client".into(),
                "00000000-0000-4000-8000-0000000000aa".into(),
            )])),
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = json!({"aud":audience,"sub":"author","azp":"agent-client","registry_principal":"author",
        "registry_actor_kind":"agent","registry_purpose":"directory-administration","scope":"contact:create",
        "registry_grant_id":"00000000-0000-4000-8000-000000000001","registry_approver":"h:approver",
        "registry_grant_source_issuer":"https://casework.example","registry_grant_client":"agent-client",
        "registry_grant_resource":audience,"registry_grant_exp":now+600,"exp":now+900,
        "registry_grant_bounds":{"type":"breg","permissions":[{"collection":"contacts","operations":["get"]}]},
        "identity":{"jurisdiction":"zone-a"},"jurisdiction":"zone-b"});
    let editor = |zone: &str| {
        VerifiedRequestClaims::authenticated(
            "registry_principal",
            "editor",
            BTreeSet::from(["registry:directory:write".into()]),
            Some("directory-administration".into()),
            BTreeMap::from([(
                "jurisdiction".into(),
                VerifiedClaimValue::direct_string(zone).unwrap(),
            )]),
        )
        .unwrap()
    };
    let fixture = client_http::ClientFixture::start(registry, editor("zone-a")).await;
    let create = |zone: &'static str, label: &'static str| {
        let editor_client = fixture.client_for(editor(zone));
        async move {
            let editor_client = editor_client.await;
            let contract = editor_client
                .client
                .registry_contract(Some("directory-editor"))
                .await
                .unwrap();
            let BRegDirectWrite::Create(binding) = contract
                .value
                .select_direct_write("records.contact.create", "directory-editor")
                .unwrap()
            else {
                panic!("records.contact.create is a create binding")
            };
            let Value::Object(data) =
                json!({"name":label,"email":"private@example.test","jurisdiction":zone})
            else {
                unreachable!("create payload is an object")
            };
            editor_client
                .client
                .create_record(
                    &binding,
                    &BRegCreateRequest::new(data).unwrap(),
                    &key(&format!("create-{zone}")),
                    BRegRecordFormat::Json,
                )
                .await
                .unwrap()
                .value
                .data
                .record_id
                .clone()
        }
    };
    let own = create("zone-a", "Zone A contact").await;
    let other = create("zone-b", "Zone B sentinel").await;
    let task = fixture
        .client_for(auth.authenticate(&idp.mint_token(token)).await.unwrap())
        .await;
    let options = registry_breg_client::BRegRecordOptions::default()
        .access_profile("task-creator")
        .unwrap();
    let read = task
        .client
        .get_record("contacts", &own, &options)
        .await
        .unwrap();
    assert!(serde_json::to_string(&read.value)
        .unwrap()
        .contains("Zone A contact"));
    let error = task
        .client
        .get_record("contacts", &other, &options)
        .await
        .unwrap_err();
    assert_eq!(
        error.problem_code(),
        Some(BRegProblemCode::ResourceNotFound),
        "{error:?}"
    );
    assert!(
        !format!("{error:?}").contains("Zone B sentinel"),
        "a refused read discloses no field"
    );
    let entries = fixture.audit_capture.entries();
    let records = entries
        .iter()
        .filter_map(|entry| entry.get("record"))
        .collect::<Vec<_>>();
    let terminal_reads = |outcome: &str, count: u64| {
        records
            .iter()
            .filter(|record| {
                record["operationId"] == "records.contact.get"
                    && record["selectedAccessProfile"] == "task-creator"
                    && record["phase"] == "terminal"
                    && record["outcome"] == outcome
                    && record["resultCount"] == count
            })
            .count()
    };
    assert_eq!(terminal_reads("returned", 1), 1, "own-jurisdiction read");
    assert_eq!(
        terminal_reads("empty", 0),
        1,
        "other-jurisdiction read audit"
    );
    assert!(!serde_json::to_string(&entries)
        .unwrap()
        .contains("Zone B sentinel"));
    drop(task);
    fixture.finish().await;
}

/// A deployment whose direct tokens carry their purpose in `request_purpose`.
/// A task-grant token carries only the grant's fixed `registry_purpose`.
fn request_purpose_authenticator(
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
        AuthorityClaimConfig::new("registry_principal", Some("request_purpose".into()))
            .with_trusted_actors(BTreeMap::from([(
                "agent-client".into(),
                "00000000-0000-4000-8000-0000000000aa".into(),
            )])),
    )
    .unwrap()
}

fn grant_token_without_request_purpose(permissions: Value) -> Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    json!({"aud":"urn:example:breg","sub":"author","azp":"agent-client","registry_principal":"author",
        "registry_actor_kind":"agent","registry_purpose":"directory-administration","scope":"contact:create",
        "registry_grant_id":"00000000-0000-4000-8000-000000000011","registry_approver":"h:approver",
        "registry_grant_source_issuer":"https://casework.example","registry_grant_client":"agent-client",
        "registry_grant_resource":"urn:example:breg","registry_grant_exp":now+600,"exp":now+900,
        "registry_grant_bounds":{"type":"breg","permissions":permissions},
        "identity":{"jurisdiction":"zone-a"}})
}

fn directory_editor() -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        "editor",
        BTreeSet::from(["registry:directory:write".into()]),
        Some("directory-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string("zone-a").unwrap(),
        )]),
    )
    .unwrap()
}

/// The request purpose of a task-grant Action is the verified grant's
/// purpose, so a deployment whose direct purpose claim is another name still
/// serves the grant token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn task_action_purpose_comes_from_the_grant_when_direct_purpose_is_another_claim() {
    let registry = registry();
    let idp = MockIdp::start().await;
    let auth = request_purpose_authenticator(&registry, &idp);
    let caller = auth
        .authenticate(&idp.mint_token(grant_token_without_request_purpose(
            json!([{"collection":"action:create-contact","operations":["invoke"]}]),
        )))
        .await
        .unwrap();
    let status = Arc::new(Status {
        active: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    let checker = status.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        registry,
        directory_editor(),
        move |mutations| mutations.with_task_status(checker),
    )
    .await;
    let task = fixture.client_for(caller).await;
    let metadata = task
        .client
        .registry_contract(Some("task-creator"))
        .await
        .unwrap();
    let binding = metadata
        .value
        .select_action("create-contact", "task-creator")
        .unwrap();
    let input =
        json!({"name":"Institution","email":"directory@example.test","jurisdiction":"zone-a"})
            .as_object()
            .unwrap()
            .clone();
    let request = BRegActionInvocationRequest::new(&binding, input, None).unwrap();
    task.client
        .invoke_action(&binding, &request, &key("grant-purpose-invoke"))
        .await
        .unwrap();
    assert_eq!(status.calls.load(Ordering::SeqCst), 1);
    let entries = fixture.audit_capture.entries();
    assert!(
        entries
            .iter()
            .filter_map(|entry| entry.get("record"))
            .any(
                |record| record["operationId"] == "actions.create-contact.invoke"
                    && record["authorization"]["grantPseudonym"].is_string()
                    && record["purposePresent"] == true
            ),
        "the Action audit records the grant's verified purpose: {entries:?}"
    );
    drop(task);
    fixture.finish().await;
}

/// A record read under a task grant is for the grant's purpose. The subject
/// access log records that verified purpose, not a value from the
/// deployment's direct purpose claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn task_record_read_purpose_comes_from_the_grant_and_is_logged() {
    let mut registry_source: Value = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    registry_source["recordTypes"]["contact"]["accessLog"] = json!({"subjectField":"jurisdiction"});
    registry_source["accessProfiles"].as_object_mut().unwrap().insert("task-reader".to_owned(), json!({"actorKind":"agent",
        "requesterClients":["agent-client"],"principalClaim":"registry_principal","requiredScopes":["contact:create"],
        "requiredPurposes":["directory-administration"],"taskGrant":{"sourceIssuer":"https://casework.example"},
        "permissions":{"records":[{"recordType":"contact","operations":["get"],"readableFields":["name","email","jurisdiction"],
            "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}]}}));
    let registry = compile_project(
        &parse_project_json(&serde_json::to_vec(&registry_source).unwrap()).unwrap(),
        &[],
        CompileProfile::Authoring,
    )
    .unwrap();
    let idp = MockIdp::start().await;
    let auth = request_purpose_authenticator(&registry, &idp);
    let fixture = client_http::ClientFixture::start(registry, directory_editor()).await;
    let contract = fixture
        .http
        .client
        .registry_contract(Some("directory-editor"))
        .await
        .unwrap();
    let BRegDirectWrite::Create(create) = contract
        .value
        .select_direct_write("records.contact.create", "directory-editor")
        .unwrap()
    else {
        panic!("records.contact.create is a create binding")
    };
    let Value::Object(data) =
        json!({"name":"Zone A contact","email":"private@example.test","jurisdiction":"zone-a"})
    else {
        unreachable!("create payload is an object")
    };
    let id = fixture
        .http
        .client
        .create_record(
            &create,
            &BRegCreateRequest::new(data).unwrap(),
            &key("grant-purpose-create"),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap()
        .value
        .data
        .record_id
        .clone();
    let task = fixture
        .client_for(
            auth.authenticate(&idp.mint_token(grant_token_without_request_purpose(
                json!([{"collection":"contacts","operations":["get"]}]),
            )))
            .await
            .unwrap(),
        )
        .await;
    let options = registry_breg_client::BRegRecordOptions::default()
        .access_profile("task-reader")
        .unwrap();
    let read = task
        .client
        .get_record("contacts", &id, &options)
        .await
        .unwrap();
    assert!(serde_json::to_string(&read.value)
        .unwrap()
        .contains("Zone A contact"));
    let purposes = fixture
        .database
        .admin
        .query(
            "SELECT purpose FROM registry_internal.registry_subject_access_log
             WHERE access_profile='task-reader'",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get::<_, Option<String>>(0))
        .collect::<Vec<_>>();
    assert_eq!(purposes, vec![Some("directory-administration".to_owned())]);
    drop(task);
    fixture.finish().await;
}

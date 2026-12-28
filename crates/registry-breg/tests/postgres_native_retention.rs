// SPDX-License-Identifier: Apache-2.0
//! Native Proposal operator retention, shared blobs, and deletion tombstones.
#![cfg(feature = "postgres-test")]
#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/maintenance_cli.rs"]
mod maintenance_cli;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;
#[path = "support/proposal_review_authority.rs"]
mod proposal_review_authority;

use axum::{
    body::{Body, Bytes},
    extract::{OriginalUri, State},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use registry_breg::{
    api::{VerifiedClaimValue, VerifiedRequestClaims},
    attachment_storage::AttachmentStorage,
    compiler::{compile_project, CompileProfile},
    contract::parse_project_json,
    runtime_config::{parse_runtime_config, RUNTIME_CONFIG_API_VERSION, RUNTIME_CONFIG_KIND},
};
use registry_breg_client::{
    BRegActionInvocationRequest, BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey,
    BRegRecordFormat,
};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

fn claims(subject: &str, jurisdiction: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "sub",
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
fn key(value: &str) -> BRegIdempotencyKey {
    BRegIdempotencyKey::parse(value).unwrap()
}
fn map(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}
fn registry_source(automatic: bool) -> Value {
    let source = json!({"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
        "project":{"id":"proposal-test","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://proposal.example.test"},
        "datasets":{"directory": {}},
        "recordTypes":{"target": {"primaryDataset":"directory","route":"targets","mutationMode":"mutable",
            "mutationPolicy":{"patch":"proposal-required"},
            "fields":[{"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"}]}},
        "actions":{"correct-name": {"execution":{"mode":"proposal","proposal":{
            "review":{"type":"none"},"application":if automatic{json!({"mode":"automatic","maximumAttempts":3})}else{json!({"mode":"manual"})},
            "retention":{"mode":"operator-erase"},"attachments":[{"id":"support","required":false,"maximumBytes":4096,
                "contentTypes":["text/plain"],"classification":"restricted"}]}},
            "inputs":[{"id":"target","type":"reference","target":"target","required":true,"classification":"internal"},
                {"id":"value","type":"string","required":true,"maximumLength":64,"classification":"internal"}],
            "commitGuards":{"targets":[{"input":"target","revision":"unchanged"}]},
            "plan":{"type":"fixed","effects":[{"id":"name","target":{"fromInput":"target"},"operation":"patch","set":{"name":{"fromInput":"value"}}}]}}},
        "accessProfiles":{"clerk": {"default":true,"principalClaim":"sub","requiredScopes":["proposal:manage"],
            "requiredPurposes":["registry-administration"],"permissions":{
                "records":[{"recordType":"target","operations":["create","get","list"],"readableFields":["name","jurisdiction"],
                    "writableFields":["name","jurisdiction"],"rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}],
                "actions":[{"action":"correct-name","operations":["start"],"targets":[{"recordType":"target",
                    "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}]}],
                "proposals":[{"action":"correct-name","operations":["get","list","edit","submit","revise","rebase","retry","cancel","apply"],
                    "party":"owner","readableInputs":["target","value"],"readableAttachments":["support"],"writableAttachments":["support"],"targets":[{"recordType":"target",
                    "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}]}]}}}});
    source
}
fn compile(source: Value) -> registry_breg::CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).expect("standalone Proposal compiles")
}
fn registry(automatic: bool) -> registry_breg::CompiledRegistry {
    compile(registry_source(automatic))
}

async fn start(
    fixture: &client_http::ClientFixture,
    value: &str,
    key_name: &str,
) -> registry_breg_client::BRegProposal {
    let client = &fixture.http.client;
    let metadata = client.registry_contract(Some("clerk")).await.unwrap();
    let BRegDirectWrite::Create(create) = metadata
        .value
        .select_direct_write("records.target.create", "clerk")
        .unwrap()
    else {
        panic!("create");
    };
    let record = client
        .create_record(
            &create,
            &BRegCreateRequest::new(map(json!({"name":"Before","jurisdiction":"zone-a"}))).unwrap(),
            &key(&format!("{key_name}-record")),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    let action = metadata
        .value
        .select_action("correct-name", "clerk")
        .unwrap();
    let input = BRegActionInvocationRequest::new(
        &action,
        map(json!({"target":record.value.data.record_id,"value":value})),
        None,
    )
    .unwrap();
    client
        .start_proposal(&action, &input, &key(key_name))
        .await
        .unwrap()
        .value
}

fn valid_runtime(secret_root: &Path, package_root: &Path) -> String {
    let audit_path = secret_root
        .with_file_name("audit")
        .join("audit.jsonl")
        .display()
        .to_string();
    format!(
        r#"
apiVersion: {api_version}
kind: {kind}
listener:
  bind: 127.0.0.1:8080
  tlsTermination: loopback-plaintext
identity:
  environment: production
  instanceId: registry-primary
  databaseId: registry-db
secretProviders:
  environment: {{}}
  file:
    root: {secret_root}
database:
  runtimeUrlRef: secret:env/BREG_RUNTIME_CONFIG_DATABASE_URL
  migrationUrlRef: secret:env/BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL
  pool:
    maximumConnections: 4
    waitTimeoutMilliseconds: 1000
    createTimeoutMilliseconds: 1000
    recycleTimeoutMilliseconds: 1000
  roles:
    migration: registry_migration
    runtime: registry_runtime
package:
  root: {package_root}
authentication:
  oidc:
    issuers:
      primary:
        issuer: https://issuer.example
        audience: urn:breg:test
        allowedAlgorithm: EdDSA
        accessTokenType: JWT
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: [registry-client]
        revokedKeyIds: [denied-kid]
        maximumTokenLifetimeSeconds: 300
        leewayMilliseconds: 60000
        jwksCache:
          cacheTtlSeconds: 600
          negativeCacheTtlSeconds: 60
          refreshCooldownSeconds: 30
          maximumDocumentBytes: 65536
          attemptTimeoutMilliseconds: 5000
          outageToleranceSeconds: 900
  authorityClaims:
    principal: registry_principal
    purpose: registry_purpose
audit:
  hashKeyRef: secret:file/audit-key
  path: {audit_path}
  retentionDays: 90
cursor:
  secretRef: secret:file/cursor-key
  maximumAgeSeconds: 300
destinations:
  hooks: {{}}
operationalTimeouts:
  httpRequestMilliseconds: 10000
  shutdownGraceMilliseconds: 30000
  recordLockMilliseconds: 5000
  migrationLockMilliseconds: 30000
  migrationStatementMilliseconds: 60000
"#,
        api_version = RUNTIME_CONFIG_API_VERSION,
        kind = RUNTIME_CONFIG_KIND,
        secret_root = secret_root.display(),
        package_root = package_root.display(),
    )
}

#[derive(Default)]
struct Objects {
    bytes: tokio::sync::Mutex<BTreeMap<String, Vec<u8>>>,
    requests: AtomicUsize,
    puts: AtomicUsize,
    deletes: AtomicUsize,
    // 1 unavailable, 2 corrupt body, 3 short body, 4 interrupted upload.
    mode: AtomicUsize,
}
async fn object_request(
    State(state): State<Arc<Objects>>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    body: Bytes,
) -> Response {
    state.requests.fetch_add(1, Ordering::SeqCst);
    let mode = state.mode.load(Ordering::SeqCst);
    if mode == 1 {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if uri.query().is_some() {
        return (
            StatusCode::OK,
            "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"/>",
        )
            .into_response();
    }
    let path = uri.path().to_owned();
    match method {
        Method::PUT => {
            state.puts.fetch_add(1, Ordering::SeqCst);
            state.bytes.lock().await.insert(path, body.to_vec());
            if mode == 4 {
                std::future::pending::<()>().await;
            }
            StatusCode::OK.into_response()
        }
        Method::DELETE => {
            state.deletes.fetch_add(1, Ordering::SeqCst);
            state.bytes.lock().await.remove(&path);
            StatusCode::NO_CONTENT.into_response()
        }
        Method::GET => match state.bytes.lock().await.get(&path).cloned() {
            None => StatusCode::NOT_FOUND.into_response(),
            Some(mut bytes) => {
                if mode == 2 && !bytes.is_empty() {
                    bytes[0] ^= 1;
                }
                if mode == 3 {
                    bytes.pop();
                }
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::from(bytes))
                    .unwrap()
            }
        },
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}
struct S3Fixture {
    state: Arc<Objects>,
    storage: AttachmentStorage,
    _secrets: tempfile::TempDir,
    server: tokio::task::JoinHandle<()>,
}
impl S3Fixture {
    async fn new() -> Self {
        let state = Arc::new(Objects::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .fallback(object_request)
            .with_state(state.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let secrets = tempfile::Builder::new()
            .prefix("breg-synthetic-s3-")
            .tempdir()
            .unwrap();
        for (name, bytes) in [
            ("access", b"synthetic-access".as_slice()),
            ("key", b"synthetic-test-secret".as_slice()),
            ("verifier", b"synthetic-verifier".as_slice()),
        ] {
            let path = secrets.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        let raw = format!(
            "{}\nattachmentStorage:\n  type: s3\n  url: {endpoint}\n  bucket: synthetic-proposal\n  region: us-east-1\n  accessKeyIdRef: secret:file/access\n  secretAccessKeyRef: secret:file/key\n  attemptTimeoutMilliseconds: 2000\nattachmentVerification:\n  type: http\n  url: {endpoint}/verify\n  policyId: synthetic-policy\n  authorizationRef: secret:file/verifier\n",
            valid_runtime(secrets.path(), secrets.path())
        );
        let config = parse_runtime_config(
            &raw,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Default,
            },
        )
        .unwrap();
        let storage = config
            .activate_attachment_storage("proposal-test")
            .await
            .unwrap();
        Self {
            state,
            storage,
            _secrets: secrets,
            server,
        }
    }
}
impl Drop for S3Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}
fn assert_operator_audit_identity(fixture: &client_http::ClientFixture) {
    for entry in fixture.database.activation_audit_entries() {
        if matches!(
            entry["schema"].as_str(),
            Some("breg-audit/v3" | "breg-attachment-cleanup-audit/v2")
        ) {
            assert_eq!(
                entry["record"]["activationId"],
                fixture.identity.activation_id
            );
            assert!(entry["record"].get("packageRevision").is_none());
        }
    }
}

fn cleanup(
    fixture: &client_http::ClientFixture,
    storage: AttachmentStorage,
) -> registry_breg::proposal_retention::ProposalRetentionOperatorService {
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
    .with_attachment_storage_for_test(storage)
}
async fn applied(
    fixture: &client_http::ClientFixture,
    suffix: &str,
) -> registry_breg_client::BRegProposal {
    let draft = start(fixture, "After", &format!("{suffix}-start")).await;
    let client = &fixture.http.client;
    let uploaded = client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            b"shared-synthetic-content",
            &key(&format!("{suffix}-upload")),
        )
        .await
        .unwrap()
        .value;
    let submit = client
        .prepare_proposal(
            &uploaded,
            "submit",
            json!({}),
            &key(&format!("{suffix}-submit")),
        )
        .unwrap();
    let submitted = client.execute_proposal(&submit).await.unwrap().value;
    let apply = client
        .prepare_proposal(
            &submitted,
            "apply",
            json!({"submissionVersion":1,"effectDigest":submitted.effect_digest().unwrap()}),
            &key(&format!("{suffix}-apply")),
        )
        .unwrap();
    client.execute_proposal(&apply).await.unwrap().value
}
fn scope(
    proposal: &registry_breg_client::BRegProposal,
) -> registry_breg::proposal_retention::ProposalDetailErasureScope<'static> {
    registry_breg::proposal_retention::ProposalDetailErasureScope {
        action_id: "correct-name",
        proposal_id: uuid::Uuid::parse_str(proposal.id()).unwrap(),
        submission_version: 1,
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_attachment_bytes_survive_until_the_last_native_proposal_erasure() {
    let fixture =
        client_http::ClientFixture::start(registry(false), claims("author", "zone-a")).await;
    let first = applied(&fixture, "first").await;
    let second = applied(&fixture, "second").await;
    let count = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*)::bigint FROM registry_internal.registry_attachment_blobs",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(count.get::<_, i64>(0), 1, "same content shares one blob");
    let operator = cleanup(&fixture, AttachmentStorage::Database);
    assert_eq!(
        operator
            .erase(scope(&first))
            .await
            .unwrap()
            .erasure
            .attachment_references,
        1
    );
    assert!(fixture
        .http
        .client
        .download_proposal_attachment(&first, "support")
        .await
        .is_err());
    let erased = fixture
        .http
        .client
        .read_proposal(&first)
        .await
        .unwrap()
        .value;
    assert_eq!(
        erased.state(),
        registry_breg_client::BRegProposalState::Applied
    );
    assert!(erased.effect_digest().is_none());
    assert!(erased.application_status().is_none());
    assert!(
        erased.application().is_none(),
        "erased evidence cannot settle a frozen-submission observation"
    );
    assert_eq!(
        fixture
            .http
            .client
            .download_proposal_attachment(&second, "support")
            .await
            .unwrap()
            .value
            .as_bytes(),
        b"shared-synthetic-content"
    );
    assert_eq!(
        operator
            .erase(scope(&second))
            .await
            .unwrap()
            .erasure
            .attachment_references,
        1
    );
    let count = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*)::bigint FROM registry_internal.registry_attachment_blobs",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(count.get::<_, i64>(0), 0);
    assert_operator_audit_identity(&fixture);
    fixture.finish().await;
}
// This HTTP fixture injects admitted claims without bearer authentication and
// therefore has no human-identity provenance. Seed only this optional retained
// copy before delivery; production identity admission has its own signed tests.
async fn seed_retention_initiator(
    fixture: &client_http::ClientFixture,
    proposal: &registry_breg_client::BRegProposal,
) {
    let id = uuid::Uuid::parse_str(proposal.id()).unwrap();
    let value: Value=fixture.database.admin.query_one("SELECT create_request FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1",&[&id]).await.unwrap().get(0);
    let mut request: registry_review_client::ReviewCreateRequest =
        serde_json::from_value(value).unwrap();
    request.initiator = Some(registry_review_client::HumanIdentity {
        issuer: "https://retention-issuer.example.test".into(),
        principal_claim: "sub".into(),
        subject: "retention-initiator-canary".into(),
    });
    request.check().unwrap();
    let digest =
        registry_review_client::submission_digest("proposal-producer", "proposal-test", &request)
            .unwrap();
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET create_request=$2,expected_submission_digest=$3 WHERE proposal_id=$1",&[&id,&json!(request),&digest.as_str()]).await.unwrap();
}

#[tokio::test]
async fn retained_review_preflight_requires_an_initiator_claim_binding() {
    use registry_breg::review_store::verify_retained_bindings;

    let policy =
        json!({"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))});
    let authority = proposal_review_authority::LocalAuthority::start(
        serde_json::from_value(policy.clone()).unwrap(),
    )
    .await;
    let mut source = registry_source(false);
    source["reviewAuthorities"] =
        json!({"local-review": {"protocol":"id.registrystack.org/protocols/review/v1"}});
    source["actions"]["correct-name"]["execution"]["proposal"]["review"] = json!({
        "type":"required","authority":"local-review","source":"proposal-test","policy":policy
    });
    let configured = authority.registry.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(source),
        claims("clerk", "zone-a"),
        move |mutations| {
            mutations.with_proposal_review_substitute_for_test(configured.clone(), configured)
        },
    )
    .await;
    let client = &fixture.http.client;
    let draft = start(&fixture, "upgrade-test", "upgrade-start").await;
    let submit = client
        .prepare_proposal(&draft, "submit", json!({}), &key("upgrade-submit"))
        .unwrap();
    let submitted = client.execute_proposal(&submit).await.unwrap().value;
    let id = uuid::Uuid::parse_str(submitted.id()).unwrap();
    verify_retained_bindings(&fixture.pool, &fixture.registry, Some(&authority.registry))
        .await
        .expect("a request without a named initiator can be resumed");

    seed_retention_initiator(&fixture, &submitted).await;
    verify_retained_bindings(&fixture.pool, &fixture.registry, Some(&authority.registry))
        .await
        .expect("the current claim binding can be resumed");
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
         SET create_request = create_request #- '{initiator,principalClaim}'
         WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap();
    let error =
        verify_retained_bindings(&fixture.pool, &fixture.registry, Some(&authority.registry))
            .await
            .expect_err("the preflight refuses a retained request from the previous release");
    assert!(error.to_string().contains("previous release"));
    let state = fixture.database.admin.query_one(
        "SELECT state, attempt_count FROM registry_internal.registry_proposal_review_submissions
         WHERE proposal_id=$1",
        &[&id],
    ).await.unwrap();
    assert_eq!(state.get::<_, String>(0), "pending");
    assert_eq!(state.get::<_, i32>(1), 0);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_erasure_reports_sensitive_copies_and_preserves_only_bounded_review_recovery() {
    use registry_breg::review_store::run_review_authority_once_for_test;
    let policy =
        json!({"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))});
    let authority = proposal_review_authority::LocalAuthority::start(
        serde_json::from_value(policy.clone()).unwrap(),
    )
    .await;
    let mut source = registry_source(false);
    source["reviewAuthorities"] =
        json!({"local-review": {"protocol":"id.registrystack.org/protocols/review/v1"}});
    source["actions"]["correct-name"]["execution"]["proposal"]["review"] = json!({"type":"required","authority":"local-review","source":"proposal-test","policy":policy});
    let configured = authority.registry.clone();
    let human = VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        "retention-initiator-canary",
        BTreeSet::from(["proposal:manage".into()]),
        Some("registry-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string("zone-a").unwrap(),
        )]),
        registry_platform_oidc::ActorKind::Human,
    )
    .unwrap();
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(source),
        human,
        move |mutations| {
            mutations.with_proposal_review_substitute_for_test(configured.clone(), configured)
        },
    )
    .await;
    let client = &fixture.http.client;
    let operator = cleanup(&fixture, AttachmentStorage::Database);
    let draft = start(&fixture, "retention-value-canary", "scope-start").await;
    let uploaded = client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            b"retention-attachment-canary",
            &key("scope-upload"),
        )
        .await
        .unwrap()
        .value;
    let submit = client
        .prepare_proposal(&uploaded, "submit", json!({}), &key("scope-submit"))
        .unwrap();
    let submitted = client.execute_proposal(&submit).await.unwrap().value;
    seed_retention_initiator(&fixture, &submitted).await;
    assert!(run_review_authority_once_for_test(
        &fixture.pool,
        &authority.registry,
        &fixture.mutations
    )
    .await
    .unwrap());
    assert!(run_review_authority_once_for_test(
        &fixture.pool,
        &authority.registry,
        &fixture.mutations
    )
    .await
    .unwrap());
    assert_eq!(
        authority.counts().0,
        1,
        "loopback provider accepted the original request"
    );
    let current = client.read_proposal(&submitted).await.unwrap().value;
    let pinned_preview = operator.dry_run(scope(&current)).await.unwrap();
    assert_eq!(pinned_preview.proposal_state, "submitted");
    assert_eq!(pinned_preview.retention_mode, "operator-erase");
    assert!(pinned_preview.pinned);
    assert!(!pinned_preview.eligible_for_erasure);
    assert!(!pinned_preview.detail_erased);
    assert_eq!(pinned_preview.erasure.proposal_snapshots, 1);
    assert_eq!(pinned_preview.erasure.attachment_references, 1);
    assert!(fixture.database.activation_audit_entries().is_empty());
    assert_eq!(
        client
            .download_proposal_attachment(&current, "support")
            .await
            .unwrap()
            .value
            .as_bytes(),
        b"retention-attachment-canary"
    );
    assert_eq!(
        operator.erase(scope(&current)).await,
        Err(registry_breg::proposal_retention::ProposalRetentionError::ActiveDetailPinned)
    );
    let apply = client.prepare_proposal(&current,"apply",json!({"submissionVersion":1,"effectDigest":current.effect_digest().unwrap(),"reason":"retention-reason-canary"}),&key("scope-apply")).unwrap();
    let applied = client.execute_proposal(&apply).await.unwrap().value;
    let id = uuid::Uuid::parse_str(applied.id()).unwrap();
    // Seed the two optional stored copies without adding a separate task-grant
    // authorization journey. This test proves their retention scope only.
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_state SET action_title='retention-title-canary' WHERE proposal_id=$1",&[&id]).await.unwrap();
    fixture.database.admin.execute("INSERT INTO registry_internal.registry_proposal_task_authority (action_id,proposal_id,submission_version,binding) VALUES ('correct-name',$1,1,$2)",&[&id,&json!({"selectors":{"synthetic":"retention-selector-canary"}})]).await.unwrap();
    let detail_sql = "SELECT jsonb_build_object(
        'input',s.input,'title',s.action_title,'task',(SELECT binding FROM registry_internal.registry_proposal_task_authority WHERE proposal_id=s.proposal_id),'snapshot',p.snapshot,'targets',(SELECT jsonb_agg(jsonb_build_array(base_snapshot,after_snapshot)) FROM registry_internal.registry_proposal_targets WHERE proposal_id=s.proposal_id),
        'reason',(SELECT reason FROM registry_internal.registry_proposal_applications WHERE proposal_id=s.proposal_id),
        'request',r.create_request,'binding',r.accepted_binding,'result',(SELECT result FROM registry_internal.registry_proposal_review_results WHERE proposal_id=s.proposal_id))
        FROM registry_internal.registry_proposal_state s JOIN registry_internal.registry_proposal_submissions p USING(action_id,proposal_id,submission_version)
        JOIN registry_internal.registry_proposal_review_submissions r USING(action_id,proposal_id,submission_version) WHERE s.proposal_id=$1";
    let before: Value = fixture
        .database
        .admin
        .query_one(detail_sql, &[&id])
        .await
        .unwrap()
        .get(0);
    assert!(before["input"]
        .to_string()
        .contains("retention-value-canary"));
    assert!(before["snapshot"]
        .to_string()
        .contains("retention-value-canary"));
    assert!(before["targets"]
        .to_string()
        .contains("retention-value-canary"));
    assert_eq!(before["reason"], "retention-reason-canary");
    assert_eq!(before["title"], "retention-title-canary");
    assert!(before["task"]
        .to_string()
        .contains("retention-selector-canary"));
    assert!(before["request"]
        .to_string()
        .contains("retention-initiator-canary"));
    assert_ne!(before["binding"], json!({}));
    assert_ne!(before["result"], json!({}));
    let history_sql="SELECT jsonb_agg(to_jsonb(r) ORDER BY entity_id,record_id,record_revision) FROM registry_internal.registry_revisions r";
    let history_before: Value = fixture
        .database
        .admin
        .query_one(history_sql, &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(history_before.as_array().unwrap().len(), 2);
    assert!(history_before
        .as_array()
        .unwrap()
        .iter()
        .all(|row| !row["snapshot"].is_null()));
    let audit_before_preview = fixture.database.activation_audit_entries().len();
    let dry = operator.dry_run(scope(&applied)).await.unwrap();
    assert!(!dry.pinned);
    assert!(dry.eligible_for_erasure);
    assert!(!dry.detail_erased);
    assert_eq!(dry.erasure.proposal_snapshots, 1);
    assert_eq!(dry.erasure.target_snapshots, 1);
    assert_eq!(dry.erasure.draft_inputs, 1);
    assert_eq!(dry.erasure.application_reasons, 1);
    assert_eq!(dry.erasure.attachment_references, 1);
    assert_eq!(dry.erasure.review_submission_requests, 1);
    assert_eq!(dry.erasure.review_accepted_bindings, 1);
    assert_eq!(dry.erasure.review_result_payloads, 1);
    assert!(dry.erasure.idempotency_results >= 3);
    assert_eq!(
        fixture.database.activation_audit_entries().len(),
        audit_before_preview
    );
    let after_preview: Value = fixture
        .database
        .admin
        .query_one(detail_sql, &[&id])
        .await
        .unwrap()
        .get(0);
    assert_eq!(after_preview, before);
    assert_eq!(
        client
            .download_proposal_attachment(&applied, "support")
            .await
            .unwrap()
            .value
            .as_bytes(),
        b"retention-attachment-canary"
    );
    let erased = operator.erase(scope(&applied)).await.unwrap();
    assert_eq!(
        erased.erasure, dry.erasure,
        "dry-run and committed report count the same scope"
    );
    assert_eq!(
        fixture.database.activation_audit_entries().len(),
        audit_before_preview + 2
    );
    let remaining = fixture.database.admin.query_one("SELECT
        s.input IS NULL AND s.action_title IS NULL,
        p.snapshot IS NULL,
        NOT EXISTS(SELECT 1 FROM registry_internal.registry_proposal_targets WHERE proposal_id=$1 AND (base_snapshot IS NOT NULL OR after_snapshot IS NOT NULL)),
        NOT EXISTS(SELECT 1 FROM registry_internal.registry_idempotency i JOIN registry_internal.registry_proposal_idempotency_links l USING(key_reference) WHERE l.proposal_id=$1 AND i.response_body IS NOT NULL),
        NOT EXISTS(SELECT 1 FROM registry_internal.registry_proposal_applications WHERE proposal_id=$1 AND reason IS NOT NULL),
        NOT EXISTS(SELECT 1 FROM registry_internal.registry_proposal_attachments WHERE proposal_id=$1 AND (erased_at IS NULL OR uploaded_at IS NOT NULL OR uploaded_by IS NOT NULL)),
        r.create_request='{}'::jsonb AND r.accepted_binding='{}'::jsonb,
        NOT EXISTS(SELECT 1 FROM registry_internal.registry_proposal_review_results WHERE proposal_id=$1 AND result<>'{}'::jsonb),
        NOT EXISTS(SELECT 1 FROM registry_internal.registry_attachment_blobs),
        NOT EXISTS(SELECT 1 FROM registry_internal.registry_proposal_task_authority WHERE proposal_id=$1)
        FROM registry_internal.registry_proposal_state s JOIN registry_internal.registry_proposal_submissions p USING(action_id,proposal_id,submission_version)
        JOIN registry_internal.registry_proposal_review_submissions r USING(action_id,proposal_id,submission_version) WHERE s.proposal_id=$1",&[&id]).await.unwrap();
    for column in 0..10 {
        assert!(
            remaining.get::<_, bool>(column),
            "sensitive copy {column} erased"
        );
    }
    assert!(
        client.execute_proposal(&apply).await.is_err(),
        "spent Apply receipt cannot reexecute after erasure"
    );
    let history_after: Value = fixture
        .database
        .admin
        .query_one(history_sql, &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        history_after, history_before,
        "Proposal detail erasure preserves exact Record history bytes and metadata"
    );
    assert_eq!(
        operator.dry_run(scope(&applied)).await.unwrap().erasure,
        Default::default()
    );

    // Cancellation is locally terminal while the accepted remote Review is
    // unresolved. Only its exact recovery material survives detail erasure.
    authority.set_results_unavailable(true);
    let draft = start(&fixture, "recovery-value-canary", "bounded-start").await;
    let submit = client
        .prepare_proposal(&draft, "submit", json!({}), &key("bounded-submit"))
        .unwrap();
    let submitted = client.execute_proposal(&submit).await.unwrap().value;
    seed_retention_initiator(&fixture, &submitted).await;
    let id = uuid::Uuid::parse_str(submitted.id()).unwrap();
    assert!(run_review_authority_once_for_test(
        &fixture.pool,
        &authority.registry,
        &fixture.mutations
    )
    .await
    .unwrap());
    let recovery_sql = "SELECT create_request,accepted_binding,recovery_deadline-created_at FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1";
    let recovery = fixture
        .database
        .admin
        .query_one(recovery_sql, &[&id])
        .await
        .unwrap();
    let original_request: Value = recovery.get(0);
    let original_binding: Value = recovery.get(1);
    assert!(original_request
        .to_string()
        .contains("retention-initiator-canary"));
    let bounded: bool = fixture.database.admin.query_one("SELECT recovery_deadline=created_at+interval '7 days' FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1",&[&id]).await.unwrap().get(0);
    assert!(bounded, "configured recovery horizon is durable");
    let cancel = client
        .prepare_proposal(&submitted, "cancel", json!({}), &key("bounded-cancel"))
        .unwrap();
    let cancelled = client.execute_proposal(&cancel).await.unwrap().value;
    let dry = operator.dry_run(scope(&cancelled)).await.unwrap();
    assert_eq!(dry.erasure.review_submission_requests, 0);
    assert_eq!(dry.erasure.review_accepted_bindings, 0);
    assert!(dry.erasure.proposal_snapshots > 0);
    assert_eq!(
        operator.erase(scope(&cancelled)).await.unwrap().erasure,
        dry.erasure
    );
    let preserved = fixture
        .database
        .admin
        .query_one(recovery_sql, &[&id])
        .await
        .unwrap();
    assert_eq!(preserved.get::<_, Value>(0), original_request);
    assert_eq!(preserved.get::<_, Value>(1), original_binding);
    assert!(original_request.to_string().len() <= 98304);
    assert!(original_binding.to_string().len() <= 8192);
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_review_submissions SET recovery_deadline=clock_timestamp()-interval '1 second',lease_until=NULL WHERE proposal_id=$1",&[&id]).await.unwrap();
    assert!(run_review_authority_once_for_test(
        &fixture.pool,
        &authority.registry,
        &fixture.mutations
    )
    .await
    .unwrap());
    let expired = fixture.database.admin.query_one("SELECT state,last_error_code FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1",&[&id]).await.unwrap();
    assert_eq!(expired.get::<_, String>(0), "failed");
    assert_eq!(expired.get::<_, String>(1), "cancellation-recovery-expired");
    let dry = operator.dry_run(scope(&cancelled)).await.unwrap();
    assert_eq!(dry.erasure.review_submission_requests, 1);
    assert_eq!(dry.erasure.review_accepted_bindings, 1);
    assert_eq!(
        operator.erase(scope(&cancelled)).await.unwrap().erasure,
        dry.erasure
    );
    let after = fixture
        .database
        .admin
        .query_one(recovery_sql, &[&id])
        .await
        .unwrap();
    assert_eq!(after.get::<_, Value>(0), json!({}));
    assert_eq!(after.get::<_, Value>(1), json!({}));
    assert_operator_audit_identity(&fixture);
    fixture.finish().await;
}

/// Begin a transaction on its own connection that holds the Registry lock,
/// as an erasure whose COMMIT is still in flight. Returns the client, its
/// connection task and its transaction id.
async fn hold_registry_lock(
    fixture: &client_http::ClientFixture,
) -> (tokio_postgres::Client, tokio::task::JoinHandle<()>, String) {
    let key = registry_breg::postgres::RegistryLockKey::derive(fixture.registry.registry_id())
        .unwrap()
        .get();
    let (client, task) = fixture.database.connect_admin().await;
    client.batch_execute("BEGIN").await.unwrap();
    client
        .execute("SELECT pg_advisory_xact_lock($1)", &[&key])
        .await
        .unwrap();
    let transaction_id: String = client
        .query_one("SELECT pg_current_xact_id()::text", &[])
        .await
        .unwrap()
        .get(0);
    (client, task, transaction_id)
}

async fn hold_shared_registry_lock(fixture: &client_http::ClientFixture) {
    let key = registry_breg::postgres::RegistryLockKey::derive(fixture.registry.registry_id())
        .unwrap()
        .get();
    fixture.database.admin.batch_execute("BEGIN").await.unwrap();
    fixture
        .database
        .admin
        .execute("SELECT pg_advisory_xact_lock_shared($1)", &[&key])
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_list_and_preview_finish_beside_a_shared_holder() {
    let fixture =
        client_http::ClientFixture::start(registry(false), claims("author", "zone-a")).await;
    let proposal = applied(&fixture, "preview").await;
    let operator = cleanup(&fixture, AttachmentStorage::Database);
    hold_shared_registry_lock(&fixture).await;
    let (list, preview) = tokio::join!(
        operator.list(None, None, 10),
        operator.dry_run(scope(&proposal))
    );
    fixture
        .database
        .admin
        .batch_execute("COMMIT")
        .await
        .unwrap();
    assert!(list.is_ok() && preview.is_ok(), "{list:?}, {preview:?}");
    let page = list.unwrap();
    assert_eq!(page.proposals.len(), 1);
    assert!(page.proposals[0].eligible_for_erasure);
    assert!(preview.unwrap().eligible_for_erasure);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_list_and_preview_refuse_an_exclusive_holder() {
    use registry_breg::proposal_retention::ProposalRetentionError::MigrationLockHeld;
    let fixture =
        client_http::ClientFixture::start(registry(false), claims("author", "zone-a")).await;
    let proposal = applied(&fixture, "exclusive").await;
    let operator = cleanup(&fixture, AttachmentStorage::Database);
    let (client, task, _) = hold_registry_lock(&fixture).await;
    let (list, preview) = tokio::join!(
        operator.list(None, None, 10),
        operator.dry_run(scope(&proposal))
    );
    client.batch_execute("ROLLBACK").await.unwrap();
    drop(client);
    task.abort();
    assert_eq!(list, Err(MigrationLockHeld));
    assert_eq!(preview, Err(MigrationLockHeld));
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_erase_waits_for_a_shared_holder() {
    let fixture =
        client_http::ClientFixture::start(registry(false), claims("author", "zone-a")).await;
    let proposal = applied(&fixture, "erase").await;
    let operator = cleanup(&fixture, AttachmentStorage::Database);
    hold_shared_registry_lock(&fixture).await;
    let admin = &fixture.database.admin;
    let release = async {
        loop {
            let waiting: bool = admin
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype='advisory'
                    AND mode='ExclusiveLock' AND NOT granted
                    AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            if waiting {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        admin.batch_execute("COMMIT").await.unwrap();
    };
    let erase = operator.erase(scope(&proposal));
    tokio::pin!(erase);
    tokio::select! {
        result = &mut erase => panic!("erase finished while the shared lock was held: {result:?}"),
        () = release => {}
    }
    assert_eq!(erase.await.unwrap().erasure.proposal_snapshots, 1);
    fixture.finish().await;
}

/// Threat: an erasure whose COMMIT returned an error is recorded as this
/// invocation's erasure when a re-erase or a concurrent operator erased the
/// detail, or when a transaction id reused after a failover reports
/// committed. Enforcement: the read-back waits for the Registry lock, then
/// answers erased only when the erasure's own transaction committed and the
/// detail is erased, failed when it aborted, and unfinished otherwise.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unacknowledged_proposal_erasure_is_read_back_from_its_own_transaction() {
    let fixture =
        client_http::ClientFixture::start(registry(false), claims("author", "zone-a")).await;
    let proposal = applied(&fixture, "read-back").await;
    let operator = cleanup(&fixture, AttachmentStorage::Database);

    // A committed status while the detail is still held is unfinished.
    let (client, task, committed) = hold_registry_lock(&fixture).await;
    client.batch_execute("COMMIT").await.unwrap();
    drop(client);
    task.abort();
    assert_eq!(
        operator
            .read_back_erasure_for_test(scope(&proposal), &committed)
            .await,
        "unfinished"
    );

    // Another operator erases the detail. This invocation's own transaction
    // rolled back, so it is failed, not erased.
    let (client, task, ours) = hold_registry_lock(&fixture).await;
    client.batch_execute("ROLLBACK").await.unwrap();
    drop(client);
    task.abort();
    operator.erase(scope(&proposal)).await.unwrap();
    assert_eq!(
        operator
            .read_back_erasure_for_test(scope(&proposal), &ours)
            .await,
        "failed"
    );

    // A commit still in flight is waited for, and answered once it lands.
    let (client, task, in_flight) = hold_registry_lock(&fixture).await;
    let reader = std::sync::Arc::new(operator);
    let read_back = {
        let reader = std::sync::Arc::clone(&reader);
        let proposal = proposal.clone();
        tokio::spawn(async move {
            reader
                .read_back_erasure_for_test(scope(&proposal), &in_flight)
                .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !read_back.is_finished(),
        "the read-back waits for the commit"
    );
    client.batch_execute("COMMIT").await.unwrap();
    assert_eq!(read_back.await.unwrap(), "erased");
    drop(client);
    task.abort();

    // A commit that outlasts the lock timeout is unfinished, never failed.
    let (client, task, held) = hold_registry_lock(&fixture).await;
    assert_eq!(
        reader
            .read_back_erasure_for_test(scope(&proposal), &held)
            .await,
        "unfinished"
    );
    client.batch_execute("ROLLBACK").await.unwrap();
    drop(client);
    task.abort();

    drop(reader);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_proposal_erasure_refuses_a_failed_request_audit_without_changing_detail() {
    use registry_breg::postgres::{ExpectedManagedCatalog, RegistryLockKey};
    let fixture =
        client_http::ClientFixture::start(registry(false), claims("author", "zone-a")).await;
    let proposal = applied(&fixture, "audit").await;
    let profile =
        registry_platform_audit::AuditProfile::production_from_secret_bytes(vec![0x44; 32].into())
            .unwrap();
    let (audit, capture) = registry_breg::audit::test_support::capturing(profile);
    capture.fail_after(0);
    let operator =
        registry_breg::proposal_retention::ProposalRetentionOperatorService::new_for_test(
            (*fixture.registry).clone(),
            fixture.identity.clone(),
            ExpectedManagedCatalog::compiled(&fixture.registry),
            RegistryLockKey::derive(fixture.registry.registry_id()).unwrap(),
            fixture.database.migration_config.clone(),
            fixture.database.migration_role.clone(),
            fixture.database.runtime_role.clone(),
            audit,
        );
    let preview = operator.dry_run(scope(&proposal)).await.unwrap();
    assert!(!preview.pinned);
    assert!(preview.eligible_for_erasure);
    assert!(!preview.detail_erased);
    assert_eq!(preview.erasure.proposal_snapshots, 1);
    assert_eq!(preview.erasure.attachment_references, 1);
    assert!(capture.entries().is_empty());
    assert!(matches!(
        operator.erase(scope(&proposal)).await,
        Err(registry_breg::proposal_retention::ProposalRetentionError::Unavailable)
    ));
    assert_eq!(
        fixture
            .http
            .client
            .download_proposal_attachment(&proposal, "support")
            .await
            .unwrap()
            .value
            .as_bytes(),
        b"shared-synthetic-content"
    );
    let row=fixture.database.admin.query_one("SELECT count(*)::bigint FROM registry_internal.registry_proposal_submissions WHERE snapshot IS NOT NULL",&[]).await.unwrap();
    assert_eq!(row.get::<_, i64>(0), 1);
    assert!(capture.entries().is_empty());
    assert_operator_audit_identity(&fixture);
    fixture.finish().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_tombstones_survive_late_writes_failed_rechecks_and_backend_change() {
    let s3 = S3Fixture::new().await;
    let storage = s3.storage.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        registry(false),
        claims("author", "zone-a"),
        move |mutations| mutations.with_attachment_storage(storage),
    )
    .await;
    let proposal = applied(&fixture, "tombstone").await;
    let object = s3
        .state
        .bytes
        .lock()
        .await
        .iter()
        .next()
        .map(|(path, bytes)| (path.clone(), bytes.clone()))
        .unwrap();
    let operator = cleanup(&fixture, s3.storage.clone());
    let requests_before = s3.state.requests.load(Ordering::SeqCst);
    let preview = operator.dry_run(scope(&proposal)).await.unwrap();
    assert!(!preview.pinned);
    assert!(preview.eligible_for_erasure);
    assert!(!preview.detail_erased);
    assert_eq!(s3.state.requests.load(Ordering::SeqCst), requests_before);
    assert_eq!(s3.state.deletes.load(Ordering::SeqCst), 0);
    assert_eq!(s3.state.bytes.lock().await.get(&object.0), Some(&object.1));
    assert!(fixture.database.activation_audit_entries().is_empty());
    let erased = operator.erase(scope(&proposal)).await.unwrap();
    assert_eq!(erased.erasure, preview.erasure);
    assert_eq!(erased.external_deletion_tombstones, 1);
    assert!(s3.state.bytes.lock().await.is_empty());
    s3.state
        .bytes
        .lock()
        .await
        .insert(object.0.clone(), object.1.clone());
    s3.state.mode.store(1, Ordering::SeqCst);
    assert_eq!(
        operator
            .cleanup_attachments()
            .await
            .unwrap()
            .pending_external_deletions,
        1
    );
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT state FROM registry_internal.registry_attachment_blobs",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "delete_pending");
    assert!(cleanup(&fixture, AttachmentStorage::Database)
        .cleanup_attachments()
        .await
        .is_err());
    s3.state.mode.store(0, Ordering::SeqCst);
    let requests_before = s3.state.requests.load(Ordering::SeqCst);
    let deletes_before = s3.state.deletes.load(Ordering::SeqCst);
    let audit_before = fixture.database.activation_audit_entries().len();
    let pending_preview = operator.dry_run(scope(&proposal)).await.unwrap();
    assert!(pending_preview.detail_erased);
    assert_eq!(pending_preview.erasure, Default::default());
    assert_eq!(s3.state.requests.load(Ordering::SeqCst), requests_before);
    assert_eq!(s3.state.deletes.load(Ordering::SeqCst), deletes_before);
    assert_eq!(s3.state.bytes.lock().await.get(&object.0), Some(&object.1));
    assert_eq!(
        fixture.database.activation_audit_entries().len(),
        audit_before
    );
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT state FROM registry_internal.registry_attachment_blobs",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "delete_pending");
    let result = operator.cleanup_attachments().await.unwrap();
    assert_eq!(result.pending_external_deletions, 0);
    assert_eq!(result.external_deletion_tombstones, 1);
    assert!(s3.state.bytes.lock().await.is_empty());
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT state FROM registry_internal.registry_attachment_blobs",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "delete_confirmed");
    assert_operator_audit_identity(&fixture);
    fixture.finish().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_operator_retry_preserves_the_exact_job_and_refuses_stale_or_exhausted_work() {
    use registry_breg::review_recovery::{
        ReviewRecoveryError, ReviewRecoveryOperatorService, ReviewRecoveryRefusal,
        ReviewRecoveryScope,
    };
    let fixture =
        client_http::ClientFixture::start(registry(true), claims("author", "zone-a")).await;
    let draft = start(&fixture, "Retry", "retry-start").await;
    let submit = fixture
        .http
        .client
        .prepare_proposal(&draft, "submit", json!({}), &key("retry-submit"))
        .unwrap();
    let submitted = fixture
        .http
        .client
        .execute_proposal(&submit)
        .await
        .unwrap()
        .value;
    let id = uuid::Uuid::parse_str(submitted.id()).unwrap();
    let operator = ReviewRecoveryOperatorService::over_retention_service_for_test(cleanup(
        &fixture,
        AttachmentStorage::Database,
    ));
    let admin = &fixture.database.admin;
    let read_job = "SELECT job_id,proposal_digest,system_grant_revision,state,attempt_count,
                           maximum_attempts,last_error_code
                      FROM registry_internal.registry_proposal_application_jobs WHERE proposal_id=$1";
    let set_job = "UPDATE registry_internal.registry_proposal_application_jobs
                      SET state=$2,attempt_count=$3,last_error_code=$4,maximum_attempts=$5
                    WHERE proposal_id=$1";
    let original = admin.query_one(read_job, &[&id]).await.unwrap();
    let job: uuid::Uuid = original.get(0);
    let digest: String = original.get(1);
    let grant: String = original.get(2);
    let scope = || ReviewRecoveryScope {
        action_id: "correct-name",
        proposal_id: id,
        submission_version: 1,
    };
    for (state, attempts, maximum, code) in [
        ("applying", 1, 3, "dependency-outage"),
        ("blocked", 3, 3, "application-refused"),
        ("blocked", 3, 3, "lease-expired"),
        ("blocked", 1, 3, "target-stale"),
        ("blocked", 1000, 1000, "dependency-outage"),
        ("blocked", 1000, 1000, "source-unavailable"),
        ("blocked", 1000, 1000, "executor-unavailable"),
    ] {
        admin
            .execute(set_job, &[&id, &state, &attempts, &code, &maximum])
            .await
            .unwrap();
        assert_eq!(
            operator.retry_application(scope()).await.unwrap_err(),
            ReviewRecoveryError::Ineligible {
                reason: ReviewRecoveryRefusal::ApplicationState,
                state: state.into(),
                code: Some(code.into()),
            }
        );
        let row = admin.query_one(read_job, &[&id]).await.unwrap();
        assert_eq!(row.get::<_, String>("state"), state);
        assert_eq!(row.get::<_, i32>("attempt_count"), attempts);
        assert_eq!(row.get::<_, String>("last_error_code"), code);
        assert_eq!(row.get::<_, i32>("maximum_attempts"), maximum);
        if attempts == 1000 {
            use registry_breg_client::{
                BRegApplicationRecoveryHint, BRegProposalApplicationReason, BRegProposalTurn,
            };
            let held = fixture
                .http
                .client
                .read_proposal(&submitted)
                .await
                .unwrap()
                .value;
            assert_eq!(held.turn(), Some(BRegProposalTurn::Official));
            let status = held.application_status().unwrap();
            assert_eq!(
                status.reason,
                Some(BRegProposalApplicationReason::DependencyOutage)
            );
            assert_eq!(status.recovery, Some(BRegApplicationRecoveryHint::Retry));
            assert!(!status.automatic_retry.as_ref().unwrap().scheduled);
            assert!(!fixture
                .mutations
                .run_automatic_proposal_once_for_test()
                .await
                .unwrap());
        }
    }
    admin
        .execute(set_job, &[&id, &"blocked", &1, &"dependency-outage", &3])
        .await
        .unwrap();
    let wrong = format!("sha256:{}", "f".repeat(64));
    for column in ["proposal_digest", "system_grant_revision"] {
        fixture.database.admin.execute(&format!("UPDATE registry_internal.registry_proposal_application_jobs SET {column}=$2 WHERE proposal_id=$1"),&[&id,&wrong]).await.unwrap();
        assert!(matches!(
            operator.retry_application(scope()).await,
            Err(ReviewRecoveryError::Ineligible {
                reason: ReviewRecoveryRefusal::DetailErased,
                ..
            })
        ));
        fixture.database.admin.execute(&format!("UPDATE registry_internal.registry_proposal_application_jobs SET {column}=$2 WHERE proposal_id=$1"),&[&id,&if column=="proposal_digest"{&digest}else{&grant}]).await.unwrap();
    }
    for (attempts, maximum, code, expected) in [
        (1, 3, "dependency-outage", 3),
        (3, 3, "dependency-outage", 4),
        (3, 3, "source-unavailable", 4),
        (3, 3, "executor-unavailable", 4),
        (999, 999, "dependency-outage", 1000),
    ] {
        admin
            .execute(set_job, &[&id, &"blocked", &attempts, &code, &maximum])
            .await
            .unwrap();
        let recovery = operator.retry_application(scope()).await.unwrap();
        assert_eq!(recovery.state, "queued");
        assert_eq!(recovery.previous_code.as_deref(), Some(code));
        assert_eq!(
            operator.retry_application(scope()).await.unwrap_err(),
            ReviewRecoveryError::Ineligible {
                reason: ReviewRecoveryRefusal::ApplicationState,
                state: "queued".into(),
                code: None,
            }
        );
        let row = admin.query_one(read_job, &[&id]).await.unwrap();
        assert_eq!(row.get::<_, uuid::Uuid>(0), job);
        assert_eq!(row.get::<_, String>(1), digest);
        assert_eq!(row.get::<_, String>(2), grant);
        assert_eq!(row.get::<_, String>(3), "queued");
        assert_eq!(row.get::<_, i32>(4), attempts);
        assert_eq!(row.get::<_, i32>(5), expected);
    }
    assert_operator_audit_identity(&fixture);
    fixture.finish().await;
}

async fn retention_detail_snapshot(
    fixture: &client_http::ClientFixture,
    proposal: &registry_breg_client::BRegProposal,
) -> Value {
    let id = uuid::Uuid::parse_str(proposal.id()).unwrap();
    fixture
        .database
        .admin
        .query_one(
            "SELECT jsonb_build_object(
                'state', s.state,
                'submissionVersion', s.submission_version,
                'input', s.input,
                'detailErasedAt', s.detail_erased_at,
                'submissions', (SELECT count(*) FROM registry_internal.registry_proposal_submissions
                                WHERE proposal_id = s.proposal_id),
                'snapshot', p.snapshot,
                'erasedAt', p.erased_at,
                'targets', (SELECT jsonb_agg(jsonb_build_array(base_snapshot, after_snapshot) ORDER BY target_entity_id, target_record_id)
                            FROM registry_internal.registry_proposal_targets
                            WHERE proposal_id = s.proposal_id),
                'attachments', (SELECT count(*) FROM registry_internal.registry_proposal_attachments
                                WHERE proposal_id = s.proposal_id AND erased_at IS NULL),
                'blobs', (SELECT count(*) FROM registry_internal.registry_attachment_blobs),
                'receipts', (SELECT count(*) FROM registry_internal.registry_idempotency i
                             JOIN registry_internal.registry_proposal_idempotency_links l
                               USING (key_reference)
                             WHERE l.proposal_id = s.proposal_id AND i.response_body IS NOT NULL)
            )
            FROM registry_internal.registry_proposal_state s
            LEFT JOIN registry_internal.registry_proposal_submissions p
              USING (action_id, proposal_id, submission_version)
            WHERE s.proposal_id = $1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0)
}

async fn assert_detail_and_attachment_retained(
    fixture: &client_http::ClientFixture,
    proposal: &registry_breg_client::BRegProposal,
    before: &Value,
    expected_attachment: &[u8],
) {
    assert_eq!(&retention_detail_snapshot(fixture, proposal).await, before);
    assert_eq!(
        fixture
            .http
            .client
            .download_proposal_attachment(proposal, "support")
            .await
            .unwrap()
            .value
            .as_bytes(),
        expected_attachment
    );
}

fn assert_refused_erasure_audit(fixture: &client_http::ClientFixture) {
    let audit = fixture.database.activation_audit_entries();
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0]["record"]["phase"], "attempt");
    assert_eq!(audit[1]["record"]["phase"], "terminal");
    assert_eq!(audit[1]["record"]["outcome"], "refused");
    assert!(audit[1]["record"].get("resultCount").is_none());
    assert_operator_audit_identity(fixture);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retain_mode_preview_reports_ineligible_applied_proposal_and_apply_refuses_without_erasure()
{
    let mut source = registry_source(false);
    source["actions"]["correct-name"]["execution"]["proposal"]["retention"] =
        json!({"mode": "retain"});
    let fixture =
        client_http::ClientFixture::start(compile(source), claims("author", "zone-a")).await;
    let proposal = applied(&fixture, "retain").await;
    let operator = cleanup(&fixture, AttachmentStorage::Database);

    let before = retention_detail_snapshot(&fixture, &proposal).await;
    assert_eq!(before["state"], "applied");
    assert_eq!(before["submissionVersion"], json!(1));
    assert!(!before["input"].is_null());
    assert!(before["detailErasedAt"].is_null());
    assert_eq!(before["submissions"], json!(1));
    assert!(!before["snapshot"].is_null());
    assert!(before["erasedAt"].is_null());
    assert!(!before["targets"].is_null());
    assert_eq!(before["attachments"], json!(1));
    assert_eq!(before["blobs"], json!(1));
    assert_eq!(before["receipts"], json!(4));

    let preview = operator.dry_run(scope(&proposal)).await.unwrap();
    assert_eq!(preview.action_id, "correct-name");
    assert_eq!(preview.proposal_id, proposal.id());
    assert_eq!(preview.submission_version, 1);
    assert_eq!(preview.proposal_state, "applied");
    assert_eq!(preview.retention_mode, "retain");
    assert!(!preview.pinned);
    assert!(!preview.eligible_for_erasure);
    assert!(!preview.detail_erased);
    assert_eq!(preview.erasure.proposal_snapshots, 1);
    assert_eq!(preview.erasure.target_snapshots, 1);
    assert_eq!(preview.erasure.draft_inputs, 1);
    assert_eq!(preview.erasure.attachment_references, 1);
    assert_eq!(preview.erasure.idempotency_results, 4);
    assert!(fixture.database.activation_audit_entries().is_empty());
    assert_detail_and_attachment_retained(
        &fixture,
        &proposal,
        &before,
        b"shared-synthetic-content",
    )
    .await;

    assert_eq!(
        operator.erase(scope(&proposal)).await,
        Err(registry_breg::proposal_retention::ProposalRetentionError::RetainMode)
    );
    assert_detail_and_attachment_retained(
        &fixture,
        &proposal,
        &before,
        b"shared-synthetic-content",
    )
    .await;
    let retained = fixture
        .http
        .client
        .read_proposal(&proposal)
        .await
        .unwrap()
        .value;
    assert_eq!(
        retained.state(),
        registry_breg_client::BRegProposalState::Applied
    );
    assert!(retained.effect_digest().is_some());
    assert!(retained.application().is_some());
    assert_refused_erasure_audit(&fixture);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operator_erase_preview_reports_pinned_unsubmitted_draft_and_apply_refuses_without_erasure()
{
    let fixture =
        client_http::ClientFixture::start(registry(false), claims("author", "zone-a")).await;
    let draft = start(&fixture, "Draft", "draft-start").await;
    let draft = fixture
        .http
        .client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            b"draft-synthetic-content",
            &key("draft-upload"),
        )
        .await
        .unwrap()
        .value;

    let before = retention_detail_snapshot(&fixture, &draft).await;
    let version = before["submissionVersion"].as_i64().unwrap();
    assert_eq!(before["state"], "draft");
    assert_eq!(version, i64::from(draft.submission_version()));
    assert!(!before["input"].is_null());
    assert!(before["detailErasedAt"].is_null());
    assert_eq!(
        before["submissions"],
        json!(0),
        "unsubmitted draft has no submission row"
    );
    assert!(before["snapshot"].is_null());
    assert!(before["erasedAt"].is_null());
    assert!(before["targets"].is_null());
    assert_eq!(before["attachments"], json!(1));
    assert_eq!(before["blobs"], json!(1));
    assert_eq!(before["receipts"], json!(2));

    let operator = cleanup(&fixture, AttachmentStorage::Database);
    let draft_scope = scope(&draft);
    assert_eq!(draft_scope.submission_version, version);
    let preview = operator.dry_run(draft_scope.clone()).await.unwrap();
    assert_eq!(preview.action_id, "correct-name");
    assert_eq!(preview.proposal_id, draft.id());
    assert_eq!(preview.submission_version, version);
    assert_eq!(preview.proposal_state, "draft");
    assert_eq!(preview.retention_mode, "operator-erase");
    assert!(preview.pinned);
    assert!(!preview.eligible_for_erasure);
    assert!(!preview.detail_erased);
    assert_eq!(preview.erasure.proposal_snapshots, 0);
    assert_eq!(preview.erasure.target_snapshots, 0);
    // Only terminal states count draft_inputs; the physical draft input remains in before["input"].
    assert_eq!(preview.erasure.draft_inputs, 0);
    assert_eq!(preview.erasure.attachment_references, 1);
    assert_eq!(preview.erasure.idempotency_results, 2);
    assert!(fixture.database.activation_audit_entries().is_empty());
    assert_detail_and_attachment_retained(&fixture, &draft, &before, b"draft-synthetic-content")
        .await;

    assert_eq!(
        operator.erase(draft_scope).await,
        Err(registry_breg::proposal_retention::ProposalRetentionError::ActiveDetailPinned)
    );
    assert_detail_and_attachment_retained(&fixture, &draft, &before, b"draft-synthetic-content")
        .await;
    let retained = fixture
        .http
        .client
        .read_proposal(&draft)
        .await
        .unwrap()
        .value;
    assert_eq!(
        retained.state(),
        registry_breg_client::BRegProposalState::Draft
    );
    assert_eq!(retained.submission_version(), draft.submission_version());
    assert_refused_erasure_audit(&fixture);
    fixture.finish().await;
}

const PROPOSAL_RETENTION_CLI_SOURCE_REVISION: &str = "proposal-retention-cli-fixture";

fn production_retention_registry() -> (Vec<u8>, registry_breg::CompiledRegistry) {
    let mut source = registry_source(false);
    source["package"] = json!({"sourceRevision": PROPOSAL_RETENTION_CLI_SOURCE_REVISION});
    let bytes = serde_json::to_vec(&source).expect("production fixture serializes");
    let project = parse_project_json(&bytes).expect("production fixture parses");
    let compiled = compile_project(&project, &[], CompileProfile::Production)
        .expect("production fixture compiles");
    (bytes, compiled)
}

async fn assert_proposals_retained_value_free(
    fixture: &client_http::ClientFixture,
    proposals: &[(&registry_breg_client::BRegProposal, &Value)],
    label: &str,
) {
    for &(proposal, before) in proposals {
        assert!(
            retention_detail_snapshot(fixture, proposal).await == *before,
            "{label}: retained proposal detail changed"
        );
        let downloaded = fixture
            .http
            .client
            .download_proposal_attachment(proposal, "support")
            .await
            .unwrap_or_else(|_| panic!("{label}: retained attachment must remain downloadable"));
        assert!(
            downloaded.value.as_bytes() == b"shared-synthetic-content",
            "{label}: retained attachment bytes changed"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the source-built BREG_TEST_BREGCTL_BINARY supplied by the PostgreSQL runner"]
async fn proposal_retention_erase_previews_then_applies_through_configured_bregctl() {
    use std::ffi::OsStr;

    use maintenance_cli::{
        assert_applied_matches_preview, assert_json_fields, ConfiguredBregctl,
        MaintenanceCliFixture, MaintenanceCommand, IRREVERSIBLE_ERASURE_PREVIEW_NOTICE,
    };

    let configured = ConfiguredBregctl::from_env();
    let database = postgres_harness::TestDatabase::create(4).await;
    let (source_bytes, compiled) = production_retention_registry();
    let cli = MaintenanceCliFixture::new("proposal-retention-cli", configured, &database);
    let (migration, migration_task) = database.connect_migration().await;
    database.provision_policy_roles(&compiled).await;
    let expected = cli
        .activate_package(
            &migration,
            &compiled,
            PROPOSAL_RETENTION_CLI_SOURCE_REVISION,
            &source_bytes,
        )
        .await;
    drop(migration);
    migration_task.abort();
    let fixture = client_http::ClientFixture::from_activated(
        database,
        compiled,
        expected.clone(),
        claims("author", "zone-a"),
    )
    .await;

    let target = applied(&fixture, "cli-target").await;
    let kept = applied(&fixture, "cli-kept").await;
    let target_before = retention_detail_snapshot(&fixture, &target).await;
    let kept_before = retention_detail_snapshot(&fixture, &kept).await;
    for (label, snapshot) in [("target", &target_before), ("sibling", &kept_before)] {
        assert!(
            snapshot["state"] == "applied"
                && snapshot["submissionVersion"] == json!(1)
                && !snapshot["input"].is_null()
                && snapshot["detailErasedAt"].is_null()
                && snapshot["submissions"] == json!(1)
                && !snapshot["snapshot"].is_null()
                && snapshot["erasedAt"].is_null()
                && !snapshot["targets"].is_null()
                && snapshot["attachments"] == json!(1)
                && snapshot["blobs"] == json!(1)
                && snapshot["receipts"] == json!(4),
            "{label} proposal fixture must start with complete retained detail"
        );
    }

    let expected_erasure = json!({
        "proposalSnapshots": 1,
        "targetSnapshots": 1,
        "reviewSubmissionRequests": 0,
        "reviewAcceptedBindings": 0,
        "reviewResultPayloads": 0,
        "applicationReasons": 0,
        "idempotencyResults": 4,
        "draftInputs": 1,
        "attachmentReferences": 1,
        "reviewAsks": 0,
        "reviewAnswers": 0,
        "reviewAnswerFiles": 0,
        "messages": 0,
        "formEntries": 0,
        "reviewAnswerFormEntries": 0,
    });
    let audit_forbidden = [
        target.id(),
        kept.id(),
        "shared-synthetic-content",
        "zone-a",
        "Before",
        "After",
        "cli-target",
        "cli-kept",
    ];
    let cli_forbidden = &audit_forbidden[1..];
    let extra_args = [
        OsStr::new("--action-id"),
        OsStr::new("correct-name"),
        OsStr::new("--proposal-id"),
        OsStr::new(target.id()),
        OsStr::new("--submission-version"),
        OsStr::new("1"),
    ];
    let retained = [(&target, &target_before), (&kept, &kept_before)];

    // 1. JSON preview against a nonexistent audit directory: exits 0, applied: false,
    // empty stderr, omits the two external-storage counts, creates no audit directory,
    // and mutates no database rows.
    let absent_audit_dir = cli.absent_path("absent-audit");
    assert!(!absent_audit_dir.exists());
    let absent_runtime_config = cli.write_runtime_config(
        "absent-runtime.yaml",
        &expected.package_digest,
        &absent_audit_dir,
    );
    let absent_cmd = MaintenanceCommand {
        subcommand: &["proposal-retention", "erase"],
        runtime_config: &absent_runtime_config,
        extra_args: &extra_args,
        forbidden: cli_forbidden,
    };
    let preview_report = cli
        .run_json_ok(&absent_cmd, false, "proposal-retention erase JSON preview")
        .await;
    assert_json_fields(
        "proposal-retention erase JSON preview",
        &preview_report,
        &[
            ("actionId", json!("correct-name")),
            ("proposalId", json!(target.id())),
            ("submissionVersion", json!(1)),
            ("proposalState", json!("applied")),
            ("retentionMode", json!("operator-erase")),
            ("pinned", json!(false)),
            ("eligibleForErasure", json!(true)),
            ("detailErased", json!(false)),
            ("erasure", expected_erasure),
        ],
    );
    for omitted in ["pendingExternalDeletions", "externalDeletionTombstones"] {
        assert!(
            preview_report.get(omitted).is_none(),
            "proposal-retention erase preview must omit `{omitted}`"
        );
    }
    assert!(
        !absent_audit_dir.exists(),
        "JSON proposal-retention erase preview must not create a missing audit directory"
    );
    assert_proposals_retained_value_free(
        &fixture,
        &retained,
        "proposal-retention erase JSON preview",
    )
    .await;

    // 2. Occupied and locked companion: text preview succeeds with the exact
    // irreversible notice and no companion or database changes.
    let (occupied_runtime_config, mut companion) = cli
        .prepare_occupied_companion(
            "occupied-audit",
            "occupied-runtime.yaml",
            &expected.package_digest,
            "breg-test-prior-audit/v1",
            "prior-companion-entry",
        )
        .await;
    let occupied_cmd = MaintenanceCommand {
        runtime_config: &occupied_runtime_config,
        ..absent_cmd
    };
    let text_stdout = cli
        .run_text_preview(
            &occupied_cmd,
            IRREVERSIBLE_ERASURE_PREVIEW_NOTICE,
            "proposal-retention erase text preview",
        )
        .await;
    assert!(
        text_stdout.contains(
            "Previewed the erasure. The request is eligible for erasure. Nothing was erased."
        ) && !text_stdout.contains("Erased the retained Proposal.")
            && !text_stdout.contains("pendingExternalDeletions")
            && !text_stdout.contains("externalDeletionTombstones")
            && !text_stdout.contains("pending external deletions")
            && !text_stdout.contains("external deletion tombstones"),
        "text proposal-retention erase preview stdout must report an eligible preview without external counts"
    );
    companion.assert_unchanged("proposal-retention erase text preview");
    assert_proposals_retained_value_free(
        &fixture,
        &retained,
        "proposal-retention erase text preview",
    )
    .await;

    // 3. --apply is refused while the companion audit lock is held (existing code
    // maps audit open failure to `proposal-retention.operation.refused`, exit 1),
    // with no DB or companion changes.
    let refusal = cli
        .run_json_domain_refusal(
            &occupied_cmd,
            true,
            "proposal-retention.operation.refused",
            "proposalRetention",
            "locked proposal-retention erase apply",
        )
        .await;
    assert_json_fields(
        "locked proposal-retention erase apply diagnostic",
        &refusal,
        &[
            ("artifact", json!("proposal-retention-operation")),
            (
                "suggestedAction",
                json!("verify-proposal-retention-operation"),
            ),
        ],
    );
    companion.assert_unchanged("locked proposal-retention erase apply");
    assert_proposals_retained_value_free(
        &fixture,
        &retained,
        "locked proposal-retention erase apply",
    )
    .await;

    // 4. After releasing the companion lock, --apply succeeds, agrees with preview
    // across every shared field except the ruled preview/apply differences, erases
    // only the targeted proposal's retained detail, and writes a paired minimized
    // `breg-audit/v3` attempt/terminal entry.
    companion.unlock();
    let apply_report = cli
        .run_json_ok(&occupied_cmd, true, "proposal-retention erase apply")
        .await;
    assert_json_fields(
        "proposal-retention erase apply external counts",
        &apply_report,
        &[
            ("pendingExternalDeletions", json!(0)),
            ("externalDeletionTombstones", json!(0)),
        ],
    );
    for omitted in ["pinned", "eligibleForErasure", "detailErased"] {
        assert!(
            apply_report.get(omitted).is_none(),
            "proposal-retention erase apply must omit `{omitted}`"
        );
    }
    let mut projected_preview = preview_report;
    let projected = projected_preview
        .as_object_mut()
        .unwrap_or_else(|| panic!("preview report must be a JSON object"));
    for field in ["pinned", "eligibleForErasure", "detailErased"] {
        assert!(
            projected.remove(field).is_some(),
            "preview report must carry `{field}`"
        );
    }
    projected.insert("pendingExternalDeletions".to_owned(), json!(0));
    projected.insert("externalDeletionTombstones".to_owned(), json!(0));
    assert_applied_matches_preview(
        "proposal-retention erase apply",
        &projected_preview,
        &apply_report,
    );

    let target_after = retention_detail_snapshot(&fixture, &target).await;
    assert!(
        target_after["state"] == "applied"
            && target_after["submissionVersion"] == json!(1)
            && target_after["input"].is_null()
            && !target_after["detailErasedAt"].is_null()
            && target_after["submissions"] == json!(1)
            && target_after["snapshot"].is_null()
            && !target_after["erasedAt"].is_null()
            && target_after["targets"] == json!([[null, null]])
            && target_after["attachments"] == json!(0)
            && target_after["blobs"] == json!(1)
            && target_after["receipts"] == json!(0),
        "applied proposal-retention erase must scrub targeted proposal detail"
    );
    assert!(
        fixture
            .http
            .client
            .download_proposal_attachment(&target, "support")
            .await
            .is_err(),
        "erased proposal attachment must no longer download"
    );
    let erased_read = fixture
        .http
        .client
        .read_proposal(&target)
        .await
        .unwrap_or_else(|_| panic!("erased proposal must remain readable"))
        .value;
    assert!(
        erased_read.state() == registry_breg_client::BRegProposalState::Applied
            && erased_read.effect_digest().is_none()
            && erased_read.application_status().is_none()
            && erased_read.application().is_none(),
        "erased proposal read must retain applied state without erased detail"
    );
    assert_proposals_retained_value_free(
        &fixture,
        &[(&kept, &kept_before)],
        "proposal-retention erase apply sibling",
    )
    .await;
    let kept_read = fixture
        .http
        .client
        .read_proposal(&kept)
        .await
        .unwrap_or_else(|_| panic!("sibling proposal must remain readable"))
        .value;
    assert!(
        kept_read.state() == registry_breg_client::BRegProposalState::Applied
            && kept_read.effect_digest().is_some()
            && kept_read.application().is_some(),
        "sibling proposal must retain its metadata after targeted erasure"
    );

    let (request_record, response_record) = companion.read_appended_pair(
        &cli,
        "proposal-retention erase companion audit",
        registry_breg::audit::AUDIT_SCHEMA,
        &audit_forbidden,
    );
    assert_json_fields(
        "proposal-retention erase audit request record",
        &request_record,
        &[
            ("phase", json!("attempt")),
            ("method", json!("DELETE")),
            ("operationId", json!("proposals.retention.erase")),
            ("actionId", json!("correct-name")),
            ("activationId", json!(expected.activation_id)),
            ("selectedAccessProfile", json!("operator")),
            ("purposePresent", json!(false)),
            ("principalReference", Value::Null),
        ],
    );
    assert_json_fields(
        "proposal-retention erase audit response record",
        &response_record,
        &[
            ("phase", json!("terminal")),
            ("outcome", json!("committed")),
            ("method", json!("DELETE")),
            ("operationId", json!("proposals.retention.erase")),
            ("actionId", json!("correct-name")),
            ("activationId", json!(expected.activation_id)),
            ("selectedAccessProfile", json!("operator")),
            ("purposePresent", json!(false)),
            ("recordRevision", json!(1)),
            ("resultCount", json!(8)),
            ("fieldSetReference", json!("proposal-retention-erasure")),
        ],
    );
    assert!(
        request_record.get("packageRevision").is_none()
            && response_record.get("packageRevision").is_none(),
        "companion audit must carry activationId without legacy packageRevision"
    );
    assert!(
        request_record["recordReference"]
            .as_str()
            .is_some_and(|value| value.starts_with("hmac-sha256:"))
            && response_record["recordReference"] == request_record["recordReference"],
        "companion audit recordReference must match as a keyed HMAC reference"
    );
    for field in ["requestId", "traceId"] {
        assert!(
            request_record[field]
                .as_str()
                .is_some_and(|value| !value.is_empty())
                && response_record[field] == request_record[field],
            "companion audit `{field}` must match across request and response"
        );
    }

    fixture.finish().await;
}

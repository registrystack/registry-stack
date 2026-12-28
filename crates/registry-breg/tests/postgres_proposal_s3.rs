// SPDX-License-Identifier: Apache-2.0
//! Configured S3 Proposal transport over synthetic loopback HTTP and real PostgreSQL.
#![cfg(feature = "postgres-test")]
#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use axum::{
    body::{Body, Bytes},
    extract::{OriginalUri, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use base64::Engine as _;
use registry_breg::mutation::MutationFaultPoint;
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
use sha2::Digest as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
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
    compile_project(&project, &[], CompileProfile::Authoring).expect("standalone registry compiles")
}
fn registry(automatic: bool) -> registry_breg::CompiledRegistry {
    compile(registry_source(automatic))
}

fn immediate_action_registry() -> registry_breg::CompiledRegistry {
    compile(json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
        "project":{"id":"proposal-test","version":"1","defaultLanguage":"en",
            "canonicalBaseIri":"https://proposal.example.test"},
        "datasets":{"directory": {}},
        "recordTypes":{"application":{"primaryDataset":"directory","route":"applications",
            "mutationMode":"mutable","fields":[
                {"id":"name","type":"string","required":true,"maximumLength":64,
                    "classification":"internal"}],
            "attachments":[{"id":"evidence","maximumBytes":4096,
                "contentTypes":["text/plain"],"classification":"restricted","writeOnce":true}]}},
        "actions":{"register":{"execution":{"mode":"immediate"},"inputs":[
            {"id":"name","type":"string","required":true,"maximumLength":64,
                "classification":"internal"},
            {"id":"reason","type":"string","maximumLength":64,"classification":"internal",
                "requiredWhen":{"field":"name","equals":"Unexplained"}}],
            "plan":{"type":"fixed","effects":[{"id":"application",
                "target":{"recordType":"application"},"operation":"create",
                "set":{"name":{"fromInput":"name"}},
                "attachments":{"evidence":{"fromAttachment":"evidence"}}}]}}},
        "accessProfiles":{"clerk":{"default":true,"principalClaim":"sub",
            "requiredScopes":["proposal:manage"],"requiredPurposes":["registry-administration"],
            "permissions":{"actions":[{"action":"register","operations":["invoke"],
                "results":["application"],"targets":[{"recordType":"application",
                    "rowBoundaries":"unrestricted"}]}]}}}
    }))
}

fn immediate_action_body() -> Value {
    let bytes = b"synthetic-immediate-action-file";
    json!({
        "input":{"name":"Example application"},
        "attachments":{"evidence":{
            "contentType":"text/plain",
            "sha256":hex::encode(sha2::Sha256::digest(bytes)),
            "content":base64::engine::general_purpose::STANDARD.encode(bytes)
        }}
    })
}

async fn invoke_immediate_action(
    client: &client_http::ClientHttp,
    idempotency_key: &str,
) -> (StatusCode, Value) {
    invoke_immediate_action_with(client, idempotency_key, &immediate_action_body()).await
}

async fn invoke_immediate_action_with(
    client: &client_http::ClientHttp,
    idempotency_key: &str,
    body: &Value,
) -> (StatusCode, Value) {
    let response = registry_platform_httputil::reqwest_client()
        .post(format!("{}/v1/actions/register", client.base_url))
        .header("content-type", "application/json")
        .header("idempotency-key", idempotency_key)
        .body(serde_json::to_vec(body).unwrap())
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body = response.json().await.unwrap();
    (status, body)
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
    put_entered: tokio::sync::Notify,
    deletes: AtomicUsize,
    delete_entered: tokio::sync::Notify,
    delete_release: tokio::sync::Notify,
    // 1 unavailable, 2 corrupt body, 3 short body, 4 interrupted upload, 5 pause first delete.
    mode: AtomicUsize,
    // External verifier: approve, reject, (2) hold its approval until
    // `verifier_release` is notified, or (3) signal `verifier_entered` first
    // and then hold it the same way.
    verifier_mode: AtomicUsize,
    verifier_entered: tokio::sync::Notify,
    verifier_release: tokio::sync::Notify,
    verifier_bytes: tokio::sync::Mutex<Vec<Vec<u8>>>,
    verifier_content_types: tokio::sync::Mutex<Vec<String>>,
}
async fn object_request(
    State(state): State<Arc<Objects>>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if uri.path() == "/verify" {
        use sha2::{Digest, Sha256};
        assert_eq!(method, Method::POST);
        assert_eq!(headers["authorization"], "Bearer synthetic-verifier");
        let content_type = headers["content-type"].to_str().unwrap();
        assert!(["text/plain", "application/pdf"].contains(&content_type));
        state
            .verifier_content_types
            .lock()
            .await
            .push(content_type.to_owned());
        assert_eq!(
            headers["x-content-sha256"].to_str().unwrap(),
            hex::encode(Sha256::digest(&body))
        );
        state.verifier_bytes.lock().await.push(body.to_vec());
        let mode = state.verifier_mode.load(Ordering::SeqCst);
        if mode == 3 {
            state.verifier_entered.notify_one();
        }
        if mode == 2 || mode == 3 {
            state.verifier_release.notified().await;
        }
        return axum::Json(json!({"verdict": if mode == 1 {"rejected"} else {"approved"}}))
            .into_response();
    }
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
                state.put_entered.notify_one();
                std::future::pending::<()>().await;
            }
            StatusCode::OK.into_response()
        }
        Method::DELETE => {
            if state.deletes.fetch_add(1, Ordering::SeqCst) == 0 && mode == 5 {
                state.delete_entered.notify_one();
                state.delete_release.notified().await;
            }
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
    config: registry_breg::runtime_config::RuntimeConfig,
    _secrets: tempfile::TempDir,
    server: tokio::task::JoinHandle<()>,
}
impl S3Fixture {
    async fn wait_for_delete(&self) {
        tokio::time::timeout(
            Duration::from_secs(30),
            self.state.delete_entered.notified(),
        )
        .await
        .expect("cleanup reached the object store");
    }

    async fn new() -> Self {
        // Only a test that holds an answer back waits for one of these.
        Self::with_timeouts(10_000, 5_000).await
    }

    /// Runtime configuration refuses a pair above 55 seconds together.
    async fn with_timeouts(
        storage_timeout_milliseconds: u32,
        verifier_timeout_milliseconds: u32,
    ) -> Self {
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
            "{}\nattachmentStorage:\n  type: s3\n  url: {endpoint}\n  bucket: synthetic-proposal\n  region: us-east-1\n  accessKeyIdRef: secret:file/access\n  secretAccessKeyRef: secret:file/key\n  attemptTimeoutMilliseconds: {storage_timeout_milliseconds}\nattachmentVerification:\n  type: http\n  url: {endpoint}/verify\n  policyId: synthetic-policy\n  authorizationRef: secret:file/verifier\n  attemptTimeoutMilliseconds: {verifier_timeout_milliseconds}\n",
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
            config,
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
async fn raw_upload(
    http: &client_http::ClientHttp,
    draft: &registry_breg_client::BRegProposal,
    slot: &str,
    key: &str,
) -> reqwest::Response {
    let value = serde_json::to_value(draft).unwrap();
    registry_platform_httputil::reqwest_client()
        .patch(format!(
            "{}/v1/proposals/{}/attachments/{slot}?accessProfile=clerk",
            http.base_url,
            draft.id()
        ))
        .header(
            "if-match",
            value["attachments"]["support"]["links"]["upload"]["ifMatch"]
                .as_str()
                .unwrap(),
        )
        .header("idempotency-key", key)
        .header("content-type", "text/plain")
        .body("synthetic-refused")
        .send()
        .await
        .unwrap()
}
async fn raw_download(
    http: &client_http::ClientHttp,
    draft: &registry_breg_client::BRegProposal,
) -> reqwest::Response {
    registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}/v1/proposals/{}/attachments/support?accessProfile=clerk&submissionVersion=1",
            http.base_url,
            draft.id()
        ))
        .send()
        .await
        .unwrap()
}

async fn pending_delete() -> (
    S3Fixture,
    client_http::ClientFixture,
    registry_breg_client::BRegProposal,
) {
    // Keep the delete open past the deadline for observing lock waiters.
    let s3 = S3Fixture::with_timeouts(50_000, 5_000).await;
    let storage = s3.storage.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        registry(false),
        claims("synthetic-author", "zone-a"),
        move |mutations| mutations.with_attachment_storage(storage),
    )
    .await;
    let draft = start(&fixture, "After", "delete-start").await;
    let client = &fixture.http.client;
    let uploaded = client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            b"same-file",
            &key("upload"),
        )
        .await
        .unwrap()
        .value;
    let removed = client
        .delete_proposal_attachment(&uploaded, "support", &key("remove"))
        .await
        .unwrap()
        .value;
    assert_eq!(s3.state.bytes.lock().await.len(), 1);
    s3.state.mode.store(5, Ordering::SeqCst);
    (s3, fixture, removed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_read_finishes_during_external_delete() {
    let (s3, fixture, _) = pending_delete().await;
    let operator = cleanup(&fixture, s3.storage.clone());
    let read = async {
        s3.wait_for_delete().await;
        let response = registry_platform_httputil::reqwest_client()
            .get(format!(
                "{}/v1/records/targets?accessProfile=clerk",
                fixture.http.base_url
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["items"].as_array().unwrap().len(), 1);
        s3.state.delete_release.notify_one();
    };
    let (result, ()) = tokio::join!(operator.cleanup_attachments(), read);
    assert_eq!(
        result.unwrap().external_deletion_tombstones,
        1,
        "the read must finish before the delete times out"
    );
    fixture.finish().await;
}

// The fixture has one blob. Check the wait on its hash, since waiting for
// the registry lock would also keep a second request out of the store.
async fn wait_for_file_lock(fixture: &client_http::ClientFixture, waiters: i64) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let count: i64 = fixture
                .database
                .admin
                .query_one(
                    "SELECT count(*) FROM pg_locks
                  WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database())
                    AND locktype='advisory' AND NOT granted AND mode='ExclusiveLock'
                    AND (classid::bigint << 32 | objid::bigint) =
                        (SELECT hashtextextended(sha256,960)
                           FROM registry_internal.registry_attachment_blobs)",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            if count == waiters {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("waiting for the attachment hash lock");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_cleanups_confirm_one_tombstone_for_the_same_file() {
    let (s3, fixture, _) = pending_delete().await;
    let operator = cleanup(&fixture, s3.storage.clone());
    let second = async {
        s3.wait_for_delete().await;
        operator.cleanup_attachments().await
    };
    let release = async {
        wait_for_file_lock(&fixture, 1).await;
        assert_eq!(s3.state.deletes.load(Ordering::SeqCst), 1);
        s3.state.delete_release.notify_one();
    };
    let (first, second, ()) = tokio::join!(operator.cleanup_attachments(), second, release);
    for result in [first, second] {
        let counts = result.unwrap();
        assert_eq!(counts.pending_external_deletions, 0);
        assert_eq!(counts.external_deletion_tombstones, 1);
    }
    // A confirmed tombstone is rechecked in case a delayed PUT arrived.
    assert_eq!(s3.state.deletes.load(Ordering::SeqCst), 2);
    assert!(s3.state.bytes.lock().await.is_empty());
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upload_waits_for_delete_and_a_queued_cleanup_spares_the_reused_file() {
    let (s3, fixture, draft) = pending_delete().await;
    let operator = cleanup(&fixture, s3.storage.clone());
    let client = &fixture.http.client;
    let upload = async {
        s3.wait_for_delete().await;
        client
            .upload_proposal_attachment(
                &draft,
                "support",
                "text/plain",
                b"same-file",
                &key("reuse"),
            )
            .await
            .unwrap()
            .value
    };
    let second = async {
        wait_for_file_lock(&fixture, 1).await;
        operator.cleanup_attachments().await.unwrap()
    };
    let release = async {
        wait_for_file_lock(&fixture, 2).await;
        assert_eq!(s3.state.puts.load(Ordering::SeqCst), 1);
        s3.state.delete_release.notify_one();
    };
    let (first, reused, _, ()) =
        tokio::join!(operator.cleanup_attachments(), upload, second, release);
    first.unwrap();
    assert_eq!(s3.state.deletes.load(Ordering::SeqCst), 1);
    assert_eq!(s3.state.puts.load(Ordering::SeqCst), 2);
    assert_eq!(
        client
            .download_proposal_attachment(&reused, "support")
            .await
            .unwrap()
            .value
            .as_bytes(),
        b"same-file"
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_put_get_remove_and_exact_replay_without_storage_requests() {
    let s3 = S3Fixture::new().await;
    let storage = s3.storage.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        registry(false),
        claims("synthetic-author", "zone-a"),
        move |mutations| mutations.with_attachment_storage(storage),
    )
    .await;
    let draft = start(&fixture, "After", "s3-start").await;
    let client = &fixture.http.client;
    let first = client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            b"synthetic-support",
            &key("s3-upload"),
        )
        .await
        .unwrap()
        .value;
    assert_eq!(
        client
            .download_proposal_attachment(&first, "support")
            .await
            .unwrap()
            .value
            .as_bytes(),
        b"synthetic-support"
    );
    assert_eq!(s3.state.puts.load(Ordering::SeqCst), 1);
    let requests = s3.state.requests.load(Ordering::SeqCst);
    s3.state.mode.store(1, Ordering::SeqCst);
    let replay = client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            b"synthetic-support",
            &key("s3-upload"),
        )
        .await
        .unwrap()
        .value;
    assert_eq!(
        serde_json::to_value(&first).unwrap(),
        serde_json::to_value(&replay).unwrap()
    );
    assert_eq!(
        s3.state.requests.load(Ordering::SeqCst),
        requests,
        "exact receipt replay does not contact unavailable storage"
    );
    s3.state.mode.store(0, Ordering::SeqCst);
    let removed = client
        .delete_proposal_attachment(&first, "support", &key("s3-remove"))
        .await
        .unwrap()
        .value;
    assert!(removed.revision() > first.revision());
    assert_eq!(
        raw_download(&fixture.http, &first).await.status(),
        StatusCode::NOT_FOUND
    );
    let result = cleanup(&fixture, s3.storage.clone())
        .cleanup_attachments()
        .await
        .unwrap();
    assert_eq!(result.pending_external_deletions, 0);
    assert_eq!(result.external_deletion_tombstones, 1);
    assert_eq!(s3.state.deletes.load(Ordering::SeqCst), 1);
    assert!(s3.state.bytes.lock().await.is_empty());
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immediate_action_s3_rollback_retry_and_exact_replay_converge() {
    let s3 = S3Fixture::new().await;
    let storage = s3.storage.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        immediate_action_registry(),
        claims("synthetic-author", "zone-a"),
        move |mutations| mutations.with_attachment_storage(storage),
    )
    .await;
    let faulted = fixture
        .client_with_mutations(
            claims("synthetic-author", "zone-a"),
            (*fixture.mutations)
                .clone()
                .with_fault_for_test(MutationFaultPoint::BeforeCommit),
        )
        .await;

    let (status, _) = invoke_immediate_action(&faulted, "immediate-s3-recovery").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(s3.state.puts.load(Ordering::SeqCst), 1);
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT state,
                    (SELECT count(*) FROM registry_internal.registry_record_attachments)
               FROM registry_internal.registry_attachment_blobs",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "staged");
    assert_eq!(row.get::<_, i64>(1), 0);
    assert_eq!(s3.state.bytes.lock().await.len(), 1);

    let (retry_status, retry) =
        invoke_immediate_action(&fixture.http, "immediate-s3-recovery").await;
    assert_eq!(retry_status, StatusCode::OK);
    assert_eq!(s3.state.puts.load(Ordering::SeqCst), 2);
    let application = &fixture.registry.entities()["application"];
    let row = fixture
        .database
        .admin
        .query_one(
            &format!(
                "SELECT state,
                        (SELECT count(*) FROM registry_internal.registry_record_attachments
                          WHERE erased_at IS NULL),
                        (SELECT count(*) FROM registry_data.\"{}\")
                   FROM registry_internal.registry_attachment_blobs",
                application.physical_table
            ),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "live");
    assert_eq!(row.get::<_, i64>(1), 1);
    assert_eq!(row.get::<_, i64>(2), 1);

    let (replay_status, replay) =
        invoke_immediate_action(&fixture.http, "immediate-s3-recovery").await;
    assert_eq!(replay_status, StatusCode::OK);
    assert_eq!(replay, retry, "the exact replay returns the first receipt");
    assert_eq!(
        s3.state.puts.load(Ordering::SeqCst),
        2,
        "the exact replay sends no second PUT after the committed retry"
    );

    drop(faulted);
    fixture.finish().await;
}

/// The refusal waits for the receipt lookup, which runs after the files of an
/// accepted request are staged. A refused one must stage and send nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_action_a_field_rule_refuses_stages_and_sends_no_file() {
    let s3 = S3Fixture::new().await;
    let storage = s3.storage.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        immediate_action_registry(),
        claims("synthetic-author", "zone-a"),
        move |mutations| mutations.with_attachment_storage(storage),
    )
    .await;
    let requests = s3.state.requests.load(Ordering::SeqCst);
    let mut body = immediate_action_body();
    body["input"]["name"] = json!("Unexplained");
    let (status, problem) =
        invoke_immediate_action_with(&fixture.http, "refused-by-rule", &body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
    assert_eq!(problem["code"], "field.rule-failed", "{problem}");
    assert_eq!(s3.state.requests.load(Ordering::SeqCst), requests);
    let blobs: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_attachment_blobs",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(blobs, 0, "no file is staged for a refused request");
    postgres_harness::assert_every_audit_request_answered_once(&fixture.audit_capture.entries());
    fixture.finish().await;
}

/// An upload to a rejected Proposal answers 409 `proposal.rejected`, as it
/// does with database storage, before any byte reaches S3. The review path to
/// rejection is covered in `postgres_proposal`; this case marks the stored
/// Proposal rejected directly so it pins only the S3 staging order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_upload_to_a_rejected_proposal_answers_rejected_before_transport() {
    let s3 = S3Fixture::new().await;
    let storage = s3.storage.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        registry(false),
        claims("synthetic-author", "zone-a"),
        move |mutations| mutations.with_attachment_storage(storage),
    )
    .await;
    let draft = start(&fixture, "After", "s3-rejected-start").await;
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state SET state='rejected'",
            &[],
        )
        .await
        .unwrap();
    let requests = s3.state.requests.load(Ordering::SeqCst);
    let response = raw_upload(&fixture.http, &draft, "support", "s3-rejected-upload").await;
    let status = response.status();
    let problem: Value = response.json().await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "proposal.rejected", "{problem}");
    assert_eq!(
        s3.state.requests.load(Ordering::SeqCst),
        requests,
        "the rejection precedes any storage request"
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s3_integrity_binding_quarantine_and_authority_refusals_precede_transport() {
    let s3 = S3Fixture::new().await;
    let storage = s3.storage.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        registry(false),
        claims("synthetic-author", "zone-a"),
        move |mutations| mutations.with_attachment_storage(storage),
    )
    .await;
    let draft = start(&fixture, "After", "s3-integrity-start").await;
    let uploaded = fixture
        .http
        .client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            b"synthetic-integrity",
            &key("s3-integrity-upload"),
        )
        .await
        .unwrap()
        .value;
    for mode in [2, 3] {
        s3.state.mode.store(mode, Ordering::SeqCst);
        assert!(
            fixture
                .http
                .client
                .download_proposal_attachment(&uploaded, "support")
                .await
                .is_err(),
            "wrong hash/size is refused"
        );
    }
    s3.state.mode.store(0, Ordering::SeqCst);
    let requests = s3.state.requests.load(Ordering::SeqCst);
    assert!(
        !raw_upload(&fixture.http, &draft, "support", "s3-stale-etag")
            .await
            .status()
            .is_success(),
        "stale ETag is refused before staging or transport"
    );
    assert!(
        !raw_upload(&fixture.http, &draft, "support", "s3-integrity-upload")
            .await
            .status()
            .is_success(),
        "a changed idempotent payload is refused before transport"
    );
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state SET blocked_reason='package-changed'",
            &[],
        )
        .await
        .unwrap();
    assert!(
        !raw_upload(&fixture.http, &uploaded, "support", "s3-blocked-proposal")
            .await
            .status()
            .is_success(),
        "blocked Proposal is refused before staging or transport"
    );
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state SET blocked_reason=NULL",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(s3.state.requests.load(Ordering::SeqCst), requests);
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_attachment_blobs SET backend_id='different-backend'",
            &[],
        )
        .await
        .unwrap();
    assert!(fixture
        .http
        .client
        .download_proposal_attachment(&uploaded, "support")
        .await
        .is_err());
    assert_eq!(
        s3.state.requests.load(Ordering::SeqCst),
        requests,
        "backend refusal precedes GET"
    );
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_attachment_blobs SET backend_id=$1",
            &[&s3.storage.binding_digest()],
        )
        .await
        .unwrap();
    assert_eq!(
        raw_upload(&fixture.http, &uploaded, "unknown-slot", "s3-denied-slot")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let wrong_target = fixture
        .client_for(claims("synthetic-author", "zone-b"))
        .await;
    assert!(
        !raw_upload(&wrong_target, &uploaded, "support", "s3-denied-target")
            .await
            .status()
            .is_success()
    );
    assert_eq!(
        raw_download(&wrong_target, &uploaded).await.status(),
        StatusCode::NOT_FOUND
    );
    let other_owner = fixture
        .client_for(claims("synthetic-other-author", "zone-a"))
        .await;
    assert_eq!(
        raw_upload(&other_owner, &uploaded, "support", "s3-other-owner")
            .await
            .status(),
        StatusCode::NOT_FOUND,
        "another owner cannot discover attachment state on a permitted target"
    );
    assert_eq!(
        raw_download(&other_owner, &uploaded).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s3.state.requests.load(Ordering::SeqCst),
        requests,
        "slot, owner, and current target refusals precede transport"
    );
    let verification = s3.config.activate_attachment_verification().unwrap();
    let policy = verification.binding_digest();
    fixture.database.admin.execute("UPDATE registry_internal.registry_attachment_storage_binding SET verification_policy=$1",&[&policy]).await.unwrap();
    fixture.database.admin.execute("INSERT INTO registry_internal.registry_attachment_verification (sha256,policy_digest,content_type) SELECT sha256,$1,'text/plain' FROM registry_internal.registry_attachment_blobs",&[&policy]).await.unwrap();
    let quarantined = fixture
        .client_with_mutations(
            claims("synthetic-author", "zone-a"),
            fixture
                .mutations
                .as_ref()
                .clone()
                .with_attachment_verification(verification),
        )
        .await;
    assert_eq!(
        raw_download(&quarantined, &uploaded).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s3.state.requests.load(Ordering::SeqCst),
        requests,
        "pending verification precedes GET"
    );
    drop(quarantined);
    drop(other_owner);
    drop(wrong_target);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_document_binding_refusals_precede_s3_and_revise_never_follows_successor() {
    let s3 = S3Fixture::new().await;
    let verification = s3.config.activate_attachment_verification().unwrap();
    let configured_verification = verification.clone();
    let mut source = registry_source(false);
    source["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"] = json!({"id":"review-document","fields":{
        "document":{"type":"document","slot":"support"},"changes":{"type":"changes","recordType":"target","fields":["name"]}}});
    let mut reviewer = source["accessProfiles"]["clerk"].clone();
    reviewer.as_object_mut().unwrap().remove("default");
    reviewer["permissions"]
        .as_object_mut()
        .unwrap()
        .remove("actions");
    reviewer["permissions"]["records"][0]["operations"] = json!(["get"]);
    reviewer["permissions"]["records"][0]
        .as_object_mut()
        .unwrap()
        .remove("writableFields");
    reviewer["permissions"]["proposals"][0]["operations"] = json!(["get-review-context"]);
    reviewer["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("readableInputs");
    reviewer["permissions"]["proposals"][0]["readableContextFields"] =
        json!(["document", "changes"]);
    reviewer["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("readableAttachments");
    reviewer["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("writableAttachments");
    source["accessProfiles"]["reviewer"] = reviewer;
    let storage = s3.storage.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(source),
        claims("synthetic-author", "zone-a"),
        move |service| {
            service
                .with_attachment_storage(storage)
                .with_attachment_verification(configured_verification)
        },
    )
    .await;
    let (audit, _) = registry_breg::audit::test_support::capturing(
        registry_platform_audit::AuditProfile::production_from_secret_bytes(vec![0x64; 32].into())
            .unwrap(),
    );
    let worker = registry_breg::attachment_verification_worker::AttachmentVerificationWorker::new(
        fixture.pool.clone(),
        fixture.identity.clone(),
        registry_breg::postgres::RegistryLockKey::derive(fixture.registry.registry_id()).unwrap(),
        Duration::from_secs(2),
        audit,
        s3.storage.clone(),
        verification.clone(),
    );
    let draft = start(&fixture, "Frozen", "review-s3-start").await;
    let client = &fixture.http.client;
    let uploaded = client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            b"frozen-review-bytes",
            &key("review-s3-upload"),
        )
        .await
        .unwrap()
        .value;
    assert!(worker.run_once().await.unwrap());
    let uploaded = client.read_proposal(&uploaded).await.unwrap().value;
    let prepared = client
        .prepare_proposal(&uploaded, "submit", json!({}), &key("review-s3-submit"))
        .unwrap();
    let submitted = client.execute_proposal(&prepared).await.unwrap().value;
    let requests = s3.state.requests.load(Ordering::SeqCst);
    let context_response = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}/v1/proposals/{}/review-context?accessProfile=reviewer",
            fixture.http.base_url,
            submitted.id()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(context_response.status(), StatusCode::OK);
    let context: Value = context_response.json().await.unwrap();
    assert_eq!(
        s3.state.requests.load(Ordering::SeqCst),
        requests,
        "context metadata never fetches object bytes"
    );
    let path = format!(
        "{}&accessProfile=reviewer",
        context["context"]["fields"]["document"]["download"]["path"]
            .as_str()
            .unwrap()
    );
    let download = |base: &str, path: &str| {
        registry_platform_httputil::reqwest_client()
            .get(format!("{base}{path}"))
            .send()
    };
    let response = download(&fixture.http.base_url, &path).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.bytes().await.unwrap().as_ref(),
        b"frozen-review-bytes"
    );
    let requests = s3.state.requests.load(Ordering::SeqCst);
    for (denied, expected) in [
        (
            path.replace("submissionVersion=1", "submissionVersion=2"),
            StatusCode::NOT_FOUND,
        ),
        (
            path.replace("reviewContextField=document", "reviewContextField=changes"),
            StatusCode::NOT_FOUND,
        ),
        (
            path.replace("attachments/support", "attachments/hidden"),
            StatusCode::NOT_FOUND,
        ),
        (
            path.replace("accessProfile=reviewer", "accessProfile=clerk"),
            StatusCode::FORBIDDEN,
        ),
        (
            path.replace(
                context["effectDigest"]
                    .as_str()
                    .unwrap()
                    .replace(':', "%3A")
                    .as_str(),
                &format!("sha256%3A{}", "f".repeat(64)),
            ),
            StatusCode::NOT_FOUND,
        ),
        (
            path.replace(
                context["context"]["contract"]["schemaDigest"]
                    .as_str()
                    .unwrap()
                    .replace(':', "%3A")
                    .as_str(),
                &format!("sha256%3A{}", "e".repeat(64)),
            ),
            StatusCode::NOT_FOUND,
        ),
    ] {
        assert_eq!(
            download(&fixture.http.base_url, &denied)
                .await
                .unwrap()
                .status(),
            expected,
            "{denied}"
        );
    }
    let wrong_owner = fixture.client_for(claims("other-author", "zone-a")).await;
    let wrong_target = fixture
        .client_for(claims("synthetic-author", "zone-b"))
        .await;
    for http in [&wrong_owner, &wrong_target] {
        assert_eq!(
            download(&http.base_url, &path).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
    }
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_attachments SET byte_size=byte_size+1",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        download(&fixture.http.base_url, &path)
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND,
        "live metadata must equal frozen manifest"
    );
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_attachments SET byte_size=byte_size-1",
            &[],
        )
        .await
        .unwrap();
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_attachment_blobs SET backend_id='different-backend'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        download(&fixture.http.base_url, &path)
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_attachment_blobs SET backend_id=$1",
            &[&s3.storage.binding_digest()],
        )
        .await
        .unwrap();
    assert_eq!(
        s3.state.requests.load(Ordering::SeqCst),
        requests,
        "binding, field, owner and current disclosure refusals precede external reads"
    );
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_attachment_verification SET verdict='rejected'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        download(&fixture.http.base_url, &path)
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND,
        "current quarantine conceals saved document link"
    );
    assert_eq!(
        s3.state.requests.load(Ordering::SeqCst),
        requests,
        "quarantine admission precedes external read"
    );
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_attachment_verification SET verdict='approved'",
            &[],
        )
        .await
        .unwrap();
    for mode in [1, 2, 3] {
        s3.state.mode.store(mode, Ordering::SeqCst);
        assert_eq!(
            download(&fixture.http.base_url, &path)
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable or corrupt bytes never escape"
        );
    }
    s3.state.mode.store(0, Ordering::SeqCst);
    // A refused manual application lets the party revise the submission.
    assert_eq!(
        fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_state
                 SET blocked_reason='application-refused', workflow_revision=workflow_revision+1,
                     updated_at=transaction_timestamp()
                 WHERE action_id='correct-name' AND proposal_id=$1",
                &[&uuid::Uuid::parse_str(submitted.id()).unwrap()],
            )
            .await
            .unwrap(),
        1
    );
    let submitted = client.read_proposal(&submitted).await.unwrap().value;
    let revise = client
        .prepare_proposal(&submitted, "revise", json!({}), &key("review-s3-revise"))
        .unwrap();
    let revised = client.execute_proposal(&revise).await.unwrap().value;
    let successor = client
        .upload_proposal_attachment(
            &revised,
            "support",
            "text/plain",
            b"successor-review-bytes",
            &key("review-s3-successor-upload"),
        )
        .await
        .unwrap()
        .value;
    assert!(worker.run_once().await.unwrap());
    let successor = client.read_proposal(&successor).await.unwrap().value;
    let submit = client
        .prepare_proposal(
            &successor,
            "submit",
            json!({}),
            &key("review-s3-successor-submit"),
        )
        .unwrap();
    let successor = client.execute_proposal(&submit).await.unwrap().value;
    let requests = s3.state.requests.load(Ordering::SeqCst);
    assert_eq!(
        download(&fixture.http.base_url, &path)
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s3.state.requests.load(Ordering::SeqCst),
        requests,
        "a stale link must never fetch successor bytes"
    );
    let current: Value = download(
        &fixture.http.base_url,
        &format!(
            "/v1/proposals/{}/review-context?accessProfile=reviewer",
            successor.id()
        ),
    )
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let current_path = format!(
        "{}&accessProfile=reviewer",
        current["context"]["fields"]["document"]["download"]["path"]
            .as_str()
            .unwrap()
    );
    let cancel = client
        .prepare_proposal(&successor, "cancel", json!({}), &key("review-s3-cancel"))
        .unwrap();
    client.execute_proposal(&cancel).await.unwrap();
    cleanup(&fixture, s3.storage.clone())
        .with_verification_policy_for_test(verification.binding_digest())
        .erase(
            registry_breg::proposal_retention::ProposalDetailErasureScope {
                action_id: "correct-name",
                proposal_id: uuid::Uuid::parse_str(successor.id()).unwrap(),
                submission_version: 2,
            },
        )
        .await
        .unwrap();
    let requests = s3.state.requests.load(Ordering::SeqCst);
    assert_eq!(
        download(&fixture.http.base_url, &current_path)
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND,
        "operator erasure conceals saved current document link"
    );
    assert_eq!(s3.state.requests.load(Ordering::SeqCst), requests);
    drop(wrong_owner);
    drop(wrong_target);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_s3_put_retains_durable_staging_for_operator_cleanup() {
    // The storage attempt must outlive the upload it belongs to.
    let s3 = S3Fixture::with_timeouts(50_000, 5_000).await;
    let storage = s3.storage.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        registry(false),
        claims("synthetic-author", "zone-a"),
        move |mutations| mutations.with_attachment_storage(storage),
    )
    .await;
    let draft = start(&fixture, "After", "s3-interrupted-start").await;
    // Only the interrupted upload runs out of time, and only once the object
    // store holds its request; everything else keeps the ordinary budget.
    let out_of_time = Arc::new(tokio::sync::Notify::new());
    let interrupted_upload = fixture
        .client_with_mutations(
            claims("synthetic-author", "zone-a"),
            (*fixture.mutations)
                .clone()
                .with_proposal_write_expiry_for_test(out_of_time.clone()),
        )
        .await;
    s3.state.mode.store(4, Ordering::SeqCst);
    let (refused, ()) = tokio::join!(
        raw_upload(
            &interrupted_upload,
            &draft,
            "support",
            "s3-interrupted-upload"
        ),
        async {
            s3.state.put_entered.notified().await;
            out_of_time.notify_one();
        }
    );
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(s3.state.puts.load(Ordering::SeqCst), 1);
    let row=fixture.database.admin.query_one("SELECT state,(SELECT count(*) FROM registry_internal.registry_proposal_attachments) FROM registry_internal.registry_attachment_blobs",&[]).await.unwrap();
    assert_eq!(row.get::<_, String>(0), "staged");
    assert_eq!(row.get::<_, i64>(1), 0);
    assert_eq!(
        fixture
            .http
            .client
            .read_proposal(&draft)
            .await
            .unwrap()
            .value
            .revision(),
        draft.revision(),
        "timed out effects do not commit"
    );
    s3.state.mode.store(0, Ordering::SeqCst);
    fixture.database.admin.execute("UPDATE registry_internal.registry_attachment_blobs SET created_at=clock_timestamp()-interval '11 minutes'",&[]).await.unwrap();
    let result = cleanup(&fixture, s3.storage.clone())
        .cleanup_attachments()
        .await
        .unwrap();
    assert_eq!(result.pending_external_deletions, 0);
    assert_eq!(result.external_deletion_tombstones, 1);
    assert_eq!(s3.state.deletes.load(Ordering::SeqCst), 1);
    assert!(s3.state.bytes.lock().await.is_empty());
    drop(interrupted_upload);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_verifier_worker_releases_only_exact_approved_bytes() {
    use registry_breg::attachment_verification_worker::AttachmentVerificationWorker;
    use registry_breg::postgres::RegistryLockKey;
    use registry_platform_audit::AuditProfile;
    let s3 = S3Fixture::new().await;
    let storage = s3.storage.clone();
    let verification = s3.config.activate_attachment_verification().unwrap();
    let configured_verification = verification.clone();
    let mut source = registry_source(false);
    source["actions"]["correct-name"]["execution"]["proposal"]["attachments"][0]["contentTypes"] =
        json!(["text/plain", "application/pdf"]);
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(source),
        claims("synthetic-author", "zone-a"),
        move |mutations| {
            mutations
                .with_attachment_storage(storage)
                .with_attachment_verification(configured_verification)
        },
    )
    .await;
    let (audit, capture) = registry_breg::audit::test_support::capturing(
        AuditProfile::production_from_secret_bytes(vec![0x63; 32].into()).unwrap(),
    );
    let worker = AttachmentVerificationWorker::new(
        fixture.pool.clone(),
        fixture.identity.clone(),
        RegistryLockKey::derive(fixture.registry.registry_id()).unwrap(),
        Duration::from_secs(2),
        audit,
        s3.storage.clone(),
        verification,
    );
    let draft = start(&fixture, "After", "verifier-start").await;
    let client = &fixture.http.client;
    let approved = client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            b"approved-exact-bytes",
            &key("verifier-upload"),
        )
        .await
        .unwrap()
        .value;
    assert!(client
        .download_proposal_attachment(&approved, "support")
        .await
        .is_err());
    assert_eq!(
        raw_download(&fixture.http, &approved).await.status(),
        StatusCode::NOT_FOUND
    );
    assert!(worker.run_once().await.unwrap());
    let approved = client.read_proposal(&approved).await.unwrap().value;
    assert_eq!(
        client
            .download_proposal_attachment(&approved, "support")
            .await
            .unwrap()
            .value
            .as_bytes(),
        b"approved-exact-bytes"
    );

    assert_eq!(
        fixture
            .database
            .admin
            .query_one(
                "SELECT verdict FROM registry_internal.registry_attachment_verification",
                &[]
            )
            .await
            .unwrap()
            .get::<_, String>(0),
        "approved"
    );

    // A verdict binds media type as well as bytes and policy. Keep the first
    // reference live so its approved decision remains available for deduplication.
    let other = start(&fixture, "Other media", "verifier-media-start").await;
    let other = client
        .upload_proposal_attachment(
            &other,
            "support",
            "application/pdf",
            b"approved-exact-bytes",
            &key("verifier-media-upload"),
        )
        .await
        .unwrap()
        .value;
    let bindings = fixture.database.admin.query("SELECT content_type,verdict,sha256 FROM registry_internal.registry_attachment_verification ORDER BY content_type",&[]).await.unwrap();
    assert_eq!(bindings.len(), 2);
    assert_eq!(bindings[0].get::<_, String>(0), "application/pdf");
    assert_eq!(bindings[0].get::<_, String>(1), "pending");
    assert_eq!(bindings[1].get::<_, String>(1), "approved");
    assert_eq!(
        bindings[0].get::<_, String>(2),
        bindings[1].get::<_, String>(2)
    );
    let blobs: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_attachment_blobs",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        blobs, 1,
        "same hash shares blob identity, never a verdict for another media type"
    );
    assert_eq!(
        raw_download(&fixture.http, &other).await.status(),
        StatusCode::NOT_FOUND
    );
    s3.state.verifier_mode.store(1, Ordering::SeqCst);
    assert!(worker.run_once().await.unwrap());
    assert_eq!(
        raw_download(&fixture.http, &other).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        client
            .download_proposal_attachment(&approved, "support")
            .await
            .unwrap()
            .value
            .as_bytes(),
        b"approved-exact-bytes"
    );
    let cancel = client
        .prepare_proposal(&other, "cancel", json!({}), &key("verifier-media-cancel"))
        .unwrap();
    let other = client.execute_proposal(&cancel).await.unwrap().value;
    cleanup(&fixture, s3.storage.clone())
        .with_verification_policy_for_test(
            s3.config
                .activate_attachment_verification()
                .unwrap()
                .binding_digest(),
        )
        .erase(
            registry_breg::proposal_retention::ProposalDetailErasureScope {
                action_id: "correct-name",
                proposal_id: uuid::Uuid::parse_str(other.id()).unwrap(),
                submission_version: 1,
            },
        )
        .await
        .unwrap();

    // The previous approval cannot release replacement bytes in the same slot.
    s3.state.verifier_mode.store(1, Ordering::SeqCst);
    let rejected = client
        .upload_proposal_attachment(
            &approved,
            "support",
            "text/plain",
            b"replacement-rejected",
            &key("verifier-replace"),
        )
        .await
        .unwrap()
        .value;
    assert!(client
        .download_proposal_attachment(&rejected, "support")
        .await
        .is_err());
    assert!(worker.run_once().await.unwrap());
    assert!(client
        .download_proposal_attachment(&rejected, "support")
        .await
        .is_err());

    assert_eq!(
        raw_download(&fixture.http, &rejected).await.status(),
        StatusCode::NOT_FOUND
    );

    assert_eq!(
        fixture
            .database
            .admin
            .query_one(
                "SELECT verdict FROM registry_internal.registry_attachment_verification",
                &[]
            )
            .await
            .unwrap()
            .get::<_, String>(0),
        "rejected"
    );

    // An approval the verifier gives after the transport deadline is no
    // verdict: it still holds its answer when the pass ends.
    s3.state.verifier_mode.store(2, Ordering::SeqCst);
    let pending = client
        .upload_proposal_attachment(
            &rejected,
            "support",
            "text/plain",
            b"replacement-timeout",
            &key("verifier-timeout"),
        )
        .await
        .unwrap()
        .value;
    assert!(worker.run_once().await.unwrap());
    s3.state.verifier_release.notify_one();
    assert!(client
        .download_proposal_attachment(&pending, "support")
        .await
        .is_err());
    assert_eq!(
        raw_download(&fixture.http, &pending).await.status(),
        StatusCode::NOT_FOUND
    );
    let rows = fixture
        .database
        .admin
        .query(
            "SELECT verdict.verdict, job.attempt
           FROM registry_internal.registry_attachment_verification AS verdict
           JOIN registry_internal.registry_attachment_verification_jobs AS job
             ON job.verification_id = verdict.verification_id
          ORDER BY verdict.verdict",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| (row.get::<_, String>(0), row.get::<_, i16>(1)))
            .collect::<Vec<_>>(),
        vec![("pending".into(), 1)]
    );
    let requests = s3.state.verifier_bytes.lock().await;
    assert_eq!(
        *requests,
        vec![
            b"approved-exact-bytes".to_vec(),
            b"approved-exact-bytes".to_vec(),
            b"replacement-rejected".to_vec(),
            b"replacement-timeout".to_vec()
        ]
    );
    drop(requests);
    assert_eq!(
        *s3.state.verifier_content_types.lock().await,
        vec!["text/plain", "application/pdf", "text/plain", "text/plain"]
    );
    let audit = capture.entries();
    postgres_harness::assert_audit_identity_goldens(&audit);
    for entry in &audit {
        assert_eq!(
            entry["record"]["activationId"],
            fixture.identity.activation_id
        );
    }
    assert!(audit
        .iter()
        .any(|record| record.to_string().contains("approved")));
    assert!(audit
        .iter()
        .any(|record| record.to_string().contains("rejected")));
    assert!(audit
        .iter()
        .any(|record| record.to_string().contains("retry-pending")));
    fixture.finish().await;
}

/// The verification job of one verdict row, read through the shared dispatch
/// job table: `(state, attempt, due in the future)`.
async fn verification_jobs(fixture: &client_http::ClientFixture) -> Vec<(String, i16, bool)> {
    fixture
        .database
        .admin
        .query(
            "SELECT job.state, job.attempt,
                    COALESCE(job.next_attempt_at > transaction_timestamp(), false)
               FROM registry_internal.registry_attachment_verification_jobs AS job
              ORDER BY job.updated_at, job.verification_id",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect()
}

/// The attachment verification entries in append order, each with the index
/// of the attempt it answers and its verification reference: attempts are
/// numbered in the order their reference first appears.
fn verification_attempts(entries: &[Value]) -> Vec<(usize, String, String)> {
    let mut references: Vec<String> = Vec::new();
    entries
        .iter()
        .filter(|entry| entry["record"]["kind"] == "attachmentVerification")
        .map(|entry| {
            let reference = entry["record"]["verificationReference"]
                .as_str()
                .unwrap()
                .to_owned();
            let index = references
                .iter()
                .position(|known| *known == reference)
                .unwrap_or_else(|| {
                    references.push(reference.clone());
                    references.len() - 1
                });
            (
                index,
                format!(
                    "{}:{}",
                    entry["record"]["phase"].as_str().unwrap(),
                    entry["record"]["outcome"].as_str().unwrap()
                ),
                reference,
            )
        })
        .collect()
}

/// `verification_attempts` without the references.
fn attempt_outcomes(entries: &[Value]) -> Vec<(usize, String)> {
    verification_attempts(entries)
        .into_iter()
        .map(|(index, outcome, _)| (index, outcome))
        .collect()
}

fn outcomes(expected: &[(usize, &str)]) -> Vec<(usize, String)> {
    expected
        .iter()
        .map(|(index, outcome)| (*index, (*outcome).to_owned()))
        .collect()
}

/// The audit key every verification test worker hashes references with.
fn verification_audit_profile() -> registry_platform_audit::AuditProfile {
    registry_platform_audit::AuditProfile::production_from_secret_bytes(vec![0x63; 32].into())
        .unwrap()
}

/// A registry whose mutations store attachments in `s3` under its verifier,
/// with a capturing audit for the workers `verification_worker` builds.
async fn verification_fixture(
    s3: &S3Fixture,
) -> (
    client_http::ClientFixture,
    registry_breg::attachment_verification::AttachmentVerification,
    registry_breg::audit::RegistryAudit,
    registry_breg::audit::test_support::AuditCapture,
) {
    let storage = s3.storage.clone();
    let verification = s3.config.activate_attachment_verification().unwrap();
    let configured_verification = verification.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        registry(false),
        claims("synthetic-author", "zone-a"),
        move |mutations| {
            mutations
                .with_attachment_storage(storage)
                .with_attachment_verification(configured_verification)
        },
    )
    .await;
    let (audit, capture) =
        registry_breg::audit::test_support::capturing(verification_audit_profile());
    (fixture, verification, audit, capture)
}

fn verification_worker(
    fixture: &client_http::ClientFixture,
    s3: &S3Fixture,
    verification: &registry_breg::attachment_verification::AttachmentVerification,
    audit: &registry_breg::audit::RegistryAudit,
) -> registry_breg::attachment_verification_worker::AttachmentVerificationWorker {
    registry_breg::attachment_verification_worker::AttachmentVerificationWorker::new(
        fixture.pool.clone(),
        fixture.identity.clone(),
        registry_breg::postgres::RegistryLockKey::derive(fixture.registry.registry_id()).unwrap(),
        Duration::from_secs(2),
        audit.clone(),
        s3.storage.clone(),
        verification.clone(),
    )
}

/// Upload `bytes` to a fresh Proposal's `support` slot and return the
/// Proposal and the verification id of its verdict row.
async fn upload_for_verification(
    fixture: &client_http::ClientFixture,
    name: &str,
    bytes: &[u8],
) -> (registry_breg_client::BRegProposal, uuid::Uuid) {
    let draft = start(fixture, "After", name).await;
    let draft = fixture
        .http
        .client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            bytes,
            &key(&format!("{name}-upload")),
        )
        .await
        .unwrap()
        .value;
    let verification_id = fixture
        .database
        .admin
        .query_one(
            "SELECT verdict.verification_id
               FROM registry_internal.registry_attachment_verification AS verdict
              WHERE verdict.sha256 = encode(sha256($1::bytea), 'hex')",
            &[&bytes],
        )
        .await
        .unwrap()
        .get(0);
    (draft, verification_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verification_runs_on_the_shared_dispatch_job_table() {
    use registry_breg::attachment_verification_worker::AttachmentVerificationWorker;
    use registry_breg::postgres::RegistryLockKey;
    let s3 = S3Fixture::new().await;
    let storage = s3.storage.clone();
    let verification = s3.config.activate_attachment_verification().unwrap();
    let configured_verification = verification.clone();
    let fixture = client_http::ClientFixture::start_with_mutations(
        registry(false),
        claims("synthetic-author", "zone-a"),
        move |mutations| {
            mutations
                .with_attachment_storage(storage)
                .with_attachment_verification(configured_verification)
        },
    )
    .await;
    let (audit, capture) =
        registry_breg::audit::test_support::capturing(verification_audit_profile());
    let worker = || {
        AttachmentVerificationWorker::new(
            fixture.pool.clone(),
            fixture.identity.clone(),
            RegistryLockKey::derive(fixture.registry.registry_id()).unwrap(),
            Duration::from_secs(2),
            audit.clone(),
            s3.storage.clone(),
            verification.clone(),
        )
    };

    // The verdict row carries no lease of its own: the job table does.
    let lease_columns: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM information_schema.columns
              WHERE table_schema = 'registry_internal'
                AND table_name = 'registry_attachment_verification'
                AND column_name IN ('lease_id', 'lease_expires_at', 'attempts', 'next_attempt_at')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(lease_columns, 0);

    // Nothing due and nothing waiting is a success.
    let idle = worker();
    assert!(!idle.run_once().await.unwrap());
    assert!(idle.last_success().age().is_some());

    // The upload enqueues exactly one due job in the same transaction.
    let draft = start(&fixture, "After", "dispatch-start").await;
    let client = &fixture.http.client;
    let draft = client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            b"dispatch-first",
            &key("dispatch-upload"),
        )
        .await
        .unwrap()
        .value;
    assert_eq!(
        verification_jobs(&fixture).await,
        vec![("pending".into(), 0, false)]
    );
    let joined: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*)
               FROM registry_internal.registry_attachment_verification_jobs AS job
               JOIN registry_internal.registry_attachment_verification AS verdict
                 ON verdict.verification_id = job.verification_id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(joined, 1);

    // A verifier that does not answer schedules a backed-off retry, and a
    // pass that finds only that retry waiting is no success.
    s3.state.verifier_mode.store(2, Ordering::SeqCst);
    let failing = worker();
    assert!(failing.run_once().await.unwrap());
    assert!(failing.last_success().age().is_none());
    assert_eq!(
        verification_jobs(&fixture).await,
        vec![("pending".into(), 1, true)]
    );
    assert!(!failing.run_once().await.unwrap());
    assert!(failing.last_success().age().is_none());

    // Once due again, an approval delivers the job and releases the bytes.
    s3.state.verifier_mode.store(0, Ordering::SeqCst);
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_attachment_verification_jobs
                SET next_attempt_at = transaction_timestamp()",
            &[],
        )
        .await
        .unwrap();
    assert!(failing.run_once().await.unwrap());
    assert!(failing.last_success().age().is_some());
    assert_eq!(
        verification_jobs(&fixture).await,
        vec![("delivered".into(), 2, false)]
    );
    let draft = client.read_proposal(&draft).await.unwrap().value;
    assert_eq!(
        client
            .download_proposal_attachment(&draft, "support")
            .await
            .unwrap()
            .value
            .as_bytes(),
        b"dispatch-first"
    );

    // Retiring a verdict row removes its finished job with it.
    let draft = client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            b"dispatch-second",
            &key("dispatch-replace"),
        )
        .await
        .unwrap()
        .value;
    assert_eq!(
        verification_jobs(&fixture).await,
        vec![("pending".into(), 0, false)]
    );

    // A worker that stopped mid-attempt leaves a lapsed lease. The verdict
    // row it was verifying is retired while it holds the lease, which leaves
    // the leased job in place.
    let lapsed_token = uuid::Uuid::new_v4();
    let lapsed_id: uuid::Uuid = fixture
        .database
        .admin
        .query_one(
            "UPDATE registry_internal.registry_attachment_verification_jobs
                SET state = 'leased', attempt = 1, next_attempt_at = NULL,
                    attempt_started_at = transaction_timestamp() - interval '2 minutes',
                    lease_expires_at = transaction_timestamp() - interval '1 minute',
                    lease_token = $1
              RETURNING verification_id",
            &[&lapsed_token],
        )
        .await
        .unwrap()
        .get(0);
    let _draft = client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            b"dispatch-third",
            &key("dispatch-replace-again"),
        )
        .await
        .unwrap()
        .value;
    let jobs = verification_jobs(&fixture).await;
    assert_eq!(
        jobs,
        vec![("leased".into(), 1, false), ("pending".into(), 0, false)]
    );
    let requests_before = s3.state.verifier_bytes.lock().await.len();

    // The next pass recovers the lapsed lease to a backed-off retry, then
    // verifies the current upload.
    let recovering = worker();
    assert!(recovering.run_once().await.unwrap());
    let mut jobs = verification_jobs(&fixture).await;
    jobs.sort();
    assert_eq!(
        jobs,
        vec![("delivered".into(), 1, false), ("pending".into(), 1, true)]
    );

    // Once due, the job of the retired row is discarded without a verifier
    // request, and its job row goes with it.
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_attachment_verification_jobs
                SET next_attempt_at = transaction_timestamp() WHERE state = 'pending'",
            &[],
        )
        .await
        .unwrap();
    assert!(recovering.run_once().await.unwrap());
    assert_eq!(
        verification_jobs(&fixture).await,
        vec![("delivered".into(), 1, false)]
    );
    assert_eq!(
        s3.state.verifier_bytes.lock().await.len(),
        requests_before + 1,
        "only the current upload reached the verifier"
    );
    let verdicts = fixture
        .database
        .admin
        .query(
            "SELECT verdict FROM registry_internal.registry_attachment_verification",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(verdicts.len(), 1);
    assert_eq!(verdicts[0].get::<_, String>(0), "approved");

    let audit = capture.entries();
    postgres_harness::assert_audit_identity_goldens(&audit);
    let attempts = verification_attempts(&audit);
    assert_eq!(
        attempt_outcomes(&audit),
        outcomes(&[
            // The verifier that did not answer.
            (0, "attempt:started"),
            (0, "terminal:retry-pending"),
            // Its retry, approved.
            (1, "attempt:started"),
            (1, "terminal:approved"),
            // Lapsed-lease recovery commits and answers that lease as
            // unfinished before the pass claims and verifies the current
            // upload.
            (2, "terminal:unfinished"),
            (3, "attempt:started"),
            (3, "terminal:approved"),
            // The retired row's retry, discarded without a verifier request.
            (4, "attempt:started"),
            (4, "terminal:discarded"),
        ])
    );
    // The recovered entry answers the lapsed lease itself: its reference is
    // keyed by that lease's verification id and token.
    let lapsed_reference = verification_audit_profile()
        .key_hasher()
        .audit_reference_hash(
            "breg-attachment-verification-v2",
            &fixture.identity.activation_id,
            &format!("{lapsed_id}:{lapsed_token}"),
        )
        .unwrap();
    assert_eq!(attempts[4].2, lapsed_reference);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verdict_for_an_upload_retired_mid_verify_is_discarded() {
    // The verifier holds its answer until the test releases it, so the
    // timeout must outlast the retirement below.
    let s3 = S3Fixture::with_timeouts(10_000, 45_000).await;
    let (fixture, verification, audit, capture) = verification_fixture(&s3).await;
    let (draft, retired_id) =
        upload_for_verification(&fixture, "mid-verify", b"mid-verify-first").await;

    s3.state.verifier_mode.store(3, Ordering::SeqCst);
    let worker = verification_worker(&fixture, &s3, &verification, &audit);
    let pass = tokio::spawn(async move { worker.run_once().await });
    tokio::time::timeout(
        Duration::from_secs(20),
        s3.state.verifier_entered.notified(),
    )
    .await
    .expect("the worker reaches the verifier");

    // While the verifier runs under a live lease, a replacement upload
    // retires the verdict row it was asked about.
    let lease_live: bool = fixture
        .database
        .admin
        .query_one(
            "SELECT state = 'leased' AND lease_expires_at > transaction_timestamp()
               FROM registry_internal.registry_attachment_verification_jobs
              WHERE verification_id = $1",
            &[&retired_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(lease_live);
    fixture
        .http
        .client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            b"mid-verify-second",
            &key("mid-verify-replace"),
        )
        .await
        .unwrap();
    let retired: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_attachment_verification
              WHERE verification_id = $1",
            &[&retired_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(retired, 0);

    s3.state.verifier_release.notify_one();
    assert!(pass.await.unwrap().unwrap());

    // The approval reached no verdict row, the finished job went with its
    // retired row, and the replacement still waits for its own verdict.
    let verdicts = fixture
        .database
        .admin
        .query(
            "SELECT verdict FROM registry_internal.registry_attachment_verification",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(verdicts.len(), 1);
    assert_eq!(verdicts[0].get::<_, String>(0), "pending");
    assert_eq!(
        verification_jobs(&fixture).await,
        vec![("pending".into(), 0, false)]
    );
    assert_eq!(s3.state.verifier_bytes.lock().await.len(), 1);
    assert_eq!(
        attempt_outcomes(&capture.entries()),
        outcomes(&[(0, "attempt:started"), (0, "terminal:discarded")])
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_lease_token_neither_loads_content_nor_records_a_verdict() {
    use registry_breg::attachment_store::test_support::{
        load_leased_content, record_leased_verdict,
    };
    use registry_breg::mutation::MutationError;
    let s3 = S3Fixture::new().await;
    let (fixture, _verification, _audit, _capture) = verification_fixture(&s3).await;
    let (_draft, verification_id) =
        upload_for_verification(&fixture, "stale-lease", b"stale-lease-bytes").await;
    let (mut client, connection) = fixture.database.connect_admin().await;

    let lease = |token: uuid::Uuid, live: bool| {
        let expires = if live {
            "transaction_timestamp() + interval '1 minute'"
        } else {
            "transaction_timestamp() - interval '1 minute'"
        };
        format!(
            "UPDATE registry_internal.registry_attachment_verification_jobs
                SET state = 'leased', attempt = 1, next_attempt_at = NULL,
                    attempt_started_at = transaction_timestamp() - interval '2 minutes',
                    lease_expires_at = {expires}, lease_token = '{token}'
              WHERE verification_id = '{verification_id}'"
        )
    };
    let first = uuid::Uuid::new_v4();
    let second = uuid::Uuid::new_v4();

    // The live lease loads the content.
    client.batch_execute(&lease(first, true)).await.unwrap();
    let transaction = client.transaction().await.unwrap();
    assert!(load_leased_content(&transaction, verification_id, first)
        .await
        .unwrap());
    transaction.rollback().await.unwrap();

    // After the lease lapses, its token is refused by both.
    client.batch_execute(&lease(first, false)).await.unwrap();
    let transaction = client.transaction().await.unwrap();
    assert_eq!(
        load_leased_content(&transaction, verification_id, first).await,
        Err(MutationError::PreconditionFailed)
    );
    assert_eq!(
        record_leased_verdict(&transaction, verification_id, first, true).await,
        Err(MutationError::PreconditionFailed)
    );
    transaction.rollback().await.unwrap();

    // After the job is leased again under a new token, the old one is
    // refused by both while the new one records the verdict.
    client.batch_execute(&lease(second, true)).await.unwrap();
    let transaction = client.transaction().await.unwrap();
    assert_eq!(
        load_leased_content(&transaction, verification_id, first).await,
        Err(MutationError::PreconditionFailed)
    );
    assert_eq!(
        record_leased_verdict(&transaction, verification_id, first, true).await,
        Err(MutationError::PreconditionFailed)
    );
    assert_eq!(
        record_leased_verdict(&transaction, verification_id, second, false).await,
        Ok(true)
    );
    transaction.commit().await.unwrap();
    let verdict: String = client
        .query_one(
            "SELECT verdict FROM registry_internal.registry_attachment_verification
              WHERE verification_id = $1",
            &[&verification_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(verdict, "rejected");
    drop(client);
    connection.await.unwrap();
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_job_whose_verdict_is_already_decided_ends_without_a_verifier_request() {
    let s3 = S3Fixture::new().await;
    let (fixture, verification, audit, capture) = verification_fixture(&s3).await;
    let (_draft, verification_id) =
        upload_for_verification(&fixture, "decided", b"decided-bytes").await;
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_attachment_verification
                SET verdict = 'approved' WHERE verification_id = $1",
            &[&verification_id],
        )
        .await
        .unwrap();

    let worker = verification_worker(&fixture, &s3, &verification, &audit);
    assert!(worker.run_once().await.unwrap());
    assert_eq!(s3.state.verifier_bytes.lock().await.len(), 0);
    assert_eq!(
        verification_jobs(&fixture).await,
        vec![("delivered".into(), 1, false)]
    );
    assert_eq!(
        attempt_outcomes(&capture.entries()),
        outcomes(&[(0, "attempt:started"), (0, "terminal:discarded")])
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pending_verdict_without_a_running_job_holds_back_worker_success() {
    let s3 = S3Fixture::new().await;
    let (fixture, verification, audit, _capture) = verification_fixture(&s3).await;
    let worker = || verification_worker(&fixture, &s3, &verification, &audit);
    let decide = |verification_id: uuid::Uuid| {
        let admin = &fixture.database.admin;
        async move {
            admin
                .execute(
                    "UPDATE registry_internal.registry_attachment_verification
                        SET verdict = 'approved' WHERE verification_id = $1",
                    &[&verification_id],
                )
                .await
                .unwrap();
        }
    };

    // A pending verdict whose job is gone waits for nothing a pass would
    // claim, and the pass that finds it is no success.
    let (_draft, lost) = upload_for_verification(&fixture, "lost-job", b"lost-job-bytes").await;
    fixture
        .database
        .admin
        .execute(
            "DELETE FROM registry_internal.registry_attachment_verification_jobs
              WHERE verification_id = $1",
            &[&lost],
        )
        .await
        .unwrap();
    let pass = worker();
    assert!(!pass.run_once().await.unwrap());
    assert!(pass.last_success().age().is_none());
    decide(lost).await;

    // So is a pending verdict whose job dead-lettered.
    let (_draft, dead) = upload_for_verification(&fixture, "dead-job", b"dead-job-bytes").await;
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_attachment_verification_jobs
                SET state = 'dead-lettered', attempt = 32767, next_attempt_at = NULL,
                    dead_lettered_at = transaction_timestamp()
              WHERE verification_id = $1",
            &[&dead],
        )
        .await
        .unwrap();
    let pass = worker();
    assert!(!pass.run_once().await.unwrap());
    assert!(pass.last_success().age().is_none());

    // Once no verifiable verdict is stranded, an idle pass is a success.
    decide(dead).await;
    let pass = worker();
    assert!(!pass.run_once().await.unwrap());
    assert!(pass.last_success().age().is_some());
    fixture.finish().await;
}

/// Sets the verdict on the verified `bytes` under the configured policy.
async fn set_verdict(fixture: &client_http::ClientFixture, bytes: &[u8], verdict: &str) {
    let changed = fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_attachment_verification SET verdict = $2
              WHERE sha256 = encode(sha256($1::bytea), 'hex')",
            &[&bytes, &verdict],
        )
        .await
        .unwrap();
    assert_eq!(changed, 1);
}

/// Live record references as `(record, slot, sha256)`.
async fn promoted_references(
    fixture: &client_http::ClientFixture,
) -> BTreeSet<(uuid::Uuid, String, String)> {
    fixture
        .database
        .admin
        .query(
            "SELECT record_id, slot_id, sha256
               FROM registry_internal.registry_record_attachments WHERE erased_at IS NULL",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect()
}

/// A promoted Proposal file reaches the record as a reference to the S3
/// object the Proposal stored. The apply writes nothing to S3, the record
/// download reads that object, and Proposal erasure leaves it in place. A
/// file whose verdict turned pending or rejected after submission refuses
/// the apply with 412 `precondition.failed`, and nothing is promoted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn promotion_references_the_verified_s3_object_and_refuses_unverified_bytes() {
    use registry_breg_client::BRegProblemCode;
    use sha2::{Digest, Sha256};
    const BYTES: &[u8] = b"promoted-exact-bytes";
    let s3 = S3Fixture::new().await;
    let storage = s3.storage.clone();
    let verification = s3.config.activate_attachment_verification().unwrap();
    let configured_verification = verification.clone();
    let mut source = registry_source(false);
    source["recordTypes"]["target"]["attachments"] = json!([{"id":"evidence","maximumBytes":4096,
        "contentTypes":["text/plain"],"classification":"restricted","writeOnce":true}]);
    source["accessProfiles"]["clerk"]["permissions"]["records"][0]["readableAttachments"] =
        json!(["evidence"]);
    source["actions"]["correct-name"]["plan"]["effects"][0]["attachments"] =
        json!({"evidence":{"fromAttachment":"support"}});
    // Record reads use the same S3 storage, as startup configures them.
    let fixture = client_http::ClientFixture::start_with_attachment_storage(
        compile(source),
        claims("synthetic-author", "zone-a"),
        storage,
        move |mutations| mutations.with_attachment_verification(configured_verification),
    )
    .await;
    let (audit, _capture) =
        registry_breg::audit::test_support::capturing(verification_audit_profile());
    let worker = verification_worker(&fixture, &s3, &verification, &audit);
    let client = &fixture.http.client;
    let draft = start(&fixture, "After", "promotion-start").await;
    let uploaded = client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            BYTES,
            &key("promotion-upload"),
        )
        .await
        .unwrap()
        .value;
    assert!(worker.run_once().await.unwrap());
    let uploaded = client.read_proposal(&uploaded).await.unwrap().value;
    let submit = client
        .prepare_proposal(&uploaded, "submit", json!({}), &key("promotion-submit"))
        .unwrap();
    let submitted = client.execute_proposal(&submit).await.unwrap().value;
    let target: uuid::Uuid = fixture
        .database
        .admin
        .query_one(
            "SELECT DISTINCT record_id FROM registry_internal.registry_revisions",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let blobs = || async {
        fixture
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_attachment_blobs",
                &[],
            )
            .await
            .unwrap()
            .get::<_, i64>(0)
    };
    assert_eq!(blobs().await, 1);
    let puts = s3.state.puts.load(Ordering::SeqCst);
    assert_eq!(puts, 1);

    for verdict in ["rejected", "pending"] {
        set_verdict(&fixture, BYTES, verdict).await;
        let apply = client
            .prepare_proposal(
                &submitted,
                "apply",
                json!({"submissionVersion":1,"effectDigest":submitted.effect_digest().unwrap(),
                    "reason":"promotion-reason"}),
                &key(&format!("promotion-apply-{verdict}")),
            )
            .unwrap();
        let refused = client
            .execute_proposal(&apply)
            .await
            .expect_err("a file without an approved verdict is not promoted");
        assert_eq!(refused.status(), Some(412), "{verdict}");
        assert_eq!(
            refused.problem_code(),
            Some(BRegProblemCode::PreconditionFailed),
            "{verdict}"
        );
        assert!(promoted_references(&fixture).await.is_empty(), "{verdict}");
    }

    set_verdict(&fixture, BYTES, "approved").await;
    let apply = client
        .prepare_proposal(
            &submitted,
            "apply",
            json!({"submissionVersion":1,"effectDigest":submitted.effect_digest().unwrap(),
                "reason":"promotion-reason"}),
            &key("promotion-apply-approved"),
        )
        .unwrap();
    let applied = client.execute_proposal(&apply).await.unwrap().value;
    let sha256 = hex::encode(Sha256::digest(BYTES));
    assert_eq!(
        promoted_references(&fixture).await,
        BTreeSet::from([(target, "evidence".to_owned(), sha256.clone())])
    );
    assert_eq!(blobs().await, 1, "the record refers to the Proposal's blob");
    assert_eq!(
        s3.state.puts.load(Ordering::SeqCst),
        puts,
        "promotion copies nothing"
    );
    let read_record = || async {
        client
            .download_record_attachment("targets", &target.to_string(), "evidence", Some("clerk"))
            .await
            .unwrap()
            .value
    };
    assert_eq!(read_record().await.as_bytes(), BYTES);

    let erased = cleanup(&fixture, s3.storage.clone())
        .with_verification_policy_for_test(verification.binding_digest())
        .erase(
            registry_breg::proposal_retention::ProposalDetailErasureScope {
                action_id: "correct-name",
                proposal_id: uuid::Uuid::parse_str(applied.id()).unwrap(),
                submission_version: 1,
            },
        )
        .await
        .unwrap();
    assert_eq!(erased.pending_external_deletions, 0);
    let cleaned = cleanup(&fixture, s3.storage.clone())
        .with_verification_policy_for_test(verification.binding_digest())
        .cleanup_attachments()
        .await
        .unwrap();
    assert_eq!(cleaned.pending_external_deletions, 0);
    assert_eq!(s3.state.deletes.load(Ordering::SeqCst), 0);
    assert_eq!(s3.state.bytes.lock().await.len(), 1);
    assert_eq!(blobs().await, 1);
    assert_eq!(read_record().await.as_bytes(), BYTES);
    fixture.finish().await;
}

/// Apply checks the verdict when it rebuilds the file manifest, then writes
/// its effects, then promotes. A verdict that turns to rejected after the
/// manifest check is still caught: the promotion rechecks the frozen file
/// under the content-hash lock inside the apply transaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn promotion_rechecks_a_verdict_rejected_after_the_manifest_check() {
    use registry_breg_client::BRegProblemCode;
    const BYTES: &[u8] = b"promoted-recheck-bytes";
    const PAUSE: i64 = 732_995_221;
    let s3 = S3Fixture::new().await;
    let verification = s3.config.activate_attachment_verification().unwrap();
    let configured_verification = verification.clone();
    let mut source = registry_source(false);
    source["recordTypes"]["target"]["attachments"] = json!([{"id":"evidence","maximumBytes":4096,
        "contentTypes":["text/plain"],"classification":"restricted","writeOnce":true}]);
    source["accessProfiles"]["clerk"]["permissions"]["records"][0]["readableAttachments"] =
        json!(["evidence"]);
    source["actions"]["correct-name"]["plan"]["effects"][0]["attachments"] =
        json!({"evidence":{"fromAttachment":"support"}});
    let fixture = client_http::ClientFixture::start_with_attachment_storage(
        compile(source),
        claims("synthetic-author", "zone-a"),
        s3.storage.clone(),
        move |mutations| mutations.with_attachment_verification(configured_verification),
    )
    .await;
    let (audit, _capture) =
        registry_breg::audit::test_support::capturing(verification_audit_profile());
    let worker = verification_worker(&fixture, &s3, &verification, &audit);
    let client = &fixture.http.client;
    let draft = start(&fixture, "After", "recheck-start").await;
    let uploaded = client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            BYTES,
            &key("recheck-upload"),
        )
        .await
        .unwrap()
        .value;
    assert!(worker.run_once().await.unwrap());
    let uploaded = client.read_proposal(&uploaded).await.unwrap().value;
    let submit = client
        .prepare_proposal(&uploaded, "submit", json!({}), &key("recheck-submit"))
        .unwrap();
    let submitted = client.execute_proposal(&submit).await.unwrap().value;
    let revisions = || async {
        fixture
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_revisions",
                &[],
            )
            .await
            .unwrap()
            .get::<_, i64>(0)
    };
    let revisions_before = revisions().await;

    // The patch effect waits on an advisory lock this test holds, after the
    // manifest check has passed and before the promotion runs.
    let table = &fixture.registry.entities()["target"].physical_table;
    fixture
        .database
        .admin
        .batch_execute(&format!(
            "CREATE FUNCTION registry_data.pause_promotion_effect() RETURNS trigger
                LANGUAGE plpgsql AS $body$
             BEGIN
                 PERFORM set_config('lock_timeout','10s',true);
                 PERFORM pg_advisory_xact_lock({PAUSE});
                 RETURN NEW;
             END $body$;
             CREATE TRIGGER pause_promotion_effect BEFORE UPDATE ON registry_data.\"{table}\"
             FOR EACH ROW EXECUTE FUNCTION registry_data.pause_promotion_effect()"
        ))
        .await
        .unwrap();
    let (barrier, barrier_task) = fixture.database.connect_migration().await;
    barrier
        .execute("SELECT pg_advisory_lock($1)", &[&PAUSE])
        .await
        .unwrap();
    let apply = client
        .prepare_proposal(
            &submitted,
            "apply",
            json!({"submissionVersion":1,"effectDigest":submitted.effect_digest().unwrap(),
                "reason":"promotion-reason"}),
            &key("recheck-apply"),
        )
        .unwrap();
    let reject_while_paused = async {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let waiting: i64 = fixture
                    .database
                    .admin
                    .query_one(
                        "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted
                           AND database=(SELECT oid FROM pg_database WHERE datname=current_database())",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if waiting != 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Apply reached the effect after its manifest check");
        set_verdict(&fixture, BYTES, "rejected").await;
        barrier
            .execute("SELECT pg_advisory_unlock($1)", &[&PAUSE])
            .await
            .unwrap();
    };
    let (refused, ()) = tokio::join!(client.execute_proposal(&apply), reject_while_paused);
    barrier_task.abort();
    let refused = refused.expect_err("a file rejected during apply is not promoted");
    assert_eq!(refused.status(), Some(412));
    assert_eq!(
        refused.problem_code(),
        Some(BRegProblemCode::PreconditionFailed)
    );
    assert!(promoted_references(&fixture).await.is_empty());
    assert_eq!(
        revisions().await,
        revisions_before,
        "the refused promotion rolls back the effect"
    );
    fixture.finish().await;
}

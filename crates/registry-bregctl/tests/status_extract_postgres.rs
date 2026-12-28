// SPDX-License-Identifier: Apache-2.0

//! `bregctl data status-extract` against a real Base Registry Engine router,
//! PostgreSQL database, and authorization server, over loopback HTTP.

#![cfg(feature = "postgres-test")]

#[path = "../../registry-breg/tests/support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, Request};
use axum::middleware::{self, Next};
use axum::response::Response;

use postgres_harness::TestDatabase;
use registry_breg::api::{
    authenticated_router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture,
};
use registry_breg::auth::{AuthenticatorIssuer, AuthorityClaimConfig, RegistryAuthenticator};
use registry_breg::cursor::CursorCodec;
use registry_breg::event_destination::ActivatedEventDestinationRegistry;
use registry_breg::history_erasure::{
    erase_record_history, HistoryErasureRequest, HistoryErasureTimeouts, RecordHistoryErasureTarget,
};
use registry_breg::history_rebaseline::{
    rebaseline_history_coverage, HistoryRebaselineRequest, HistoryRebaselineTimeouts,
};
use registry_breg::package::{
    inspect_package_integrity, prepare_package, PackageBuildRequest, PackageMigrationPlanInput,
    PackageSourceFile,
};
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema, ExpectedRegistryIdentity,
    PostgresRecordMutationService, PostgresRecordReadService, PostgresRevisionReadService,
    PostgresSnapshotReadService, RegistryLockKey, RegistryStateTestIdentity,
};
use registry_breg::runtime_config::parse_runtime_config;
use registry_platform_audit::AuditProfile;
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{ActorKind, DeclaredKinds, JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{fixtures, TestActorKind, TestAuthorizationServer, TestClient};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

const RESOURCE: &str = "https://breg.status-extract.example.test";
const EXTRACT_PROFILE: &str = "status-extract";
const EXTRACT_SCOPE: &str = "registry:status-extract";
const WRITER_PROFILE: &str = "writer";
const WRITER_SCOPE: &str = "records:write";
const EXTRACT_CLIENT: &str = "status-extract-client";
const WRITER_CLIENT: &str = "writer-client";
const REGISTRY_ID: &str = "status-extract-registry";
const ANOTHER_REVISION: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";
/// Three snapshot pages at the Record API's page size of 100.
const LIVE_RECORDS: usize = 205;

fn source() -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {"id": REGISTRY_ID, "version": "1", "defaultLanguage": "en",
                    "canonicalBaseIri": "https://status-extract.example.test"},
        "package": {"sourceRevision": "status-extract-postgres"},
        "datasets": {"licences": {}},
        "recordTypes": {"licence": {
            "primaryDataset": "licences",
            "route": "licences",
            "mutationMode": "mutable",
            "tombstone": true,
            "classification": "internal",
            "batch": {"maximumItems": 100, "maximumBytes": 262144},
            "fields": [
                {"id": "number", "type": "string", "maximumLength": 32, "required": true,
                 "classification": "internal"},
                {"id": "status", "type": "string", "maximumLength": 32, "required": true,
                 "classification": "internal"},
                {"id": "holder", "type": "string", "maximumLength": 64,
                 "classification": "restricted"}
            ],
            "constraints": [{"type": "unique", "id": "licence-number", "fields": ["number"]}]
        }},
        "accessProfiles": {
            EXTRACT_PROFILE: {
                "principalClaim": "sub",
                "actorKind": "service",
                "requiredScopes": [EXTRACT_SCOPE],
                "permissions": {"records": [{
                    "recordType": "licence",
                    "operations": ["list", "snapshot"],
                    "readableFields": ["number", "status"],
                    "allowDataExport": true,
                    "rowBoundaries": "unrestricted"
                }]}
            },
            WRITER_PROFILE: {
                "principalClaim": "sub",
                "actorKind": "service",
                "requiredScopes": [WRITER_SCOPE],
                "permissions": {"records": [{
                    "recordType": "licence",
                    "operations": ["get", "create", "patch", "batch", "tombstone"],
                    "readableFields": ["number", "status", "holder"],
                    "writableFields": ["number", "status", "holder"],
                    "rowBoundaries": "unrestricted"
                }]}
            }
        }
    })
}

/// Publish `source` as a closed package and return the registry it compiles
/// to, which BReg then serves: the server and `--package` read one package.
fn publish_package(path: &Path, source: &Value) -> registry_breg::CompiledRegistry {
    // A refused fixture names its diagnostics here instead of failing as a
    // bare package derivation error.
    let project = registry_breg::contract::parse_project_json(&serde_json::to_vec(source).unwrap())
        .expect("the fixture project parses");
    if let Err(failure) = registry_breg::compiler::compile_project_with_assets(
        &project,
        &[],
        &[],
        registry_breg::compiler::CompileProfile::Production,
    ) {
        panic!("the fixture project compiles: {:?}", failure.diagnostics());
    }
    prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "status-extract-postgres".to_owned(),
        schema_fingerprint: format!("sha256:{}", "0".repeat(64)),
        project: PackageSourceFile {
            path: "source/registry.json".to_owned(),
            bytes: serde_json::to_vec(source).unwrap(),
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: b"apiVersion: id.registrystack.org/formats/breg/journeys/v1\nkind: BRegJourneys\njourneys: []\n".to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .expect("the package prepares")
    .publish_to_directory(path)
    .expect("the package publishes");
    inspect_package_integrity(path)
        .expect("the published package inspects")
        .registry()
        .clone()
}

struct Ready;

impl ReadinessProbe for Ready {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

struct Served {
    base_url: String,
    task: JoinHandle<()>,
}

impl Drop for Served {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(
    database: &TestDatabase,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: &ExpectedRegistryIdentity,
    authorization: &TestAuthorizationServer,
    hook_destinations: Option<Arc<ActivatedEventDestinationRegistry>>,
) -> Served {
    listen(app(
        database,
        registry,
        identity,
        authorization,
        hook_destinations,
    ))
    .await
}

/// The authenticated BReg router over the test database.
fn app(
    database: &TestDatabase,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: &ExpectedRegistryIdentity,
    authorization: &TestAuthorizationServer,
    hook_destinations: Option<Arc<ActivatedEventDestinationRegistry>>,
) -> axum::Router {
    let pool = database.runtime_config.build_pool().unwrap();
    let lock_key = RegistryLockKey::derive(REGISTRY_ID).unwrap();
    let audit =
        database.audit(AuditProfile::production_from_secret_bytes(vec![0x5a; 32].into()).unwrap());
    let cursors = Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x5b; 32]), Duration::from_secs(300)).unwrap(),
    );
    let timeout = Duration::from_secs(5);
    let reads = PostgresRecordReadService::new(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock_key,
        timeout,
        audit.clone(),
        cursors.clone(),
    );
    let mutations = PostgresRecordMutationService::new_with_event_destinations(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        "status-extract-instance",
        lock_key,
        timeout,
        audit.clone(),
        hook_destinations,
    );
    let revisions = PostgresRevisionReadService::new(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock_key,
        timeout,
        audit.clone(),
    );
    let snapshots = PostgresSnapshotReadService::new(
        pool,
        registry.clone(),
        identity.clone(),
        lock_key,
        timeout,
        audit,
        cursors.clone(),
    );
    let service = Arc::new(
        HttpService::new(
            registry.clone(),
            ReadRuntimeIdentity {
                package_revision: identity.activation_id.clone(),
                schema_fingerprint: identity.schema_fingerprint.clone(),
            },
            Arc::new(reads),
            Arc::new(Ready),
            cursors,
        )
        .with_postgres_mutations(Arc::new(mutations))
        .with_postgres_revisions(Arc::new(revisions))
        .with_snapshots(Arc::new(snapshots)),
    );
    let key_source = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        authorization.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let authenticator = Arc::new(
        RegistryAuthenticator::with_issuers(
            &registry,
            vec![AuthenticatorIssuer::new(
                "primary",
                authorization.verifier_config(vec![RESOURCE.to_owned()]),
                key_source,
            )
            .with_declared_kinds(DeclaredKinds::Issuer(ActorKind::Service))],
            AuthorityClaimConfig::new("sub", None),
        )
        .expect("the authenticator matches the compiled Registry"),
    );
    authenticated_router(service, authenticator)
}

async fn listen(app: axum::Router) -> Served {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("BReg serves");
    });
    Served { base_url, task }
}

/// Answer the first Registry Metadata read as BReg does, and every later one
/// as if another package had been activated since: its revision differs.
async fn activate_another_package_after_the_first_metadata_read(
    State(metadata_reads): State<Arc<AtomicUsize>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let metadata = request.uri().path() == "/v1/registry";
    let response = next.run(request).await;
    if !metadata || metadata_reads.fetch_add(1, Ordering::SeqCst) == 0 {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let mut document: Value =
        serde_json::from_slice(&axum::body::to_bytes(body, usize::MAX).await.unwrap()).unwrap();
    document["revision"] = Value::String(ANOTHER_REVISION.to_owned());
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(serde_json::to_vec(&document).unwrap()))
}

/// One write through the ordinary authenticated Record API.
async fn write(
    http: &reqwest::Client,
    base_url: &str,
    token: &str,
    method: reqwest::Method,
    path: &str,
    if_match: Option<&str>,
    body: Option<Value>,
) -> (Value, Option<String>) {
    let method_is_patch = method == reqwest::Method::PATCH;
    let mut request = http
        .request(
            method,
            format!("{base_url}{path}?accessProfile={WRITER_PROFILE}"),
        )
        .bearer_auth(token)
        .header("idempotency-key", uuid::Uuid::new_v4().to_string());
    if let Some(etag) = if_match {
        request = request.header("if-match", etag);
    }
    if let Some(body) = body {
        let content_type = if method_is_patch {
            "application/json-patch+json"
        } else {
            "application/json"
        };
        request = request
            .header("content-type", content_type)
            .body(serde_json::to_vec(&body).unwrap());
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    let etag = response
        .headers()
        .get("etag")
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = response.bytes().await.unwrap();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    assert!(status.is_success(), "{status}: {body}");
    (body, etag)
}

fn owner_only(path: &Path, bytes: &[u8]) {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}

async fn bregctl(arguments: Vec<String>) -> Output {
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_bregctl"))
            .args(&arguments)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .expect("bregctl starts")
    })
    .await
    .unwrap()
}

fn arguments(package: &Path, base_url: &str, output: &Path, token: &[String]) -> Vec<String> {
    extract_arguments(
        package,
        base_url,
        output,
        token,
        ("licence", EXTRACT_PROFILE),
        &["number"],
        "status",
    )
}

fn extract_arguments(
    package: &Path,
    base_url: &str,
    output: &Path,
    token: &[String],
    (record_type, profile): (&str, &str),
    fields: &[&str],
    status_field: &str,
) -> Vec<String> {
    let mut arguments = [
        "--format",
        "json",
        "data",
        "status-extract",
        "--posture",
        "development",
        "--package",
        package.to_str().unwrap(),
        "--breg-url",
        base_url,
        "--record-type",
        record_type,
        "--profile",
        profile,
        "--publisher",
        "https://licences.example.test/registry",
        "--mapping",
        "licence-status",
        "--output",
        output.to_str().unwrap(),
    ]
    .map(str::to_owned)
    .to_vec();
    for field in fields {
        arguments.extend(["--field".to_owned(), (*field).to_owned()]);
    }
    arguments.extend(["--status-field".to_owned(), status_field.to_owned()]);
    arguments.extend_from_slice(token);
    arguments
}

fn report(output: &Output) -> Value {
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stdout)))
}

/// Check the file against its report and the format, and return its records
/// keyed by licence number.
fn read_extract(path: &Path, report: &Value) -> std::collections::BTreeMap<String, (i64, String)> {
    let bytes = std::fs::read(path).unwrap();
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(report["byteLength"], json!(bytes.len()));
    let digest = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(report["sha256"], json!(digest));
    assert!(bytes.ends_with(b"\n"));
    let text = std::str::from_utf8(&bytes).unwrap();
    let lines = text
        .strip_suffix('\n')
        .unwrap()
        .split('\n')
        .collect::<Vec<_>>();
    assert!(lines
        .iter()
        .all(|line| !line.is_empty() && !line.contains('\r')));

    let header: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(
        header,
        json!({
            "kind": "header",
            "schema": "registry.evidence.status-reconciliation-extract/v1",
            "extractId": report["extractId"],
            "publisher": "https://licences.example.test/registry",
            "mapping": "licence-status",
            "publishedAt": report["publishedAt"],
        })
    );
    let trailer: Value = serde_json::from_str(lines[lines.len() - 1]).unwrap();
    assert_eq!(
        trailer,
        json!({"kind": "trailer", "recordCount": lines.len() - 2})
    );
    assert_eq!(report["recordCount"], json!(lines.len() - 2));

    let mut records = std::collections::BTreeMap::new();
    for line in &lines[1..lines.len() - 1] {
        let record: Value = serde_json::from_str(line).unwrap();
        let object = record.as_object().unwrap();
        assert_eq!(
            object.keys().collect::<Vec<_>>(),
            ["kind", "projection", "revision"]
        );
        assert_eq!(record["kind"], "record");
        let projection = record["projection"].as_object().unwrap();
        assert_eq!(
            projection.keys().collect::<Vec<_>>(),
            ["number", "status"],
            "a projection holds exactly the selector and status fields, keyed by field id"
        );
        let revision = record["revision"].as_i64().unwrap();
        assert!(revision >= 1);
        let previous = records.insert(
            projection["number"].as_str().unwrap().to_owned(),
            (revision, projection["status"].as_str().unwrap().to_owned()),
        );
        assert!(previous.is_none(), "one line for each record");
    }
    records
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_extract_reads_one_snapshot_of_every_live_record() {
    let database = TestDatabase::create(8).await;
    let scratch = tempfile::tempdir().unwrap();
    let package = scratch.path().join("package");
    let registry = Arc::new(publish_package(&package, &source()));
    let (mut migration, migration_task) = database.connect_migration().await;
    database.provision_policy_roles(&registry).await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .unwrap();
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: REGISTRY_ID,
            database_id: "status-extract-database",
            label: "status-extract-package-1",
        },
    )
    .await
    .unwrap();

    let (_, client_public) = fixtures::ed25519_pair();
    let authorization = TestAuthorizationServer::builder()
        .client(
            TestClient::new(EXTRACT_CLIENT)
                .with_public_jwk(client_public.clone())
                .with_resource(RESOURCE)
                .with_actor_kind(TestActorKind::Service),
        )
        .client(
            TestClient::new(WRITER_CLIENT)
                .with_public_jwk(client_public)
                .with_resource(RESOURCE)
                .with_actor_kind(TestActorKind::Service),
        )
        .start()
        .await;
    let served = serve(&database, registry.clone(), &identity, &authorization, None).await;
    let base_url = served.base_url.clone();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let writer = authorization.issue_access_token(
        WRITER_CLIENT,
        "writer-service",
        RESOURCE,
        WRITER_SCOPE,
        now + 600,
    );

    // Seed LIVE_RECORDS + 1 records, change one status, and tombstone one.
    let http = registry_platform_httputil::reqwest_client();
    let numbers = (0..=LIVE_RECORDS)
        .map(|index| format!("LIC-{index:04}"))
        .collect::<Vec<_>>();
    let mut created = Vec::new();
    for chunk in numbers.chunks(100) {
        let items = chunk
            .iter()
            .map(|number| {
                json!({"operation": "create", "data": {
                    "number": number, "status": "valid", "holder": "holder-must-not-appear"}})
            })
            .collect::<Vec<_>>();
        let (body, _) = write(
            &http,
            &base_url,
            &writer,
            reqwest::Method::POST,
            "/v1/records/licences:batch",
            None,
            Some(json!({"items": items})),
        )
        .await;
        for result in body["results"].as_array().unwrap() {
            created.push((
                result["record"]["recordId"].as_str().unwrap().to_owned(),
                result["etag"].as_str().unwrap().to_owned(),
            ));
        }
    }
    assert_eq!(created.len(), LIVE_RECORDS + 1);
    let (patched_id, patched_etag) = created[1].clone();
    write(
        &http,
        &base_url,
        &writer,
        reqwest::Method::PATCH,
        &format!("/v1/records/licences/{patched_id}"),
        Some(&patched_etag),
        Some(json!([{"op": "replace", "path": "/data/status", "value": "revoked"}])),
    )
    .await;
    let (tombstoned_id, tombstoned_etag) = created[0].clone();
    write(
        &http,
        &base_url,
        &writer,
        reqwest::Method::DELETE,
        &format!("/v1/records/licences/{tombstoned_id}"),
        Some(&tombstoned_etag),
        None,
    )
    .await;

    let token_file = scratch.path().join("token");
    owner_only(
        &token_file,
        authorization
            .issue_access_token(
                EXTRACT_CLIENT,
                "status-extract-service",
                RESOURCE,
                EXTRACT_SCOPE,
                now + 600,
            )
            .as_bytes(),
    );
    let token_form = [
        "--access-token-file".to_owned(),
        token_file.to_str().unwrap().to_owned(),
    ];

    // A token file over three snapshot pages.
    let first = scratch.path().join("first.jsonl");
    let output = bregctl(arguments(&package, &base_url, &first, &token_form)).await;
    assert!(output.status.success(), "{output:?}");
    let first_report = report(&output);
    assert_eq!(first_report["command"], "data status-extract");
    assert_eq!(first_report["recordType"], "licence");
    assert_eq!(first_report["profileId"], EXTRACT_PROFILE);
    assert_eq!(first_report["mapping"], "licence-status");
    assert_eq!(
        first_report["mediaType"],
        "application/vnd.registrystack.evidence.status-extract+jsonl"
    );
    assert_eq!(first_report["registryRevision"], registry.revision());
    // Neither a selector value nor a status value reaches the report; both
    // reach the file.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("LIC-") && !stdout.contains("revoked"));
    let written = std::fs::read_to_string(&first).unwrap();
    assert!(written.contains("\"LIC-0001\"") && written.contains("\"revoked\""));
    let records = read_extract(&first, &first_report);
    assert_eq!(records.len(), LIVE_RECORDS);
    assert!(
        !records.contains_key("LIC-0000"),
        "a tombstoned record is absent"
    );
    assert_eq!(records["LIC-0001"], (2, "revoked".to_owned()));
    assert_eq!(records["LIC-0002"], (1, "valid".to_owned()));
    assert!(!std::fs::read_to_string(&first)
        .unwrap()
        .contains("holder-must-not-appear"));

    // The command never replaces a file.
    let output = bregctl(arguments(&package, &base_url, &first, &token_form)).await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(
        report(&output)["diagnostics"][0]["code"],
        "data.status-extract.output.exists"
    );

    // A package other than the one BReg serves is refused before any page,
    // because its profile checks would not describe the profile BReg
    // enforces.
    let mut changed = source();
    changed["recordTypes"]["licence"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"id": "region", "type": "string", "maximumLength": 32,
                     "classification": "internal"}),
        );
    let other_package = scratch.path().join("other-package");
    let other_registry = publish_package(&other_package, &changed);
    assert_ne!(other_registry.revision(), registry.revision());
    let mismatched = scratch.path().join("mismatched.jsonl");
    let output = bregctl(arguments(
        &other_package,
        &base_url,
        &mismatched,
        &token_form,
    ))
    .await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let refusal = report(&output);
    assert_eq!(
        refusal["diagnostics"][0]["code"],
        "data.status-extract.package-mismatch"
    );
    let message = refusal["diagnostics"][0]["message"].as_str().unwrap();
    assert!(message.contains(other_registry.revision()) && message.contains(registry.revision()));
    assert!(!mismatched.exists());

    // A package activated after the check would govern the snapshot with a
    // profile the checks never saw, so the run reads the served revision
    // again after the last page and publishes nothing when it moved.
    let metadata_reads = Arc::new(AtomicUsize::new(0));
    let activated_during = listen(
        app(&database, registry.clone(), &identity, &authorization, None).layer(
            middleware::from_fn_with_state(
                metadata_reads.clone(),
                activate_another_package_after_the_first_metadata_read,
            ),
        ),
    )
    .await;
    let moved = scratch.path().join("moved.jsonl");
    let output = bregctl(arguments(
        &package,
        &activated_during.base_url,
        &moved,
        &token_form,
    ))
    .await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let refusal = report(&output);
    assert_eq!(
        refusal["diagnostics"][0]["code"],
        "data.status-extract.package-mismatch"
    );
    let message = refusal["diagnostics"][0]["message"].as_str().unwrap();
    assert!(message.contains(ANOTHER_REVISION) && message.contains(registry.revision()));
    assert_eq!(metadata_reads.load(Ordering::SeqCst), 2);
    assert!(!moved.exists());
    drop(activated_during);

    // A refused run leaves no file, and no temporary beside it.
    let expired_file = scratch.path().join("expired-token");
    owner_only(
        &expired_file,
        authorization
            .issue_access_token(
                EXTRACT_CLIENT,
                "status-extract-service",
                RESOURCE,
                EXTRACT_SCOPE,
                now - 60,
            )
            .as_bytes(),
    );
    let refused = scratch.path().join("refused.jsonl");
    let output = bregctl(arguments(
        &package,
        &base_url,
        &refused,
        &[
            "--access-token-file".to_owned(),
            expired_file.to_str().unwrap().to_owned(),
        ],
    ))
    .await;
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(
        report(&output)["diagnostics"][0]["code"],
        "data.status-extract.authentication.refused"
    );
    assert!(!refused.exists());

    // The private-key JWT client credentials form.
    let key_file = scratch.path().join("client.jwk");
    // `PrivateJwk` serializes only its public members, so the key file takes
    // the fixture's private JWK text, whose public half is `client_public`.
    owner_only(&key_file, fixtures::ED25519_PRIVATE_JWK.as_bytes());
    let jwt_form = [
        "--token-endpoint".to_owned(),
        authorization.token_endpoint(),
        "--client-id".to_owned(),
        EXTRACT_CLIENT.to_owned(),
        "--issuer".to_owned(),
        authorization.issuer(),
        "--resource".to_owned(),
        RESOURCE.to_owned(),
        "--scope".to_owned(),
        EXTRACT_SCOPE.to_owned(),
        "--client-key-file".to_owned(),
        key_file.to_str().unwrap().to_owned(),
    ];
    let second = scratch.path().join("second.jsonl");
    let output = bregctl(arguments(&package, &base_url, &second, &jwt_form)).await;
    assert!(output.status.success(), "{output:?}");
    let second_report = report(&output);
    assert_ne!(second_report["extractId"], first_report["extractId"]);
    assert_eq!(read_extract(&second, &second_report), records);

    // After a history erasure BReg serves no snapshot until coverage is
    // re-established. BReg answers source.unavailable, which several causes
    // share, so the run refuses as unavailable without naming one.
    let lock_key = RegistryLockKey::derive(REGISTRY_ID).unwrap();
    let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x5c; 32].into()).unwrap();
    erase_record_history(
        &mut migration,
        HistoryErasureRequest {
            expected: &identity,
            migration_role: &database.migration_role,
            lock_key,
            timeouts: HistoryErasureTimeouts::new(Duration::from_secs(5), Duration::from_secs(5))
                .unwrap(),
            audit: &database.audit(audit_profile.clone()),
            operator_reference: "status-extract-erasure",
            reason: "approved retention request",
            target: RecordHistoryErasureTarget::new(
                "licence",
                uuid::Uuid::parse_str(&patched_id).unwrap(),
                1,
            ),
        },
    )
    .await
    .expect("the superseded revision is erased");
    let unavailable = scratch.path().join("unavailable.jsonl");
    let output = bregctl(arguments(&package, &base_url, &unavailable, &token_form)).await;
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let refusal = report(&output);
    assert_eq!(
        refusal["diagnostics"][0]["code"],
        "data.status-extract.snapshot.unavailable"
    );
    assert!(!refusal.to_string().contains("rebaseline"));
    assert!(!unavailable.exists());

    rebaseline_history_coverage(
        &mut migration,
        HistoryRebaselineRequest {
            expected: &identity,
            migration_role: &database.migration_role,
            lock_key,
            timeouts: HistoryRebaselineTimeouts::new(
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .unwrap(),
            audit: &database.audit(audit_profile),
            operator_reference: "status-extract-rebaseline",
            registry: &registry,
        },
    )
    .await
    .expect("the rebaseline restores coverage");
    let output = bregctl(arguments(&package, &base_url, &unavailable, &token_form)).await;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        read_extract(&unavailable, &report(&output)),
        records,
        "the rebaseline keeps every record's current revision"
    );

    let leftovers = std::fs::read_dir(scratch.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with('.'))
        .collect::<Vec<_>>();
    assert!(leftovers.is_empty(), "no temporary remains: {leftovers:?}");

    drop(served);
    authorization.stop().await;
    drop(migration);
    migration_task.abort();
    database.cleanup().await;
}

/// The fields of every stored type the comparison covers, each with the value
/// the test writes. `nothing` is left out of the create, so it is null.
const TYPED_FIELDS: &[&str] = &[
    "flag",
    "label",
    "note",
    "category",
    "count",
    "amount",
    "day",
    "at",
    "external_id",
    "party",
    "location",
    "details",
    "nothing",
];

fn typed_source() -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {"id": REGISTRY_ID, "version": "1", "defaultLanguage": "en",
                    "canonicalBaseIri": "https://status-extract.example.test"},
        "package": {"sourceRevision": "status-extract-postgres"},
        "datasets": {"core": {}},
        "vocabularies": {"category": {"values": ["a", "b"]}},
        "recordTypes": {
            "party": {
                "primaryDataset": "core",
                "route": "parties",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    {"id": "code", "type": "string", "maximumLength": 32, "required": true,
                     "classification": "internal"}
                ]
            },
            "sample": {
                "primaryDataset": "core",
                "route": "samples",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    {"id": "key", "type": "string", "maximumLength": 32, "required": true,
                     "classification": "internal"},
                    {"id": "flag", "type": "boolean", "classification": "internal"},
                    {"id": "label", "type": "string", "maximumLength": 64,
                     "classification": "internal"},
                    {"id": "note", "type": "text", "maximumLength": 512,
                     "classification": "internal"},
                    {"id": "category", "type": "vocabulary-code", "vocabulary": "category",
                     "classification": "internal"},
                    {"id": "count", "type": "int64", "classification": "internal"},
                    {"id": "amount", "type": "decimal", "precision": 8, "scale": 2,
                     "classification": "internal"},
                    {"id": "day", "type": "date", "classification": "internal"},
                    {"id": "at", "type": "timestamp", "classification": "internal"},
                    {"id": "external_id", "type": "uuid", "classification": "internal"},
                    {"id": "party", "type": "reference", "target": "party",
                     "classification": "internal"},
                    {"id": "location", "type": "crs84-point", "precision": 6,
                     "classification": "internal"},
                    {"id": "details", "type": "structured", "maximumBytes": 256,
                     "classification": "internal",
                     "schema": {"type": "object", "additionalProperties": false,
                                "properties": {"label": {"type": "string"},
                                               "rank": {"type": "integer"}},
                                "required": ["label"]}},
                    {"id": "nothing", "type": "string", "maximumLength": 32,
                     "classification": "internal"}
                ],
                "constraints": [{"type": "unique", "id": "sample-key", "fields": ["key"]}],
                "hooks": [{
                    "phase": "after",
                    "id": "sample-created",
                    "trigger": "created",
                    "projection": TYPED_FIELDS,
                    "handler": {"type": "url", "destinationId": "sample-operations"}
                }]
            }
        },
        "accessProfiles": {
            EXTRACT_PROFILE: {
                "principalClaim": "sub",
                "actorKind": "service",
                "requiredScopes": [EXTRACT_SCOPE],
                "permissions": {"records": [{
                    "recordType": "sample",
                    "operations": ["list", "snapshot"],
                    "readableFields": (["key"].iter().chain(TYPED_FIELDS).collect::<Vec<_>>()),
                    "allowDataExport": true,
                    "rowBoundaries": "unrestricted"
                }, {
                    "recordType": "party",
                    "operations": ["get"],
                    "readableFields": ["code"],
                    "rowBoundaries": "unrestricted"
                }]}
            },
            WRITER_PROFILE: {
                "principalClaim": "sub",
                "actorKind": "service",
                "requiredScopes": [WRITER_SCOPE],
                "permissions": {"records": [{
                    "recordType": "sample",
                    "operations": ["get", "create"],
                    "readableFields": (["key"].iter().chain(TYPED_FIELDS).collect::<Vec<_>>()),
                    "writableFields": (["key"].iter().chain(TYPED_FIELDS).collect::<Vec<_>>()),
                    "rowBoundaries": "unrestricted"
                }, {
                    "recordType": "party",
                    "operations": ["get", "create"],
                    "readableFields": ["code"],
                    "writableFields": ["code"],
                    "rowBoundaries": "unrestricted"
                }]}
            }
        }
    })
}

/// Activate the one hook destination the typed project names. Nothing is
/// delivered: the test reads the envelope the create stores in the outbox.
fn hook_destinations(
    root: &Path,
    registry: &registry_breg::CompiledRegistry,
) -> ActivatedEventDestinationRegistry {
    let secrets = root.join("secrets");
    let package = root.join("runtime-package");
    std::fs::create_dir(&secrets).unwrap();
    std::fs::create_dir(&package).unwrap();
    owner_only(
        &secrets.join("hook-key"),
        b"synthetic-hook-signing-key-0123456789",
    );
    let raw = format!(
        r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
listener:
  bind: 127.0.0.1:8080
  tlsTermination: loopback-plaintext
identity:
  environment: local
  instanceId: status-extract-instance
  databaseId: status-extract-database
secretProviders:
  file:
    root: {secrets}
database:
  runtimeUrlRef: secret:file/database-url
  migrationUrlRef: secret:file/migration-database-url
  pool:
    maximumConnections: 4
    waitTimeoutMilliseconds: 1000
    createTimeoutMilliseconds: 1000
    recycleTimeoutMilliseconds: 1000
  roles:
    migration: registry_migration
    runtime: registry_runtime
package:
  root: {package}
authentication:
  oidc:
    issuers:
      primary:
        issuer: https://issuer.example
        audience: urn:breg:status-extract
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
    principal: sub
audit:
  hashKeyRef: secret:file/audit-key
  path: {audit}
  retentionDays: 90
cursor:
  secretRef: secret:file/cursor-key
  maximumAgeSeconds: 300
destinations:
  hooks:
    sample-operations:
      origin: https://hooks.status-extract.example.test/
      path: /samples
      networkProfile: production-https
      dnsFamily: dual-stack-strict
      allowedPrivateCidrs: []
      hmacSha256KeyRef: secret:file/hook-key
      classificationCeiling: restricted
      deliveryCeilings:
        attemptTimeoutMilliseconds: 4000
        maximumAttempts: 4
operationalTimeouts:
  httpRequestMilliseconds: 10000
  shutdownGraceMilliseconds: 30000
  recordLockMilliseconds: 5000
  migrationLockMilliseconds: 30000
  migrationStatementMilliseconds: 60000
"#,
        secrets = secrets.display(),
        package = package.display(),
        audit = root.join("audit").join("audit.jsonl").display(),
    );
    parse_runtime_config(
        &raw,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("the hook destination configuration parses")
    .activate_event_destinations(registry)
    .expect("the hook destination activates")
}

/// An extract carries a field's value exactly as a Record hook projects it:
/// for one created record with a field of every stored type and a null, the
/// hook envelope's `data.values` and the extract lines agree key for key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_extract_projects_every_field_type_as_a_record_hook_does() {
    let database = TestDatabase::create(6).await;
    let scratch = tempfile::tempdir().unwrap();
    let package = scratch.path().join("package");
    let registry = Arc::new(publish_package(&package, &typed_source()));
    let (migration, migration_task) = database.connect_migration().await;
    database.provision_policy_roles(&registry).await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .unwrap();
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: REGISTRY_ID,
            database_id: "status-extract-database",
            label: "status-extract-typed-package",
        },
    )
    .await
    .unwrap();

    let (_, client_public) = fixtures::ed25519_pair();
    let authorization = TestAuthorizationServer::builder()
        .client(
            TestClient::new(EXTRACT_CLIENT)
                .with_public_jwk(client_public.clone())
                .with_resource(RESOURCE)
                .with_actor_kind(TestActorKind::Service),
        )
        .client(
            TestClient::new(WRITER_CLIENT)
                .with_public_jwk(client_public)
                .with_resource(RESOURCE)
                .with_actor_kind(TestActorKind::Service),
        )
        .start()
        .await;
    let destinations = Arc::new(hook_destinations(scratch.path(), &registry));
    let served = serve(
        &database,
        registry.clone(),
        &identity,
        &authorization,
        Some(destinations),
    )
    .await;
    let base_url = served.base_url.clone();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let writer = authorization.issue_access_token(
        WRITER_CLIENT,
        "writer-service",
        RESOURCE,
        WRITER_SCOPE,
        now + 600,
    );

    let http = registry_platform_httputil::reqwest_client();
    let (party, _) = write(
        &http,
        &base_url,
        &writer,
        reqwest::Method::POST,
        "/v1/records/parties",
        None,
        Some(json!({"data": {"code": "P-1"}})),
    )
    .await;
    let party_id = party["data"]["recordId"].as_str().unwrap().to_owned();
    write(
        &http,
        &base_url,
        &writer,
        reqwest::Method::POST,
        "/v1/records/samples",
        None,
        Some(json!({"data": {
            "key": "S-1",
            "flag": true,
            "label": "Label",
            "note": "A longer note",
            "category": "b",
            "count": 42,
            "amount": "12.50",
            "day": "2026-12-18",
            "at": "2026-12-18T09:30:00Z",
            "externalId": "6f1c2d3e-4b5a-4c6d-8e7f-0123456789ab",
            "party": party_id,
            "location": {"type": "Point", "coordinates": [2.3522, 48.8566]},
            "details": {"label": "nested", "rank": 3}
        }})),
    )
    .await;

    let payloads = database
        .admin
        .query(
            "SELECT payload FROM registry_internal.registry_outbox ORDER BY outbox_id",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(payloads.len(), 1, "the one sample create captured one hook");
    let envelope: Value = serde_json::from_slice(&payloads[0].get::<_, Vec<u8>>(0)).unwrap();
    let values = envelope["data"]["values"].as_object().unwrap().clone();
    assert_eq!(
        values
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>(),
        TYPED_FIELDS.iter().copied().collect(),
        "the hook projects every typed field, keyed by field id"
    );
    assert_eq!(
        values["nothing"],
        Value::Null,
        "an unset field is null in the hook"
    );

    let token_file = scratch.path().join("token");
    owner_only(
        &token_file,
        authorization
            .issue_access_token(
                EXTRACT_CLIENT,
                "status-extract-service",
                RESOURCE,
                EXTRACT_SCOPE,
                now + 600,
            )
            .as_bytes(),
    );
    let token_form = [
        "--access-token-file".to_owned(),
        token_file.to_str().unwrap().to_owned(),
    ];
    // The extract carries one status field per run, so each typed field is
    // read in its own run, keyed by the same unique field.
    for field in TYPED_FIELDS {
        let output_path = scratch.path().join(format!("{field}.jsonl"));
        let output = bregctl(extract_arguments(
            &package,
            &base_url,
            &output_path,
            &token_form,
            ("sample", EXTRACT_PROFILE),
            &["key"],
            field,
        ))
        .await;
        assert!(output.status.success(), "{field}: {output:?}");
        let text = std::fs::read_to_string(&output_path).unwrap();
        let lines = text.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 3, "{field}: header, one record, trailer");
        let record: Value = serde_json::from_str(lines[1]).unwrap();
        let projection = record["projection"].as_object().unwrap();
        assert_eq!(
            projection.keys().map(String::as_str).collect::<Vec<_>>(),
            {
                let mut keys = vec!["key", *field];
                keys.sort_unstable();
                keys
            },
            "{field}"
        );
        assert_eq!(projection["key"], json!("S-1"));
        assert_eq!(
            projection[*field], values[*field],
            "{field}: the extract value equals the hook value"
        );
    }

    drop(served);
    authorization.stop().await;
    drop(migration);
    migration_task.abort();
    database.cleanup().await;
}

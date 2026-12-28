// SPDX-License-Identifier: Apache-2.0
//! Separately built BReg register fixture for the reviewed-disposition
//! end-to-end integration test.
//!
//! Only fixture-owned disposable databases, roles, and temporary directories
//! are provisioned or removed here.

use std::{
    collections::BTreeMap,
    ffi::OsStr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::Bytes, extract::State, http::HeaderMap, http::StatusCode, response::IntoResponse,
    routing::post, Router,
};
use registry_breg_client::{
    BRegComplete, BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey, BRegPatchRequest,
    BRegRecordFormat, BRegRecordOptions, BaseRegistryClient, BaseRegistryClientConfig,
    RegistryRecordSingleResponse, StaticToken,
};
use registry_platform_testing::ReservedPort;
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};

use crate::breg_service::drop_policy_roles;
use crate::office_answer::{
    coordinator::NativeCoordinator, private_file, LocalDistrictIssuer, CASEWORK_PRODUCER_CLIENT,
    CASEWORK_PRODUCER_SUBJECT, EVENT_SIGNING_KEY,
};

pub const BREG_AUDIENCE: &str = "urn:coordinator:reviewed-disposition:breg";
pub const BREG_SETUP_PROFILE: &str = "setup-writer";
pub const BREG_SETUP_SCOPE: &str = "copies:setup";
pub const BREG_APPROVER_PROFILE: &str = "coordinator-approver";
pub const BREG_APPROVER_SCOPE: &str = "copies:approve";
pub const BREG_CUSTODY_PROFILE: &str = "copy-reader";
pub const BREG_CUSTODY_SCOPE: &str = "copies:custody-read";
pub const BREG_SEED_CLIENT: &str = "copies-seed";
pub const BREG_CUSTODY_CLIENT: &str = "custody-service";
pub const BREG_CUSTODY_SUBJECT: &str = "custody-service-principal";
pub const COPY_REQUEST_COLLECTION: &str = "copy-requests";
pub const COPY_REQUEST_RECORD_TYPE: &str = "copy-request";
pub const COPY_APPROVAL_ACTION_ID: &str = "record-copy-approval";
pub const COPY_REQUEST_EVENT_ID: &str = "copy-request-submitted";
/// BReg derives the event source from its project and instance.
pub const BREG_EVENT_SOURCE: &str =
    "urn:registrystack:registry:reviewed-disposition-proof:instance:reviewed-disposition-breg";
pub const COPY_REVISE_ACTION_ID: &str = "revise-copy-request";
pub const INITIAL_DISPOSITION: &str = "submitted";
pub const APPROVED_DISPOSITION: &str = "approved";
pub const NOT_RELEASED_STATUS: &str = "not-released";
pub const APPROVAL_NOT_SUBMITTED_GUARD_REASON: &str = "not-submitted";

const COPY_REQUEST_DATASET: &str = "copy-requests-data";
const BREG_SCHEMAS: [&str; 5] = [
    "registry_internal",
    "registry_data",
    "registry_source",
    "registry_derived",
    "registry_context",
];

/// The six reviewed facts that bind representation, recipient, exact copy
/// version, and copy content digest in one canonical review tuple.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReviewTuple<'a> {
    pub proposed_copy: &'a str,
    pub document_id: &'a str,
    pub version_id: &'a str,
    pub content_digest: &'a str,
    pub grantee_subject: &'a str,
    pub grantee_kind: &'a str,
}

/// Compute the source-supplied review content digest over the canonical JSON
/// representation of all six reviewable `copy-request` fields, distinct from
/// the raw copy bytes `contentDigest`.
pub fn review_content_digest(tuple: &ReviewTuple<'_>) -> String {
    let canonical_bytes = registry_platform_canonical_json::canonicalize_json(&json!({
        "proposedCopy": tuple.proposed_copy,
        "documentId": tuple.document_id,
        "versionId": tuple.version_id,
        "contentDigest": tuple.content_digest,
        "granteeSubject": tuple.grantee_subject,
        "granteeKind": tuple.grantee_kind,
    }))
    .expect("canonicalize copy-request review digest input");
    format!("sha256:{}", hex::encode(Sha256::digest(canonical_bytes)))
}

/// Snapshot of one `copy-request` record read from the live BReg service.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyRequestSnapshot {
    pub record_id: String,
    pub revision_id: String,
    pub fingerprint: String,
    pub proposed_copy: String,
    pub document_id: String,
    pub version_id: String,
    pub content_digest: String,
    pub grantee_subject: String,
    pub grantee_kind: String,
    pub internal_note: String,
    pub disposition: String,
    pub release_status: String,
}

impl CopyRequestSnapshot {
    pub fn revision_number(&self) -> u64 {
        self.revision_id
            .parse::<u64>()
            .expect("BReg copy-request revisionId must be a positive integer")
    }
}

/// The event contract an adopter installs, exported by `bregctl`.
pub struct RegisterEvent {
    pub data_schema: String,
    pub schema_bytes: Vec<u8>,
}

/// Passes each signed request of BReg to Coordinator unchanged and remembers
/// the run that Coordinator admitted for the record.
#[derive(Clone, Default)]
struct EventRelay {
    destination: Arc<Mutex<Option<String>>>,
    runs: Arc<Mutex<BTreeMap<String, uuid::Uuid>>>,
}

async fn relay_event(
    State(relay): State<EventRelay>,
    mut headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let destination = relay.destination.lock().expect("relay destination").clone();
    let Some(url) = destination else {
        return StatusCode::SERVICE_UNAVAILABLE;
    };
    headers.remove("host");
    let event: Value = serde_json::from_slice(&body).expect("BReg sends a JSON event");
    let response = registry_platform_httputil::reqwest_client()
        .post(url)
        .headers(headers)
        .body(body)
        .send()
        .await
        .expect("relay a BReg event to Coordinator");
    let status = response.status();
    if let Some(run) = response.headers().get("x-coordinator-run-id") {
        let record = event["data"]["recordId"]
            .as_str()
            .expect("a BReg record event names its record in data");
        assert_ne!(
            event["subject"]["recordReference"], record,
            "BReg never discloses the identifier in the subject"
        );
        let run = run.to_str().expect("run header text");
        relay.runs.lock().expect("relayed runs").insert(
            record.to_owned(),
            uuid::Uuid::parse_str(run).expect("run header is a UUID"),
        );
    }
    status
}

/// Live separately built BReg runtime backed by fixture-owned PostgreSQL
/// databases and roles, compiled and activated through `bregctl`.
pub struct DispositionBreg {
    pub base_url: String,
    pub root: PathBuf,
    admin_url: String,
    databases: [String; 2],
    roles: [String; 2],
    child: Option<Child>,
    port: ReservedPort,
    relay: EventRelay,
    relay_origin: String,
    relay_task: tokio::task::JoinHandle<()>,
}

impl DispositionBreg {
    pub async fn start(issuer: &LocalDistrictIssuer, admin_database_url: &str) -> Self {
        let bregctl = binary("COORDINATOR_BREGCTL_BIN");
        let breg = binary("COORDINATOR_BREG_BIN");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let root = tempfile::Builder::new()
            .prefix("reviewed-disposition-breg-")
            .tempdir_in(
                std::env::temp_dir()
                    .canonicalize()
                    .expect("canonical temp dir"),
            )
            .expect("create disposable BReg fixture root")
            .keep();
        let relay = EventRelay::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the event relay");
        let relay_origin = format!(
            "http://{}",
            listener.local_addr().expect("event relay address")
        );
        let app = Router::new()
            .route("/events", post(relay_event))
            .with_state(relay.clone());
        let relay_task = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve event relay");
        });
        let mut service = Self {
            base_url: String::new(),
            root,
            admin_url: admin_database_url.to_owned(),
            databases: [
                format!("disp_breg_test_{suffix}"),
                format!("disp_breg_live_{suffix}"),
            ],
            roles: [
                format!("disp_breg_mig_{suffix}"),
                format!("disp_breg_run_{suffix}"),
            ],
            child: None,
            port: ReservedPort::new(),
            relay,
            relay_origin,
            relay_task,
        };

        service.provision_databases().await;

        let project = service.root.join("project");
        std::fs::create_dir_all(project.join("tests")).expect("create BReg project tests dir");
        write_yaml(&project.join("registry.yaml"), &breg_project());

        operator(
            &bregctl,
            &[
                OsStr::new("generate"),
                OsStr::new("actions"),
                project.as_os_str(),
                OsStr::new("--output"),
                service.root.join("action-contracts").as_os_str(),
            ],
            &service.root.join("action-contracts.log"),
        );
        operator(
            &bregctl,
            &[
                OsStr::new("generate"),
                OsStr::new("schemas"),
                project.as_os_str(),
                OsStr::new("--output"),
                service.root.join("event-contracts").as_os_str(),
            ],
            &service.root.join("event-contracts.log"),
        );
        operator(
            &bregctl,
            &[
                OsStr::new("hook"),
                OsStr::new("sample"),
                project.as_os_str(),
                OsStr::new("--event"),
                OsStr::new(COPY_REQUEST_EVENT_ID),
            ],
            &service.root.join("hook-sample.json"),
        );
        private_file(&service.root.join("event-key"), &EVENT_SIGNING_KEY);

        write_yaml(
            &project.join("tests/journeys.yaml"),
            &json!({
                "apiVersion": "id.registrystack.org/formats/breg/journeys/v1",
                "kind": "BRegJourneys",
                "journeys": [{
                    "id": "fixture-empty",
                    "steps": [{
                        "id": "list",
                        "recordType": COPY_REQUEST_RECORD_TYPE,
                        "accessProfile": BREG_SETUP_PROFILE,
                        "claims": {
                            "principal": CASEWORK_PRODUCER_SUBJECT,
                            "scopes": [BREG_SETUP_SCOPE],
                            "actorKind": "service",
                            "requesterClient": BREG_SEED_CLIENT,
                            "directClaims": {"sub": CASEWORK_PRODUCER_SUBJECT},
                        },
                        "request": {"type": "list"},
                        "expect": {"outcome": "success", "status": 200, "count": 0},
                    }],
                }],
            }),
        );

        let fixture_token = issuer.issue_access_token(
            BREG_SEED_CLIENT,
            CASEWORK_PRODUCER_SUBJECT,
            BREG_AUDIENCE,
            BREG_SETUP_SCOPE,
            "service",
        );
        private_file(
            &service.root.join("fixture-token"),
            fixture_token.as_bytes(),
        );
        write_yaml(
            &service.root.join("credentials.yaml"),
            &json!({
                "apiVersion": "id.registrystack.org/formats/breg/schema-test-credentials/v1",
                "kind": "BRegSchemaTestCredentials",
                "bindings": [{
                    "journeyId": "fixture-empty",
                    "stepId": "list",
                    "credential": {
                        "type": "bearer",
                        "tokenRef": "secret:file/fixture-token",
                    },
                }],
            }),
        );

        private_file(&service.root.join("jwks"), &issuer.jwks_bytes());
        private_file(
            &service.root.join("audit-key"),
            b"synthetic-audit-key-of-at-least-32-bytes",
        );
        private_file(
            &service.root.join("cursor-key"),
            b"synthetic-cursor-key-of-at-least-32-bytes",
        );
        let empty_package = service.root.join("empty-package");
        std::fs::create_dir(&empty_package).expect("create empty rehearsal package dir");

        let bind_address = service.port.address();
        let rehearsal = service.root.join("rehearsal.yaml");
        write_yaml(
            &rehearsal,
            &service.runtime_config(issuer, &bind_address.to_string(), 0, &empty_package),
        );

        let admin_url = service.root.join("admin-url");
        private_file(&admin_url, service.admin_url.as_bytes());
        operator(
            &bregctl,
            &[
                OsStr::new("provision"),
                project.as_os_str(),
                OsStr::new("--runtime-config"),
                rehearsal.as_os_str(),
                OsStr::new("--admin-url-file"),
                admin_url.as_os_str(),
            ],
            &service.root.join("provision-rehearsal.log"),
        );

        let receipt = service.root.join("receipt.json");
        operator(
            &bregctl,
            &[
                OsStr::new("test"),
                project.as_os_str(),
                OsStr::new("--runtime-config"),
                rehearsal.as_os_str(),
                OsStr::new("--credentials"),
                service.root.join("credentials.yaml").as_os_str(),
                OsStr::new("--output"),
                receipt.as_os_str(),
            ],
            &service.root.join("test.log"),
        );

        let build = service.root.join("build");
        operator(
            &bregctl,
            &[
                OsStr::new("package"),
                project.as_os_str(),
                OsStr::new("--test-receipt"),
                receipt.as_os_str(),
                OsStr::new("--output"),
                build.as_os_str(),
            ],
            &service.root.join("package.log"),
        );

        let package = build.join("package");
        let live = service.root.join("live.yaml");
        write_yaml(
            &live,
            &service.runtime_config(issuer, &bind_address.to_string(), 1, &package),
        );

        operator(
            &bregctl,
            &[
                OsStr::new("provision"),
                OsStr::new("--package"),
                package.as_os_str(),
                OsStr::new("--runtime-config"),
                live.as_os_str(),
                OsStr::new("--admin-url-file"),
                admin_url.as_os_str(),
            ],
            &service.root.join("provision-live.log"),
        );
        operator(
            &bregctl,
            &[
                OsStr::new("apply"),
                OsStr::new("--runtime-config"),
                live.as_os_str(),
                OsStr::new("--package"),
                package.as_os_str(),
                OsStr::new("--initial"),
            ],
            &service.root.join("apply.log"),
        );

        let log_path = service.root.join("service.log");
        private_file(&log_path, b"");
        let log = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .expect("open BReg service log");
        let child = Command::new(breg)
            .arg("--runtime-config")
            .arg(&live)
            .stdout(Stdio::from(log.try_clone().expect("clone BReg log handle")))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("spawn BReg runtime");
        service.child = Some(child);
        service.base_url = service.port.origin();

        let http = registry_platform_httputil::reqwest_client_builder()
            .no_proxy()
            .build()
            .expect("build BReg readiness HTTP client");
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            assert!(
                service
                    .child
                    .as_mut()
                    .expect("BReg child handle present")
                    .try_wait()
                    .expect("poll BReg child status")
                    .is_none(),
                "BReg exited before becoming ready"
            );
            if http
                .get(format!("{}/ready", service.base_url))
                .timeout(Duration::from_secs(2))
                .send()
                .await
                .is_ok_and(|response| response.status().is_success())
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "BReg did not become ready within 30s"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        service
    }

    async fn provision_databases(&self) {
        let password = uuid::Uuid::new_v4().simple().to_string();
        let (admin, connection) = tokio_postgres::connect(&self.admin_url, tokio_postgres::NoTls)
            .await
            .expect("connect to PostgreSQL admin URL for BReg fixture");
        let admin_task = tokio::spawn(connection);
        for role in &self.roles {
            admin
                .batch_execute(&format!(
                    "CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{password}'"
                ))
                .await
                .expect("create disposable BReg role");
        }
        for (db_index, database) in self.databases.iter().enumerate() {
            admin
                .batch_execute(&format!("CREATE DATABASE {database}"))
                .await
                .expect("create disposable BReg database");
            let mut url = url::Url::parse(&self.admin_url).expect("parse admin database URL");
            url.set_path(&format!("/{database}"));
            let (owner, connection) = tokio_postgres::connect(url.as_str(), tokio_postgres::NoTls)
                .await
                .expect("connect to disposable BReg database");
            let owner_task = tokio::spawn(connection);
            owner
                .batch_execute(&format!(
                    "REVOKE ALL ON DATABASE {database} FROM PUBLIC; GRANT CONNECT, TEMPORARY ON DATABASE {database} TO {}; GRANT CONNECT ON DATABASE {database} TO {}",
                    self.roles[0], self.roles[1]
                ))
                .await
                .expect("grant disposable BReg database privileges");
            for schema in BREG_SCHEMAS {
                owner
                    .batch_execute(&format!(
                        "CREATE SCHEMA {schema} AUTHORIZATION {}; REVOKE ALL ON SCHEMA {schema} FROM PUBLIC",
                        self.roles[0]
                    ))
                    .await
                    .expect("create disposable BReg schema");
            }
            owner_task.abort();
            for (role_index, role) in self.roles.iter().enumerate() {
                url.set_username(role).expect("set disposable DB username");
                url.set_password(Some(&password))
                    .expect("set disposable DB password");
                private_file(
                    &self.root.join(format!("database-{db_index}-{role_index}")),
                    url.as_str().as_bytes(),
                );
            }
        }
        admin_task.abort();
    }

    fn runtime_config(
        &self,
        issuer: &LocalDistrictIssuer,
        bind: &str,
        database_index: usize,
        package: &Path,
    ) -> Value {
        json!({
            "apiVersion": "id.registrystack.org/formats/breg/runtime/v1",
            "kind": "BRegRuntimeConfig",
            "listener": {"bind": bind, "tlsTermination": "loopback-plaintext"},
            "identity": {
                "environment": "test",
                "instanceId": "reviewed-disposition-breg",
                "databaseId": "reviewed-disposition-breg",
            },
            "secretProviders": {
                "file": {"root": self.root},
            },
            "database": {
                "runtimeUrlRef": format!("secret:file/database-{database_index}-1"),
                "migrationUrlRef": format!("secret:file/database-{database_index}-0"),
                "transport": "loopback-plaintext",
                "pool": {"maximumConnections": 4},
                "roles": {
                    "migration": self.roles[0],
                    "runtime": self.roles[1],
                },
            },
            "package": {"root": package},
            "authentication": {
                "oidc": {
                    "issuers": {
                        "primary": {
                            "issuer": issuer.issuer(),
                            "audience": BREG_AUDIENCE,
                            "allowedAlgorithm": "ES256",
                            "accessTokenType": "at+jwt",
                            "scopeClaim": "scope",
                            "scopeSeparator": " ",
                            "allowedClients": [
                                CASEWORK_PRODUCER_CLIENT,
                                BREG_SEED_CLIENT,
                                BREG_CUSTODY_CLIENT,
                            ],
                            "maximumTokenLifetimeSeconds": 3600,
                            "leewayMilliseconds": 0,
                            "jwksSource": {
                                "type": "static",
                                "documentRef": "secret:file/jwks",
                            },
                        },
                    },
                },
                "authorityClaims": {"principal": "sub"},
            },
            "audit": {
                "hashKeyRef": "secret:file/audit-key",
                "path": self.root.join("audit/breg.jsonl"),
                "retentionDays": 90,
            },
            "cursor": {"secretRef": "secret:file/cursor-key"},
            "destinations": {"hooks": {"coordinator": {
                "origin": format!("{}/", self.relay_origin),
                "path": "/events",
                "networkProfile": "loopback-http",
                "dnsFamily": "dual-stack-strict",
                "allowedPrivateCidrs": [],
                "hmacSha256KeyRef": "secret:file/event-key",
                "classificationCeiling": "internal",
                "deliveryCeilings": {"attemptTimeoutMilliseconds": 5000, "maximumAttempts": 3},
            }}},
        })
    }

    /// The exported contract of the event that announces a new copy request.
    pub fn submitted_event(&self) -> RegisterEvent {
        let sample = std::fs::read(self.root.join("hook-sample.json")).expect("read hook sample");
        let sample: Value = serde_json::from_slice(&sample).expect("parse hook sample");
        RegisterEvent {
            data_schema: sample["request"]["body"]["dataschema"]
                .as_str()
                .expect("the hook sample names its data schema")
                .to_owned(),
            schema_bytes: std::fs::read(self.root.join(format!(
                "event-contracts/generated/event-schemas/{COPY_REQUEST_RECORD_TYPE}.{COPY_REQUEST_EVENT_ID}.schema.json"
            )))
            .expect("read the exported event schema"),
        }
    }

    /// Deliver the register's own events to a running Coordinator.
    pub fn deliver_events_to(&self, coordinator: &NativeCoordinator) {
        *self.relay.destination.lock().expect("relay destination") = Some(coordinator.event_url());
    }

    /// The run that Coordinator admitted for the event of one record.
    pub async fn started_run(&self, record_id: &str) -> uuid::Uuid {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let run = self
                .relay
                .runs
                .lock()
                .expect("relayed runs")
                .get(record_id)
                .copied();
            if let Some(run) = run {
                return run;
            }
            assert!(
                Instant::now() < deadline,
                "BReg's event started no run within 30s"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Exact generated `BRegActionContracts` JSON emitted by `bregctl generate actions`.
    pub fn action_contracts_bytes(&self) -> Vec<u8> {
        std::fs::read(
            self.root
                .join("action-contracts/generated/action-contracts.json"),
        )
        .expect("read generated BReg action-contracts.json")
    }

    /// Authenticated profile-scoped client and bearer token for one caller identity.
    pub fn client_for(
        &self,
        issuer: &LocalDistrictIssuer,
        client_id: &str,
        subject: &str,
        scope: &str,
    ) -> (BaseRegistryClient, String) {
        let token = issuer.issue_access_token(client_id, subject, BREG_AUDIENCE, scope, "service");
        let client = BaseRegistryClient::new(
            BaseRegistryClientConfig::new_without_peer_policy(
                self.base_url.parse().expect("parse BReg base URL"),
            )
            .with_token_provider(Arc::new(
                StaticToken::new(token.clone()).expect("construct BReg static token provider"),
            ))
            .with_maximum_mutation_retries(0),
        )
        .expect("construct BReg client");
        (client, token)
    }

    /// Seed one initial submitted `copy-request` record owned by `CASEWORK_PRODUCER_SUBJECT`.
    pub async fn seed_copy_request(
        &self,
        issuer: &LocalDistrictIssuer,
        tuple: &ReviewTuple<'_>,
        internal_note: &str,
        idempotency_key: &str,
    ) -> CopyRequestSnapshot {
        let (client, _) = self.client_for(
            issuer,
            BREG_SEED_CLIENT,
            CASEWORK_PRODUCER_SUBJECT,
            BREG_SETUP_SCOPE,
        );
        let metadata = client
            .registry_contract(Some(BREG_SETUP_PROFILE))
            .await
            .expect("read BReg metadata for copy-request create");
        let BRegDirectWrite::Create(create) = metadata
            .value
            .select_direct_write(
                &format!("records.{COPY_REQUEST_RECORD_TYPE}.create"),
                BREG_SETUP_PROFILE,
            )
            .expect("select BReg create binding for copy-request")
        else {
            panic!("expected BReg Create binding for {COPY_REQUEST_RECORD_TYPE}");
        };
        let fingerprint = review_content_digest(tuple);
        let data = json!({
            "owner": CASEWORK_PRODUCER_SUBJECT,
            "proposedCopy": tuple.proposed_copy,
            "documentId": tuple.document_id,
            "versionId": tuple.version_id,
            "contentDigest": tuple.content_digest,
            "granteeSubject": tuple.grantee_subject,
            "granteeKind": tuple.grantee_kind,
            "fingerprint": fingerprint,
            "internalNote": internal_note,
            "disposition": INITIAL_DISPOSITION,
            "releaseStatus": NOT_RELEASED_STATUS,
        })
        .as_object()
        .expect("copy-request create payload must be an object")
        .clone();
        let created = client
            .create_record(
                &create,
                &BRegCreateRequest::new(data).expect("build BReg copy-request create request"),
                &BRegIdempotencyKey::parse(idempotency_key)
                    .expect("parse copy-request seed idempotency key"),
                BRegRecordFormat::Json,
            )
            .await
            .expect("seed copy-request record in BReg");
        snapshot_from_response(created)
    }

    /// Read the current state of one `copy-request` record via the read-only
    /// `coordinator-approver` profile (sees both submitted and approved rows).
    pub async fn get_copy_request(
        &self,
        issuer: &LocalDistrictIssuer,
        record_id: &str,
    ) -> CopyRequestSnapshot {
        let (client, _) = self.client_for(
            issuer,
            CASEWORK_PRODUCER_CLIENT,
            CASEWORK_PRODUCER_SUBJECT,
            BREG_APPROVER_SCOPE,
        );
        let options = BRegRecordOptions::default()
            .access_profile(BREG_APPROVER_PROFILE)
            .expect("set BReg coordinator-approver access profile");
        let response = client
            .get_record(COPY_REQUEST_COLLECTION, record_id, &options)
            .await
            .expect("get copy-request record from BReg");
        snapshot_from_response(response)
    }

    /// Patch one submitted `copy-request` record using its current ETag via `If-Match`.
    pub async fn patch_copy_request(
        &self,
        issuer: &LocalDistrictIssuer,
        record_id: &str,
        patch: Map<String, Value>,
        idempotency_key: &str,
    ) -> CopyRequestSnapshot {
        let (client, _) = self.client_for(
            issuer,
            BREG_SEED_CLIENT,
            CASEWORK_PRODUCER_SUBJECT,
            BREG_SETUP_SCOPE,
        );
        let metadata = client
            .registry_contract(Some(BREG_SETUP_PROFILE))
            .await
            .expect("read BReg metadata for copy-request patch");
        let BRegDirectWrite::Patch(patch_binding) = metadata
            .value
            .select_direct_write(
                &format!("records.{COPY_REQUEST_RECORD_TYPE}.patch"),
                BREG_SETUP_PROFILE,
            )
            .expect("select BReg patch binding for copy-request")
        else {
            panic!("expected BReg Patch binding for {COPY_REQUEST_RECORD_TYPE}");
        };
        let options = BRegRecordOptions::default()
            .access_profile(BREG_SETUP_PROFILE)
            .expect("set BReg setup-writer access profile");
        let current = client
            .get_record(COPY_REQUEST_COLLECTION, record_id, &options)
            .await
            .expect("read current submitted copy-request record before patch");
        let etag = current
            .metadata
            .etag()
            .expect("current copy-request record must include ETag");
        let mut builder = BRegPatchRequest::builder();
        for (field, value) in patch {
            builder = builder
                .replace(field, value)
                .expect("append copy-request patch replacement");
        }
        let request = builder.build().expect("build copy-request patch request");
        let updated = client
            .patch_record(
                &patch_binding,
                record_id
                    .parse()
                    .expect("parse copy-request record UUID for patch"),
                etag,
                &request,
                &BRegIdempotencyKey::parse(idempotency_key)
                    .expect("parse copy-request patch idempotency key"),
                BRegRecordFormat::Json,
            )
            .await
            .expect("patch copy-request record in BReg");
        snapshot_from_response(updated)
    }
}

impl Drop for DispositionBreg {
    fn drop(&mut self) {
        self.relay_task.abort();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let admin_url = self.admin_url.clone();
        let databases = self.databases.clone();
        let roles = self.roles.clone();
        // Run cleanup on a dedicated runtime because Drop may execute inside Tokio.
        let result = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build BReg cleanup Tokio runtime")
                .block_on(async move {
                    let (admin, connection) =
                        tokio_postgres::connect(&admin_url, tokio_postgres::NoTls).await?;
                    let task = tokio::spawn(connection);
                    for database in databases {
                        admin
                            .batch_execute(&format!(
                                "DROP DATABASE IF EXISTS {database} WITH (FORCE)"
                            ))
                            .await?;
                    }
                    admin.batch_execute(&drop_policy_roles(&roles[1])).await?;
                    for role in roles {
                        admin
                            .batch_execute(&format!("DROP ROLE IF EXISTS {role}"))
                            .await?;
                    }
                    task.abort();
                    Ok::<(), tokio_postgres::Error>(())
                })
        })
        .join();
        if !matches!(result, Ok(Ok(()))) {
            eprintln!("fixture-owned reviewed-disposition BReg database cleanup failed");
        }
        if !std::thread::panicking() {
            if let Err(error) = std::fs::remove_dir_all(&self.root) {
                eprintln!("fixture-owned reviewed-disposition BReg root cleanup failed: {error}");
            }
        }
    }
}

fn breg_project() -> Value {
    let all_fields = json!([
        "owner",
        "proposed-copy",
        "document-id",
        "version-id",
        "content-digest",
        "grantee-subject",
        "grantee-kind",
        "fingerprint",
        "internal-note",
        "disposition",
        "release-status",
        "submitted-at",
    ]);
    let approver_readable_fields = json!([
        "owner",
        "proposed-copy",
        "document-id",
        "version-id",
        "content-digest",
        "grantee-subject",
        "grantee-kind",
        "fingerprint",
        "internal-note",
        "disposition",
        "release-status",
        "submitted-at",
    ]);
    let custody_readable_fields = json!([
        "document-id",
        "version-id",
        "content-digest",
        "grantee-subject",
        "grantee-kind",
        "disposition",
    ]);
    let owner_boundary = json!([{
        "field": "owner",
        "claim": "sub",
        "operator": "equals",
    }]);
    let setup_submitted_boundary = json!([
        {
            "field": "owner",
            "claim": "sub",
            "operator": "equals",
        },
        {
            "field": "disposition",
            "value": INITIAL_DISPOSITION,
            "operator": "equals",
        },
    ]);
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "reviewed-disposition-proof",
            "canonicalBaseIri": "https://synthetic.example.test/reviewed-disposition",
            "version": "1",
            "defaultLanguage": "en",
        },
        "package": {"sourceRevision": "coordinator-reviewed-disposition-proof"},
        "recordTypes": {
            COPY_REQUEST_RECORD_TYPE: {
                "primaryDataset": COPY_REQUEST_DATASET,
                "route": COPY_REQUEST_COLLECTION,
                "mutationMode": "mutable",
                "classification": "internal",
                "hooks": [{
                    "id": COPY_REQUEST_EVENT_ID,
                    "phase": "after",
                    "trigger": "created",
                    "projection": ["disposition"],
                    "handler": {"type": "url", "destinationId": "coordinator"},
                }],
                "fields": [
                    {
                        "id": "owner",
                        "type": "string",
                        "required": true,
                        "maximumLength": 80,
                        "classification": "internal",
                    },
                    {
                        "id": "proposed-copy",
                        "apiName": "proposedCopy",
                        "type": "string",
                        "required": true,
                        "minimumLength": 1,
                        "maximumLength": 256,
                        "classification": "internal",
                    },
                    {
                        "id": "document-id",
                        "apiName": "documentId",
                        "type": "string",
                        "required": true,
                        "minimumLength": 1,
                        "maximumLength": 64,
                        "classification": "internal",
                    },
                    {
                        "id": "version-id",
                        "apiName": "versionId",
                        "type": "string",
                        "required": true,
                        "minimumLength": 1,
                        "maximumLength": 64,
                        "classification": "internal",
                    },
                    {
                        "id": "content-digest",
                        "apiName": "contentDigest",
                        "type": "string",
                        "required": true,
                        "minimumLength": 71,
                        "maximumLength": 71,
                        "classification": "internal",
                    },
                    {
                        "id": "grantee-subject",
                        "apiName": "granteeSubject",
                        "type": "string",
                        "required": true,
                        "minimumLength": 1,
                        "maximumLength": 256,
                        "classification": "internal",
                    },
                    {
                        "id": "grantee-kind",
                        "apiName": "granteeKind",
                        "type": "string",
                        "required": true,
                        "minimumLength": 1,
                        "maximumLength": 32,
                        "classification": "internal",
                    },
                    {
                        "id": "fingerprint",
                        "type": "string",
                        "required": true,
                        "minimumLength": 71,
                        "maximumLength": 71,
                        "classification": "internal",
                    },
                    {
                        "id": "internal-note",
                        "apiName": "internalNote",
                        "type": "string",
                        "required": true,
                        "minimumLength": 1,
                        "maximumLength": 256,
                        "classification": "internal",
                    },
                    {
                        "id": "disposition",
                        "type": "string",
                        "required": true,
                        "minimumLength": 1,
                        "maximumLength": 64,
                        "classification": "internal",
                    },
                    {
                        "id": "release-status",
                        "apiName": "releaseStatus",
                        "type": "string",
                        "required": true,
                        "minimumLength": 1,
                        "maximumLength": 64,
                        "classification": "internal",
                    },
                    {
                        "id": "submitted-at",
                        "apiName": "submittedAt",
                        "type": "timestamp",
                        "classification": "internal",
                    },
                ],
            },
        },
        "datasets": {
            COPY_REQUEST_DATASET: {},
        },
        "actions": {
            COPY_APPROVAL_ACTION_ID: {
                "execution": {"mode": "immediate"},
                "inputs": [
                    {
                        "id": "request-id",
                        "apiName": "requestId",
                        "type": "reference",
                        "target": COPY_REQUEST_RECORD_TYPE,
                        "required": true,
                        "classification": "internal",
                    },
                ],
                "commitGuards": {
                    "targets": [{
                        "input": "request-id",
                        "when": {"field": "disposition", "equals": INITIAL_DISPOSITION},
                        "reason": APPROVAL_NOT_SUBMITTED_GUARD_REASON,
                        "label": "Only submitted copy requests can be approved.",
                    }],
                },
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": COPY_REQUEST_RECORD_TYPE,
                        "target": {"fromInput": "request-id"},
                        "operation": "patch",
                        "set": {
                            "disposition": {"value": APPROVED_DISPOSITION},
                        },
                    }],
                },
            },
            COPY_REVISE_ACTION_ID: {
                "execution": {"mode": "immediate"},
                "inputs": [
                    {
                        "id": "request-id",
                        "apiName": "requestId",
                        "type": "reference",
                        "target": COPY_REQUEST_RECORD_TYPE,
                        "required": true,
                        "classification": "internal",
                    },
                    {
                        "id": "version-id",
                        "apiName": "versionId",
                        "type": "string",
                        "required": true,
                        "minimumLength": 1,
                        "maximumLength": 64,
                        "classification": "internal",
                    },
                    {
                        "id": "content-digest",
                        "apiName": "contentDigest",
                        "type": "string",
                        "required": true,
                        "minimumLength": 71,
                        "maximumLength": 71,
                        "classification": "internal",
                    },
                    {
                        "id": "fingerprint",
                        "type": "string",
                        "required": true,
                        "minimumLength": 71,
                        "maximumLength": 71,
                        "classification": "internal",
                    },
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": COPY_REQUEST_RECORD_TYPE,
                        "target": {"fromInput": "request-id"},
                        "operation": "patch",
                        "set": {
                            "version-id": {"fromInput": "version-id"},
                            "content-digest": {"fromInput": "content-digest"},
                            "fingerprint": {"fromInput": "fingerprint"},
                            "disposition": {"value": INITIAL_DISPOSITION},
                        },
                    }],
                },
            },
        },
        "accessProfiles": {
            BREG_SETUP_PROFILE: {
                "principalClaim": "sub",
                "requiredScopes": [BREG_SETUP_SCOPE],
                "actorKind": "service",
                "requesterClients": [BREG_SEED_CLIENT],
                "permissions": {
                    "records": [{
                        "recordType": COPY_REQUEST_RECORD_TYPE,
                        "operations": ["create", "get", "list", "patch"],
                        "readableFields": all_fields,
                        "writableFields": all_fields,
                        "rowBoundaries": setup_submitted_boundary,
                    }],
                    "actions": [{
                        "action": COPY_REVISE_ACTION_ID,
                        "operations": ["invoke"],
                        "targets": [{
                            "recordType": COPY_REQUEST_RECORD_TYPE,
                            "rowBoundaries": owner_boundary,
                        }],
                        "results": [COPY_REQUEST_RECORD_TYPE],
                    }],
                },
            },
            BREG_APPROVER_PROFILE: {
                "principalClaim": "sub",
                "requiredScopes": [BREG_APPROVER_SCOPE],
                "actorKind": "service",
                "requesterClients": [CASEWORK_PRODUCER_CLIENT],
                "permissions": {
                    "records": [{
                        "recordType": COPY_REQUEST_RECORD_TYPE,
                        "operations": ["get"],
                        "readableFields": approver_readable_fields,
                        "rowBoundaries": owner_boundary,
                    }],
                    "actions": [{
                        "action": COPY_APPROVAL_ACTION_ID,
                        "operations": ["invoke"],
                        "targets": [{
                            "recordType": COPY_REQUEST_RECORD_TYPE,
                            "rowBoundaries": owner_boundary,
                        }],
                        "results": [COPY_REQUEST_RECORD_TYPE],
                    }],
                },
            },
            BREG_CUSTODY_PROFILE: {
                "principalClaim": "sub",
                "requiredScopes": [BREG_CUSTODY_SCOPE],
                "actorKind": "service",
                "requesterClients": [BREG_CUSTODY_CLIENT],
                "permissions": {
                    "records": [{
                        "recordType": COPY_REQUEST_RECORD_TYPE,
                        "operations": ["get"],
                        "readableFields": custody_readable_fields,
                        "rowBoundaries": [{
                            "field": "owner",
                            "value": CASEWORK_PRODUCER_SUBJECT,
                            "operator": "equals",
                        }],
                    }],
                },
            },
        },
    })
}

fn snapshot_from_response(
    response: BRegComplete<RegistryRecordSingleResponse>,
) -> CopyRequestSnapshot {
    let data = response.value.data;
    let field = |name: &str| {
        data.domain_data
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("copy-request domainData missing string field {name}"))
            .to_owned()
    };
    CopyRequestSnapshot {
        record_id: data.record_id,
        revision_id: data.revision_id,
        fingerprint: field("fingerprint"),
        proposed_copy: field("proposedCopy"),
        document_id: field("documentId"),
        version_id: field("versionId"),
        content_digest: field("contentDigest"),
        grantee_subject: field("granteeSubject"),
        grantee_kind: field("granteeKind"),
        internal_note: field("internalNote"),
        disposition: field("disposition"),
        release_status: field("releaseStatus"),
    }
}

fn binary(variable: &str) -> PathBuf {
    let path = PathBuf::from(
        std::env::var_os(variable)
            .unwrap_or_else(|| panic!("{variable} is required for reviewed-disposition BReg")),
    );
    assert!(
        path.is_file(),
        "{variable} must name an existing executable"
    );
    path
}

fn operator(binary: &Path, args: &[&OsStr], log: &Path) {
    let subcommand = args
        .first()
        .and_then(|arg| arg.to_str())
        .unwrap_or("bregctl");
    let output = Command::new(binary)
        .args(["--format", "json"])
        .args(args)
        .output()
        .expect("start independent BReg operator");
    let mut bytes = output.stdout;
    bytes.extend_from_slice(&output.stderr);
    private_file(log, &bytes);
    assert!(
        output.status.success(),
        "BReg operator subcommand {subcommand} failed with status {}",
        output.status
    );
}

fn write_yaml(path: &Path, value: &Value) {
    private_file(
        path,
        serde_norway::to_string(value)
            .expect("serialize BReg fixture YAML")
            .as_bytes(),
    );
}

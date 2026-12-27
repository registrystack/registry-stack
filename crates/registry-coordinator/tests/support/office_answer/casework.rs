// SPDX-License-Identifier: Apache-2.0
//! Real local Casework service harness for the officer-question integration
//! proof. Packages and applies the verbatim reviewed `casework.yaml` project
//! into an isolated PostgreSQL schema, runs the real `casework` binary over
//! loopback HTTP, and drives every Casework API exclusively through the
//! maintained `registry-casework-client`.

use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::OpenOptions,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use registry_casework_client::{
    BearerToken, BootstrapDirectoryRequest, CaseworkAuth, CaseworkClient, CaseworkClientConfig,
    CaseworkClientError, DecisionKind, IssuerPrincipal, PolicyBinding, ReviewCancelRequest,
    ReviewCancelResponse, ReviewRequestAccepted, ReviewRequestView, ReviewResultResponse,
    ReviewStaffingQuery, ReviewTask, ReviewTaskContext, ReviewTaskDecisionRequest,
    ReviewTaskDraftInput, ReviewTaskOwnership, ReviewTaskState, SupervisoryReviewTask,
    SupervisoryReviewTaskQuery, Uuid,
};
use registry_platform_testing::ReservedPort;
use serde_json::{json, Value};
use url::Url;

use super::{
    private_file, require_env, EphemeralRoot, LocalDistrictIssuer,
    CASEWORK_ACCESSIBILITY_STAFF_SUBJECT, CASEWORK_ADMIN_CLIENT, CASEWORK_ADMIN_SUBJECT,
    CASEWORK_AUDIENCE, CASEWORK_POLICY_ACCESSIBILITY_ID, CASEWORK_POLICY_ACCESSIBILITY_VERSION,
    CASEWORK_POLICY_REGIONAL_ID, CASEWORK_POLICY_REGIONAL_VERSION, CASEWORK_PRODUCER_CLIENT,
    CASEWORK_PRODUCER_SUBJECT, CASEWORK_QUEUE_ACCESSIBILITY, CASEWORK_QUEUE_REGIONAL,
    CASEWORK_REGIONAL_STAFF_SUBJECT, CASEWORK_STAFF_CLIENT, CASEWORK_SUPERVISOR_CLIENT,
    CASEWORK_SUPERVISOR_SUBJECT, CASEWORK_TEAM_ACCESSIBILITY, CASEWORK_TEAM_REGIONAL,
};

const VERBATIM_CASEWORK_YAML: &[u8] = include_bytes!("casework.yaml");

const STAFF_PROFILE: &str = "staff";
const SUPERVISOR_PROFILE: &str = "supervisor";
const ADMIN_PROFILE: &str = "administrator";
const PRODUCER_PROFILE: &str = "requester";

#[derive(Clone, Copy, Debug)]
pub struct CaseworkOfficeProfile {
    pub queue: &'static str,
    pub team: &'static str,
    pub staff_subject: &'static str,
    pub policy_id: &'static str,
    pub policy_version: &'static str,
}

#[derive(Clone, Copy, Debug)]
pub struct CaseworkProfile {
    pub casework_yaml: &'static [u8],
    pub starter_service_rel: &'static str,
    pub pin_pointer_prefix: &'static str,
    pub offices: [CaseworkOfficeProfile; 2],
}

const DISTRICT_CASEWORK_PROFILE: CaseworkProfile = CaseworkProfile {
    casework_yaml: VERBATIM_CASEWORK_YAML,
    starter_service_rel:
        "../../products/coordinator/starters/officer-answer/packs/district/service.yaml",
    pin_pointer_prefix: "/offers/opinion/question/offices",
    offices: [
        CaseworkOfficeProfile {
            queue: CASEWORK_QUEUE_ACCESSIBILITY,
            team: CASEWORK_TEAM_ACCESSIBILITY,
            staff_subject: CASEWORK_ACCESSIBILITY_STAFF_SUBJECT,
            policy_id: CASEWORK_POLICY_ACCESSIBILITY_ID,
            policy_version: CASEWORK_POLICY_ACCESSIBILITY_VERSION,
        },
        CaseworkOfficeProfile {
            queue: CASEWORK_QUEUE_REGIONAL,
            team: CASEWORK_TEAM_REGIONAL,
            staff_subject: CASEWORK_REGIONAL_STAFF_SUBJECT,
            policy_id: CASEWORK_POLICY_REGIONAL_ID,
            policy_version: CASEWORK_POLICY_REGIONAL_VERSION,
        },
    ],
};

fn require_binary(variable: &str) -> PathBuf {
    let raw = std::env::var_os(variable).unwrap_or_else(|| {
        panic!(
            "{variable} is required; run products/coordinator/scripts/test-office-answer.sh with built Casework binaries"
        )
    });
    let path = PathBuf::from(raw);
    assert!(
        path.is_file(),
        "{variable} must name an existing executable file: {}",
        path.display()
    );
    path
}

fn write_json_document(path: &Path, value: &Value) {
    let bytes = serde_json::to_vec_pretty(value).expect("serialize Casework fixture document");
    private_file(path, &bytes);
}

fn run_caseworkctl(binary: &Path, args: &[&OsStr], log_path: &Path) -> Value {
    let output = Command::new(binary)
        .args(["--format", "json"])
        .args(args)
        .output()
        .expect("execute caseworkctl");
    let stdout = output.stdout.clone();
    let mut combined = output.stdout;
    combined.extend_from_slice(&output.stderr);
    private_file(log_path, &combined);
    assert!(
        output.status.success(),
        "caseworkctl failed (status={}); inspect {}",
        output.status,
        log_path.display()
    );
    serde_json::from_slice(&stdout).expect("caseworkctl --format json output is valid JSON")
}

fn extract_policy_binding(
    checked: &Value,
    expected_id: &str,
    expected_version: &str,
) -> PolicyBinding {
    let binding_value = checked["policyBindings"]
        .as_array()
        .and_then(|items| items.iter().find(|item| item["id"] == expected_id))
        .cloned()
        .unwrap_or_else(|| {
            panic!(
                "caseworkctl check did not report policyBindings entry for {expected_id}: {checked}"
            )
        });
    let binding: PolicyBinding =
        serde_json::from_value(binding_value).expect("parse PolicyBinding from check output");
    assert_eq!(binding.id, expected_id);
    assert_eq!(binding.version, expected_version);
    binding
}

/// Programmatically verify that both policy bindings produced by `caseworkctl
/// check` on the verbatim Casework project match the reviewed policy pins
/// declared in the owning starter `service.yaml`.
fn assert_starter_service_policy_pins(
    profile: &CaseworkProfile,
    policies: &BTreeMap<String, PolicyBinding>,
) {
    let starter_service = Path::new(env!("CARGO_MANIFEST_DIR")).join(profile.starter_service_rel);
    let raw = std::fs::read(&starter_service).unwrap_or_else(|error| {
        panic!(
            "cannot read starter service contract {}: {error}",
            starter_service.display()
        )
    });
    let doc = registry_platform_yaml::Reader::new("service.yaml")
        .scan(&raw)
        .expect("scan starter service.yaml")
        .expect("parse starter service.yaml")
        .to_json_value();
    for office in profile.offices {
        let expected = &policies[office.queue];
        let pointer = format!("{}/{}/policy", profile.pin_pointer_prefix, office.queue);
        let pin = doc.pointer(&pointer).unwrap_or_else(|| {
            panic!(
                "missing policy pin at {pointer} in {}",
                starter_service.display()
            )
        });
        assert_eq!(
            pin["id"].as_str(),
            Some(expected.id.as_str()),
            "starter service.yaml policy id drift for office {}",
            office.queue
        );
        assert_eq!(
            pin["version"].as_str(),
            Some(expected.version.as_str()),
            "starter service.yaml policy version drift for office {}",
            office.queue
        );
        assert_eq!(
            pin["digest"].as_str(),
            Some(expected.digest.as_str()),
            "starter service.yaml policy digest drift for office {}",
            office.queue
        );
    }
}

struct ServiceProcess(Child);

impl Drop for ServiceProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start Casework with the runtime configuration in `root` and wait for it.
async fn serve(service_binary: &Path, root: &Path, origin: &str) -> ServiceProcess {
    let service_log_path = root.join("service.log");
    let service_log = OpenOptions::new()
        .append(true)
        .open(&service_log_path)
        .expect("open Casework service log");
    let mut process = ServiceProcess(
        Command::new(service_binary)
            .arg("--runtime-config")
            .arg(root.join("runtime.yaml"))
            .arg("serve")
            .stdout(Stdio::from(
                service_log
                    .try_clone()
                    .expect("clone Casework service log handle"),
            ))
            .stderr(Stdio::from(service_log))
            .spawn()
            .expect("spawn native Casework service"),
    );

    let ready_url = format!("{origin}/ready");
    let ready_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = process
            .0
            .try_wait()
            .expect("poll Casework process during readiness wait")
        {
            panic!(
                "native Casework exited early with status {status}; inspect {}",
                service_log_path.display()
            );
        }
        if registry_platform_httputil::reqwest_client()
            .get(&ready_url)
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
        {
            return process;
        }
        assert!(
            Instant::now() < ready_deadline,
            "native Casework was not ready at {ready_url} within 30s; inspect {}",
            service_log_path.display()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

struct OwnedCaseworkSchema {
    database: String,
    schema: String,
}

impl Drop for OwnedCaseworkSchema {
    fn drop(&mut self) {
        let database = self.database.clone();
        let schema = self.schema.clone();
        let schema_name = schema.clone();
        let result = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build Casework schema cleanup runtime")
                .block_on(async move {
                    let (admin, connection) =
                        tokio_postgres::connect(&database, tokio_postgres::NoTls).await?;
                    let task = tokio::spawn(connection);
                    admin
                        .batch_execute(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE"))
                        .await?;
                    task.abort();
                    Ok::<(), tokio_postgres::Error>(())
                })
        })
        .join();
        if !matches!(result, Ok(Ok(()))) {
            eprintln!("office_answer Casework schema cleanup failed for {schema_name}");
        }
    }
}

/// Real local Casework service process backed by an isolated PostgreSQL schema
/// and accessed strictly through `registry_casework_client::CaseworkClient`.
pub struct NativeCasework {
    pub origin: String,
    policies: BTreeMap<String, PolicyBinding>,
    client: CaseworkClient,
    supervisor_token: BearerToken,
    staff_tokens: BTreeMap<String, BearerToken>,
    producer_token: BearerToken,
    // Drop order: stop the process first, then drop its isolated schema, then
    // clean up ephemeral fixture files on normal exit.
    process: Option<ServiceProcess>,
    // Reserved until the process has stopped for good, restarts included.
    _port: ReservedPort,
    _owned_schema: OwnedCaseworkSchema,
    root: EphemeralRoot,
}

impl NativeCasework {
    pub async fn start(issuer: &LocalDistrictIssuer) -> Self {
        Self::start_with_profile(issuer, DISTRICT_CASEWORK_PROFILE).await
    }

    pub async fn start_with_profile(
        issuer: &LocalDistrictIssuer,
        profile: CaseworkProfile,
    ) -> Self {
        Self::start_inner(
            issuer,
            profile.casework_yaml,
            &profile.offices,
            Some(&profile),
        )
        .await
    }

    #[allow(dead_code)]
    pub async fn start_custom(
        issuer: &LocalDistrictIssuer,
        casework_yaml: &[u8],
        offices: &[CaseworkOfficeProfile],
    ) -> Self {
        Self::start_inner(issuer, casework_yaml, offices, None).await
    }

    async fn start_inner(
        issuer: &LocalDistrictIssuer,
        casework_yaml: &[u8],
        offices: &[CaseworkOfficeProfile],
        starter_profile: Option<&CaseworkProfile>,
    ) -> Self {
        let ctl_binary = require_binary("COORDINATOR_CASEWORKCTL_BIN");
        let service_binary = require_binary("COORDINATOR_CASEWORK_BIN");
        let database = require_env("COORDINATOR_CASEWORK_TEST_DATABASE_URL");

        let root = EphemeralRoot::new("office-answer-casework-");
        let project_dir = root.path().join("project");
        std::fs::create_dir(&project_dir).expect("create Casework project directory");
        private_file(&project_dir.join("casework.yaml"), casework_yaml);

        let checked = run_caseworkctl(
            &ctl_binary,
            &[OsStr::new("check"), project_dir.as_os_str()],
            &root.path().join("check.log"),
        );
        let mut policies = BTreeMap::new();
        for office in offices {
            let binding = extract_policy_binding(&checked, office.policy_id, office.policy_version);
            policies.insert(office.queue.to_owned(), binding);
        }
        if let Some(profile) = starter_profile {
            assert_starter_service_policy_pins(profile, &policies);
        }

        let package_dir = root.path().join("package");
        run_caseworkctl(
            &ctl_binary,
            &[
                OsStr::new("package"),
                project_dir.as_os_str(),
                OsStr::new("--output"),
                package_dir.as_os_str(),
            ],
            &root.path().join("package.log"),
        );

        let schema = format!("office_answer_cw_{}", Uuid::new_v4().simple());
        let (admin, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
            .await
            .expect("connect Casework test database");
        let admin_task = tokio::spawn(connection);
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .expect("create isolated Casework schema");
        admin_task.abort();
        let owned_schema = OwnedCaseworkSchema {
            database: database.clone(),
            schema: schema.clone(),
        };

        let separator = if database.contains('?') { '&' } else { '?' };
        let scoped_database = format!("{database}{separator}options=-csearch_path%3D{schema}");
        let jwks = issuer.jwks_bytes();

        for (name, bytes) in [
            ("database", scoped_database.as_bytes()),
            ("jwks", jwks.as_slice()),
            (
                "audit-key",
                b"synthetic-casework-audit-key-0123456789".as_slice(),
            ),
        ] {
            private_file(&root.path().join(name), bytes);
        }

        let reserved_port = ReservedPort::new();
        let address = reserved_port.address();
        let origin = format!("http://{address}");
        let runtime_config_path = root.path().join("runtime.yaml");
        write_json_document(
            &runtime_config_path,
            &json!({
                "apiVersion": "id.registrystack.org/formats/casework/runtime/v1",
                "kind": "CaseworkRuntimeConfig",
                "identity": {
                    "databaseId": format!("office-answer-{schema}")
                },
                "package": {
                    "root": package_dir
                },
                "listener": {
                    "bind": address.to_string(),
                    "tlsTermination": "loopback-plaintext",
                    "networkExposure": "private-address"
                },
                "secretProviders": {
                    "file": {
                        "root": root.path()
                    }
                },
                "database": {
                    "runtimeUrlRef": "secret:file/database",
                    "migrationUrlRef": "secret:file/database",
                    "transport": "loopback-plaintext"
                },
                "authentication": {
                    "oidc": {
                        "issuers": {
                            "main": {
                                "issuer": issuer.issuer(),
                                "audience": CASEWORK_AUDIENCE,
                                "allowedClients": [
                                    CASEWORK_PRODUCER_CLIENT,
                                    CASEWORK_STAFF_CLIENT,
                                    CASEWORK_SUPERVISOR_CLIENT,
                                    CASEWORK_ADMIN_CLIENT
                                ],
                                "jwksSource": {
                                    "type": "static",
                                    "documentRef": "secret:file/jwks"
                                }
                            }
                        }
                    }
                },
                "audit": {
                    "path": root.path().join("audit.ndjson"),
                    "hashKeyRef": "secret:file/audit-key",
                    "retentionDays": 90
                },
                "contextProviders": {},
                "destinations": {
                    "hooks": {}
                }
            }),
        );

        run_caseworkctl(
            &ctl_binary,
            &[
                OsStr::new("apply"),
                OsStr::new("--runtime-config"),
                runtime_config_path.as_os_str(),
            ],
            &root.path().join("apply.log"),
        );

        private_file(&root.path().join("service.log"), b"");
        let process = serve(&service_binary, root.path(), &origin).await;

        let base_url = Url::parse(&format!("{origin}/")).expect("parse Casework base URL");
        let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(base_url))
            .expect("construct CaseworkClient");

        let admin_token = BearerToken::new(issuer.issue_access_token(
            CASEWORK_ADMIN_CLIENT,
            CASEWORK_ADMIN_SUBJECT,
            CASEWORK_AUDIENCE,
            "casework:admin",
            "human",
        ))
        .expect("construct admin bearer token");
        let supervisor_token = BearerToken::new(issuer.issue_access_token(
            CASEWORK_SUPERVISOR_CLIENT,
            CASEWORK_SUPERVISOR_SUBJECT,
            CASEWORK_AUDIENCE,
            "casework:supervisor",
            "human",
        ))
        .expect("construct supervisor bearer token");
        let mut staff_tokens = BTreeMap::new();
        for office in offices {
            let token = BearerToken::new(issuer.issue_access_token(
                CASEWORK_STAFF_CLIENT,
                office.staff_subject,
                CASEWORK_AUDIENCE,
                "casework:staff",
                "human",
            ))
            .expect("construct staff bearer token");
            staff_tokens.insert(office.queue.to_owned(), token);
        }
        let producer_token = BearerToken::new(issuer.issue_access_token(
            CASEWORK_PRODUCER_CLIENT,
            CASEWORK_PRODUCER_SUBJECT,
            CASEWORK_AUDIENCE,
            "casework:request",
            "service",
        ))
        .expect("construct producer bearer token");

        for office in offices {
            let directory = client
                .directory(CaseworkAuth::new(&admin_token, ADMIN_PROFILE))
                .await
                .expect("read Casework directory before bootstrap")
                .value;
            client
                .bootstrap_directory(
                    CaseworkAuth::new(&admin_token, ADMIN_PROFILE),
                    directory.revision,
                    &format!("office-answer-casework-bootstrap-{}", office.queue),
                    &BootstrapDirectoryRequest {
                        team_id: office.team.to_owned(),
                        staff: vec![IssuerPrincipal {
                            issuer: issuer.issuer().to_owned(),
                            subject: office.staff_subject.to_owned(),
                        }],
                        supervisors: vec![IssuerPrincipal {
                            issuer: issuer.issuer().to_owned(),
                            subject: CASEWORK_SUPERVISOR_SUBJECT.to_owned(),
                        }],
                        queue_id: office.queue.to_owned(),
                    },
                )
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "bootstrap Casework queue {:?} via CaseworkClient failed: {error:?}",
                        office.queue
                    )
                });
        }

        Self {
            origin,
            policies,
            client,
            supervisor_token,
            staff_tokens,
            producer_token,
            process: Some(process),
            _port: reserved_port,
            _owned_schema: owned_schema,
            root,
        }
    }

    /// Bring another version of the project into the same running installation,
    /// as an operator does: package, stop, apply, start.
    #[allow(dead_code)]
    pub async fn reapply(&mut self, casework_yaml: &[u8]) {
        let ctl_binary = require_binary("COORDINATOR_CASEWORKCTL_BIN");
        let service_binary = require_binary("COORDINATOR_CASEWORK_BIN");
        let root = self.root.path();
        let version = Uuid::new_v4().simple().to_string();
        let project_dir = root.join(format!("project-{version}"));
        let package_dir = root.join(format!("package-{version}"));
        private_file(&project_dir.join("casework.yaml"), casework_yaml);
        run_caseworkctl(
            &ctl_binary,
            &[
                OsStr::new("package"),
                project_dir.as_os_str(),
                OsStr::new("--output"),
                package_dir.as_os_str(),
            ],
            &root.join(format!("package-{version}.log")),
        );
        let runtime_config_path = root.join("runtime.yaml");
        let bytes = std::fs::read(&runtime_config_path).expect("read Casework runtime.yaml");
        let mut runtime: Value =
            serde_json::from_slice(&bytes).expect("parse the JSON of Casework runtime.yaml");
        runtime["package"]["root"] = json!(package_dir);
        write_json_document(&runtime_config_path, &runtime);
        drop(self.process.take());
        run_caseworkctl(
            &ctl_binary,
            &[
                OsStr::new("apply"),
                OsStr::new("--runtime-config"),
                runtime_config_path.as_os_str(),
            ],
            &root.join(format!("apply-{version}.log")),
        );
        self.process = Some(serve(&service_binary, root, &self.origin).await);
    }

    fn supervisor_auth(&self) -> CaseworkAuth<'_> {
        CaseworkAuth::new(&self.supervisor_token, SUPERVISOR_PROFILE)
    }

    fn staff_auth_for_queue(&self, queue: &str) -> CaseworkAuth<'_> {
        let token = self
            .staff_tokens
            .get(queue)
            .unwrap_or_else(|| panic!("unsupported Casework queue {queue:?}"));
        CaseworkAuth::new(token, STAFF_PROFILE)
    }

    fn producer_auth(&self) -> CaseworkAuth<'_> {
        CaseworkAuth::new(&self.producer_token, PRODUCER_PROFILE)
    }

    pub async fn supervisory_tasks(&self, queue: Option<&str>) -> Vec<SupervisoryReviewTask> {
        let mut all = Vec::new();
        let mut cursor = None;
        loop {
            let page = self
                .client
                .supervisory_review_tasks(
                    self.supervisor_auth(),
                    &SupervisoryReviewTaskQuery {
                        queue: queue.map(str::to_owned),
                        cursor,
                        limit: Some(100),
                        ..SupervisoryReviewTaskQuery::default()
                    },
                )
                .await
                .expect("list Casework supervisory review tasks")
                .value;
            all.extend(page.items);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => return all,
            }
        }
    }

    /// Let every retention time of the stored requests pass, and wait until
    /// Casework erased the ones that ended. An open request has no such time.
    #[allow(dead_code)]
    pub async fn pass_retention(&self) {
        let schema = &self._owned_schema.schema;
        let (admin, connection) =
            tokio_postgres::connect(&self._owned_schema.database, tokio_postgres::NoTls)
                .await
                .expect("connect Casework test database");
        let task = tokio::spawn(connection);
        admin
            .batch_execute(&format!(
                "UPDATE {schema}.casework_review_requests
                    SET terminal_at=now()-interval '3 days',
                        result_available_until=now()-interval '2 days',
                        accountability_retained_until=now()-interval '1 day'
                  WHERE lifecycle<>'reviewing';
                 UPDATE {schema}.casework_review_results
                    SET completed_at=now()-interval '3 days',
                        available_until=now()-interval '2 days';
                 UPDATE {schema}.casework_review_submission_reservations
                    SET recovery_deadline=now()-interval '2 days',
                        retained_until=now()-interval '1 day'"
            ))
            .await
            .expect("let the retention times pass");
        // Casework looks for expired requests once a minute.
        let deadline = Instant::now() + Duration::from_secs(150);
        loop {
            let ended: i64 = admin
                .query_one(
                    &format!(
                        "SELECT count(*) FROM {schema}.casework_review_requests WHERE lifecycle<>'reviewing'"
                    ),
                    &[],
                )
                .await
                .expect("count the ended requests")
                .get(0);
            if ended == 0 {
                break;
            }
            assert!(Instant::now() < deadline, "{ended} requests are not erased");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        drop(admin);
        task.await.expect("connection task").expect("connection");
    }

    pub async fn wait_for_open_task_in_queue(
        &self,
        queue: &str,
        requester_reference: &str,
        timeout: Duration,
    ) -> ReviewTask {
        self.wait_for_open_task_matching(queue, requester_reference, None, timeout)
            .await
    }

    pub async fn wait_for_open_task_for_version(
        &self,
        queue: &str,
        requester_reference: &str,
        subject_version: &str,
        timeout: Duration,
    ) -> ReviewTask {
        self.wait_for_open_task_matching(queue, requester_reference, Some(subject_version), timeout)
            .await
    }

    async fn wait_for_open_task_matching(
        &self,
        queue: &str,
        requester_reference: &str,
        subject_version: Option<&str>,
        timeout: Duration,
    ) -> ReviewTask {
        let deadline = Instant::now() + timeout;
        loop {
            let mut cursor = None;
            loop {
                let page = self
                    .client
                    .review_tasks(
                        self.staff_auth_for_queue(queue),
                        &ReviewStaffingQuery {
                            queue: Some(queue.to_owned()),
                            ownership: Some(ReviewTaskOwnership::Unclaimed),
                            cursor,
                            limit: Some(100),
                            ..ReviewStaffingQuery::default()
                        },
                    )
                    .await
                    .expect("list Casework review tasks")
                    .value;
                if let Some(task) = page.items.into_iter().find(|task| {
                    task.requester_reference == requester_reference
                        && subject_version.is_none_or(|ver| task.subject.version == ver)
                        && matches!(task.state, ReviewTaskState::Open)
                }) {
                    return task;
                }
                match page.next_cursor {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for open Casework task in queue={queue:?} with requester_reference={requester_reference:?} subject_version={subject_version:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub fn policy_for_office(&self, office: &str) -> &PolicyBinding {
        self.policies
            .get(office)
            .unwrap_or_else(|| panic!("unsupported Casework office {office:?}"))
    }

    pub async fn try_read_context(
        &self,
        queue: &str,
        task_id: Uuid,
    ) -> Result<ReviewTaskContext, CaseworkClientError> {
        self.client
            .review_task_context(self.staff_auth_for_queue(queue), task_id)
            .await
            .map(|complete| complete.value)
    }

    pub async fn read_context(&self, queue: &str, task_id: Uuid) -> ReviewTaskContext {
        self.try_read_context(queue, task_id)
            .await
            .expect("read Casework review task context")
    }

    pub async fn claim(&self, queue: &str, task_id: Uuid, revision: i64, key: &str) -> ReviewTask {
        self.client
            .claim_review_task(self.staff_auth_for_queue(queue), task_id, revision, key)
            .await
            .expect("claim Casework review task")
            .value
    }

    /// Save the officer's private draft of a decision.
    #[allow(dead_code)]
    pub async fn save_draft(&self, queue: &str, task: &ReviewTask, key: &str, body: Value) {
        self.client
            .save_review_task_draft(
                self.staff_auth_for_queue(queue),
                task.task_id,
                task.revision,
                key,
                &ReviewTaskDraftInput { body },
            )
            .await
            .expect("save Casework review task draft");
    }

    pub async fn decide(
        &self,
        queue: &str,
        task_id: Uuid,
        revision: i64,
        key: &str,
        decision: DecisionKind,
    ) -> Result<(), CaseworkClientError> {
        self.client
            .decide_review_task(
                self.staff_auth_for_queue(queue),
                task_id,
                revision,
                key,
                &ReviewTaskDecisionRequest { decision },
            )
            .await
            .map(|_| ())
    }

    pub async fn task(&self, queue: &str, task_id: Uuid) -> ReviewTask {
        self.client
            .review_task(self.staff_auth_for_queue(queue), task_id)
            .await
            .expect("read Casework review task")
            .value
    }

    pub async fn review_request(&self, request_id: Uuid) -> ReviewRequestView {
        self.client
            .review_request(self.producer_auth(), request_id)
            .await
            .expect("read Casework review request as producer")
            .value
    }

    pub async fn check_reservation(&self, id: Uuid, body: &[u8]) {
        let accepted = self.review_request(id).await;
        let input = serde_json::from_slice(body).unwrap();
        let answer = self
            .client
            .create_or_recover_review_request(
                self.producer_auth(),
                "independent-reservation-check",
                &input,
                &accepted.submission_digest,
            )
            .await
            .expect("recover the same request under a different key");
        assert_eq!(answer.value.request_id, id);
    }

    pub async fn producer_accepted_for_request(
        &self,
        request_id: Uuid,
        task: &ReviewTask,
    ) -> ReviewRequestAccepted {
        let view = self.review_request(request_id).await;
        assert_eq!(view.request_id, request_id);
        assert_eq!(view.subject, task.subject);
        assert!(
            self.policies.values().any(|policy| *policy == view.policy),
            "unexpected review policy binding {:?}",
            view.policy
        );
        ReviewRequestAccepted {
            request_id: view.request_id,
            subject: view.subject,
            policy: view.policy,
            submission_digest: view.submission_digest,
        }
    }

    pub async fn cancel_request(
        &self,
        accepted: &ReviewRequestAccepted,
        reason: &str,
        key: &str,
    ) -> ReviewCancelResponse {
        self.client
            .cancel_review_request(
                self.producer_auth(),
                accepted,
                key,
                &ReviewCancelRequest {
                    subject: accepted.subject.clone(),
                    reason: reason.to_owned(),
                },
            )
            .await
            .expect("cancel Casework review request as producer")
            .value
    }

    pub async fn review_result(&self, accepted: &ReviewRequestAccepted) -> ReviewResultResponse {
        self.client
            .review_result_observation(self.producer_auth(), accepted)
            .await
            .outcome
            .expect("read Casework review result")
    }
}

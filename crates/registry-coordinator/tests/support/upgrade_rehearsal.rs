// SPDX-License-Identifier: Apache-2.0
//! Shared helpers and orchestration for real two-binary upgrade rehearsals
//! between v0.59.0 (interpreter ABI v3) and the current Coordinator binaries
//! (interpreter ABI v4).

use chrono::Utc;
use registry_messaging_core::{MessageLinks, MessageReceipt, MessageStatus};
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use registry_platform_testing::{TestActorKind, TestAuthorizationServer, TestClient};
use serde_json::{json, Value};
use std::{
    ffi::{OsStr, OsString},
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;
use wiremock::{
    matchers::{body_json, header, method, path, query_param},
    Mock, MockServer, ResponseTemplate,
};

use super::{
    assert_definition_refused_audit_for, assert_held_run_recovery_refused,
    assert_held_runs_operator_views, assert_held_runs_reported, audit_entries_for_action,
    await_service_exit, definition_refused_audit, next_service_port, private, probe_service_health,
    probe_service_readiness, spawn_service_with, start_run, stderr_lines, stop_service,
    ServiceProcess, TwoFlowFixture, DELAYED,
};

pub(crate) const V059_BIN_DIR_ENV: &str = "COORDINATOR_V059_BIN_DIR";
const V059_INTERPRETER_ABI_PREFIX: &str = "coordinator/pure-rhai-1.27.0/v3;";
const CURRENT_INTERPRETER_ABI_PREFIX: &str = "coordinator/pure-rhai-1.27.0/v4;";
const SYNTHETIC_EMAIL: &str = "synthetic@example.invalid";
const SYNTHETIC_TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const SUBMIT_MESSAGE_OP_ID: &str = "messaging.submit-message/v1";
const RETAIN_PREVIEW_UNSUPPORTED_ADVICE: &str =
    "This Coordinator does not support a retention preview. Nothing was erased. Upgrade the server, or pass --apply to erase.";

pub(crate) type RunProgressTuple = (String, Option<String>, String, String, i16, bool, bool);

pub(crate) fn progress_tuple(
    run_state: &str,
    failure_code: Option<&str>,
    step: &str,
    job_state: &str,
    attempt: i16,
    command_prepared: bool,
    uncertain: bool,
) -> RunProgressTuple {
    (
        run_state.to_owned(),
        failure_code.map(str::to_owned),
        step.to_owned(),
        job_state.to_owned(),
        attempt,
        command_prepared,
        uncertain,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PackageProjectGrammar {
    V059ProjectFlag,
    CurrentPositional,
}

pub(crate) struct CoordinatorBinaries {
    pub(crate) coordinator: PathBuf,
    pub(crate) coordinatorctl: PathBuf,
    pub(crate) package_project_grammar: PackageProjectGrammar,
}

impl CoordinatorBinaries {
    pub(crate) fn current() -> Self {
        Self {
            coordinator: PathBuf::from(env!("CARGO_BIN_EXE_coordinator")),
            coordinatorctl: PathBuf::from(env!("CARGO_BIN_EXE_coordinatorctl")),
            package_project_grammar: PackageProjectGrammar::CurrentPositional,
        }
    }

    /// Resolve a v0.59.0 binary directory whose `coordinatorctl package` takes `--project`.
    pub(crate) fn resolve_dir(
        raw: Option<&OsStr>,
        label: &str,
    ) -> std::result::Result<Self, String> {
        use std::os::unix::fs::PermissionsExt;
        let Some(raw) = raw.filter(|value| !value.is_empty()) else {
            return Err(format!(
                "{label} must be set to a directory containing coordinator and coordinatorctl executables"
            ));
        };
        let dir = Path::new(raw);
        if !dir.is_dir() {
            return Err(format!(
                "{label} must name an existing directory with coordinator and coordinatorctl executables"
            ));
        }
        let coordinator = dir.join("coordinator");
        let coordinatorctl = dir.join("coordinatorctl");
        for (name, path) in [
            ("coordinator", &coordinator),
            ("coordinatorctl", &coordinatorctl),
        ] {
            let metadata = fs::metadata(path)
                .map_err(|_| format!("{label} is missing the {name} executable"))?;
            if !metadata.is_file() || (metadata.permissions().mode() & 0o111) == 0 {
                return Err(format!("{label} must contain an executable {name} file"));
            }
        }
        Ok(Self {
            coordinator,
            coordinatorctl,
            package_project_grammar: PackageProjectGrammar::V059ProjectFlag,
        })
    }

    pub(crate) fn v059_from_env() -> Self {
        let value = std::env::var_os(V059_BIN_DIR_ENV);
        Self::resolve_dir(value.as_deref(), V059_BIN_DIR_ENV)
            .unwrap_or_else(|error| panic!("{error}"))
    }

    pub(crate) fn run_ctl(&self, args: &[&OsStr], success: bool, label: &str) -> Value {
        let output = std::process::Command::new(&self.coordinatorctl)
            .args(["--format", "json"])
            .args(args)
            .output()
            .unwrap_or_else(|_| panic!("{label}: failed to execute coordinatorctl"));
        assert_eq!(
            output.status.success(),
            success,
            "{label}: expected success={success}, exit={:?}, stdout_bytes={}, stderr_bytes={}",
            output.status.code(),
            output.stdout.len(),
            output.stderr.len()
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!(
                "{label}: coordinatorctl did not emit valid JSON (stdout_bytes={}, stderr_bytes={})",
                output.stdout.len(),
                output.stderr.len()
            )
        });
        assert_eq!(
            report["kind"], "CoordinatorCtlReport",
            "{label}: unexpected report kind"
        );
        assert_eq!(
            report["ok"], success,
            "{label}: unexpected report ok status"
        );
        assert!(
            report["diagnostics"].is_array(),
            "{label}: report diagnostics must be an array"
        );
        report
    }

    pub(crate) fn package_args<'a>(&self, project: &'a Path, output: &'a Path) -> Vec<&'a OsStr> {
        match self.package_project_grammar {
            PackageProjectGrammar::V059ProjectFlag => vec![
                OsStr::new("package"),
                OsStr::new("--project"),
                project.as_os_str(),
                OsStr::new("--output"),
                output.as_os_str(),
            ],
            PackageProjectGrammar::CurrentPositional => vec![
                OsStr::new("package"),
                project.as_os_str(),
                OsStr::new("--output"),
                output.as_os_str(),
            ],
        }
    }

    pub(crate) fn package(&self, project: &Path, output: &Path) -> Value {
        let args = self.package_args(project, output);
        let report = self.run_ctl(&args, true, "package");
        let digest = report["packageDigest"]
            .as_str()
            .expect("coordinatorctl package report carries packageDigest");
        json!({"root": output, "expectedDigest": digest})
    }

    pub(crate) fn cli(&self, runtime_path: &Path, command: &str, success: bool) -> Value {
        self.run_ctl(
            &[
                OsStr::new("--runtime-config"),
                runtime_path.as_os_str(),
                OsStr::new(command),
            ],
            success,
            command,
        )
    }
}

pub(crate) struct RunningService {
    child: ServiceProcess,
    lines: tokio::sync::mpsc::UnboundedReceiver<String>,
    stderr_line_count: usize,
}

impl RunningService {
    pub(crate) async fn start(
        bins: &CoordinatorBinaries,
        runtime_path: &Path,
        http: &reqwest::Client,
        origin: &str,
        recovery_only: bool,
    ) -> Self {
        let mut child = spawn_service_with(&bins.coordinator, runtime_path, recovery_only);
        let mut lines = stderr_lines(&mut child);
        let mut stderr_line_count = 0usize;
        let started = tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(line) = lines.recv().await {
                stderr_line_count += 1;
                if line.contains("serving Registry Coordinator") {
                    return true;
                }
            }
            false
        })
        .await;
        if started != Ok(true) {
            let exit = child.try_wait().unwrap();
            panic!(
                "service did not report startup (recovery_only={recovery_only}, started={started:?}, exit={exit:?}, stderr_lines={stderr_line_count})"
            );
        }
        let probe = if recovery_only {
            probe_service_health(http, origin, Duration::from_secs(10)).await
        } else {
            probe_service_readiness(http, origin, Duration::from_secs(10)).await
        };
        probe.unwrap_or_else(|diagnostic| {
            panic!(
                "service was not ready (recovery_only={recovery_only}, stderr_lines={stderr_line_count}): {diagnostic}"
            )
        });
        if let Some(status) = child.try_wait().unwrap() {
            while lines.recv().await.is_some() {
                stderr_line_count += 1;
            }
            panic!(
                "service exited after readiness (recovery_only={recovery_only}, status={status}, stderr_lines={stderr_line_count})"
            );
        }
        Self {
            child,
            lines,
            stderr_line_count,
        }
    }

    pub(crate) async fn assert_refuses_start(
        bins: &CoordinatorBinaries,
        runtime_path: &Path,
        recovery_only: bool,
    ) {
        let mut child = spawn_service_with(&bins.coordinator, runtime_path, recovery_only);
        let mut lines = stderr_lines(&mut child);
        let drain = tokio::spawn(async move {
            let mut count = 0usize;
            while lines.recv().await.is_some() {
                count += 1;
            }
            count
        });
        let status = await_service_exit(&mut child).await;
        let stderr_lines = drain.await.unwrap();
        assert!(
            !status.success(),
            "expected coordinator startup refusal (recovery_only={recovery_only}, status={status}, stderr_lines={stderr_lines})"
        );
    }

    pub(crate) async fn stop(mut self) -> usize {
        stop_service(&mut self.child).await;
        while self.lines.recv().await.is_some() {
            self.stderr_line_count += 1;
        }
        self.stderr_line_count
    }
}

pub(crate) fn expected_submit_message_body(application_id: &str) -> Value {
    json!({
        "senderProfile": "transactional",
        "to": { "email": SYNTHETIC_EMAIL },
        "template": { "id": "application-follow-up", "version": "1" },
        "locale": "en",
        "data": { "applicationReference": application_id }
    })
}

pub(crate) fn synthetic_message_receipt(message_id: &str) -> Value {
    serde_json::to_value(MessageReceipt {
        id: message_id.to_owned(),
        status: MessageStatus::Queued,
        links: MessageLinks::for_message(message_id),
    })
    .expect("MessageReceipt serializes to JSON")
}

/// Synthetic outbound OIDC issuer plus local BReg and Messaging mock servers
/// shared across v0.59.0 and current Coordinator phases so the connection
/// binding digest remains stable across re-activations.
pub(crate) struct OutboundMocks {
    issuer: TestAuthorizationServer,
    pub(crate) breg: MockServer,
    pub(crate) messaging: MockServer,
}

impl OutboundMocks {
    pub(crate) async fn start() -> Self {
        let (_, public_jwk) = registry_platform_testing::fixtures::ed25519_pair();
        let issuer = TestAuthorizationServer::builder()
            .with_signing_key(generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap())
            .client(
                TestClient::new("coordinator-agent")
                    .with_public_jwk(public_jwk.clone())
                    .with_resource("urn:example:applications")
                    .with_actor_kind(TestActorKind::Service)
                    .with_service_subject("coordinator-reader"),
            )
            .client(
                TestClient::new("coordinator-notices")
                    .with_public_jwk(public_jwk)
                    .with_resource("urn:example:messaging")
                    .with_actor_kind(TestActorKind::Service)
                    .with_service_subject("coordinator-sender"),
            )
            .start()
            .await;
        let breg = MockServer::start().await;
        let messaging = MockServer::start().await;
        Self {
            issuer,
            breg,
            messaging,
        }
    }

    pub(crate) fn configure(&self, doc: &mut Value) {
        for (connection, base_url) in [
            ("applications", self.breg.uri()),
            ("notices", self.messaging.uri()),
        ] {
            doc["connections"][connection]["baseUrl"] = json!(base_url);
            doc["connections"][connection]["authorization"]["tokenEndpoint"] =
                json!(self.issuer.token_endpoint());
            doc["connections"][connection]["authorization"]["clientAssertionAudience"] =
                json!(self.issuer.issuer());
        }
    }

    pub(crate) async fn mount_breg_application(&self, application_id: &str, notice_allowed: bool) {
        Mock::given(method("GET"))
            .and(path(format!("/v1/records/applications/{application_id}")))
            .and(query_param("accessProfile", "workflow-actions"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("traceparent", SYNTHETIC_TRACEPARENT)
                    .insert_header("etag", "\"breg-record-000000000001\"")
                    .insert_header(
                        "link",
                        "<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </v1/schemas/application>; rel=\"describedby\"",
                    )
                    .set_body_json(json!({
                        "data": {
                            "recordId": application_id,
                            "revisionId": "1",
                            "domainData": {
                                "noticeAllowed": notice_allowed,
                                "email": SYNTHETIC_EMAIL
                            }
                        },
                        "meta": {
                            "registryId": "applications-registry",
                            "datasetId": "applications",
                            "recordTypeId": "application"
                        }
                    })),
            )
            .expect(1)
            .mount(&self.breg)
            .await;
    }

    pub(crate) async fn mount_messaging_uncertain_submit(&self, application_id: &str) {
        Mock::given(method("POST"))
            .and(path("/v1/messages"))
            .and(body_json(expected_submit_message_body(application_id)))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&self.messaging)
            .await;
    }

    pub(crate) async fn capture_single_uncertain_submit(&self, application_id: &str) -> String {
        self.messaging.verify().await;
        let requests = self
            .messaging
            .received_requests()
            .await
            .expect("wiremock records messaging requests");
        assert_eq!(
            requests.len(),
            1,
            "expected exactly one uncertain submit attempt and zero redeliveries"
        );
        let request = &requests[0];
        assert_eq!(request.method.as_str(), "POST");
        assert_eq!(request.url.path(), "/v1/messages");
        let body: Value =
            serde_json::from_slice(&request.body).expect("submit request body must be valid JSON");
        assert_eq!(
            body,
            expected_submit_message_body(application_id),
            "submit request body must match the authored notice request"
        );
        let key = request
            .headers
            .get("idempotency-key")
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
            .expect("submit request carries a non-empty idempotency-key header")
            .to_owned();
        key
    }

    pub(crate) async fn mount_messaging_confirmed_receipt(
        &self,
        idempotency_key: &str,
        application_id: &str,
        receipt_message_id: &str,
    ) {
        Mock::given(method("POST"))
            .and(path("/v1/messages/receipt"))
            .and(header("idempotency-key", idempotency_key))
            .and(body_json(expected_submit_message_body(application_id)))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("traceparent", SYNTHETIC_TRACEPARENT)
                    .set_body_json(synthetic_message_receipt(receipt_message_id)),
            )
            .expect(1)
            .mount(&self.messaging)
            .await;
    }

    pub(crate) async fn assert_messaging_request_counts(
        &self,
        expected_submits: usize,
        expected_receipts: usize,
        context: &str,
    ) {
        let requests = self
            .messaging
            .received_requests()
            .await
            .expect("wiremock records messaging requests");
        let submits = requests
            .iter()
            .filter(|request| {
                request.method.as_str() == "POST" && request.url.path() == "/v1/messages"
            })
            .count();
        let receipts = requests
            .iter()
            .filter(|request| {
                request.method.as_str() == "POST" && request.url.path() == "/v1/messages/receipt"
            })
            .count();
        assert_eq!(
            (requests.len(), submits, receipts),
            (
                expected_submits + expected_receipts,
                expected_submits,
                expected_receipts
            ),
            "{context}: unexpected messaging request counts"
        );
    }

    pub(crate) async fn stop(self) {
        self.issuer.stop().await;
    }
}

struct TrackedRun {
    id: Uuid,
    revision: String,
    snapshot: Value,
    progress: RunProgressTuple,
}

impl TrackedRun {
    async fn capture(f: &TwoFlowFixture, id: Uuid, revision: String) -> Self {
        let snapshot = f.sealed_snapshot(id).await;
        let progress = f.run_progress(id).await;
        Self {
            id,
            revision,
            snapshot,
            progress,
        }
    }

    async fn assert_unchanged(&self, f: &TwoFlowFixture, context: &str) {
        assert_eq!(
            f.run_progress(self.id).await,
            self.progress,
            "{context}: run progress changed unexpectedly"
        );
        assert_eq!(
            f.sealed_snapshot(self.id).await,
            self.snapshot,
            "{context}: sealed snapshot changed unexpectedly"
        );
    }

    async fn assert_progress_and_snapshot(
        &mut self,
        f: &TwoFlowFixture,
        expected: RunProgressTuple,
        context: &str,
    ) {
        assert_eq!(
            f.run_progress(self.id).await,
            expected,
            "{context}: unexpected run progress"
        );
        assert_eq!(
            f.sealed_snapshot(self.id).await,
            self.snapshot,
            "{context}: original sealed snapshot must remain intact"
        );
        self.progress = expected;
    }
}

async fn assert_runs_unchanged(f: &TwoFlowFixture, runs: &[&TrackedRun], context: &str) {
    for run in runs {
        run.assert_unchanged(f, context).await;
    }
}

fn package_interpreter_abi(package_root: &Path) -> String {
    let bytes = fs::read(package_root.join("definition.json")).unwrap();
    let definition: Value = serde_json::from_slice(&bytes).unwrap();
    definition["interpreterAbi"]
        .as_str()
        .expect("package definition.json records interpreterAbi")
        .to_owned()
}

fn assert_package_abi_refused(report: &Value, workflow: &str, package_digest: &str) {
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(
        diagnostics.len(),
        1,
        "expected exactly one definition.abi diagnostic"
    );
    assert_eq!(diagnostics[0]["code"], "coordinator.definition.abi");
    assert_eq!(
        diagnostics[0]["path"],
        format!("/deployment/workflows/{workflow}/package")
    );
    assert_eq!(
        diagnostics[0]["message"],
        format!(
            "this Coordinator version does not restore pinned package {package_digest} of workflow {workflow} (definition.abi)"
        )
    );
    let suggested = diagnostics[0]["suggestedAction"].as_str().unwrap();
    assert!(
        suggested.contains("The service does not start on this package")
            && suggested.contains("coordinatorctl check")
            && suggested
                .contains("https://docs.registrystack.org/operate/coordinator/#apply-and-start"),
        "definition.abi refusal must keep operator package advice"
    );
}

fn assert_workflow_replaced_plan(report: &Value, workflow: &str) {
    assert_eq!(report["workflows"][0]["workflow"], workflow);
    assert_eq!(report["workflows"][0]["change"], "replace");
    assert_eq!(report["appliesUnattended"], false);
    let reasons: Vec<&str> = report["unattendedReasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|reason| reason["code"].as_str().unwrap())
        .collect();
    assert_eq!(
        reasons,
        vec!["coordinator.unattended.workflow-replaced"],
        "replacement plan reports workflow-replaced without observing held runs"
    );
}

fn assert_unchanged_runs_held_plan(report: &Value, workflow: &str, expected_count: usize) {
    assert_eq!(report["workflows"][0]["workflow"], workflow);
    assert_eq!(report["workflows"][0]["change"], "unchanged");
    assert_eq!(report["appliesUnattended"], false);
    let reasons = report["unattendedReasons"].as_array().unwrap();
    assert_eq!(reasons.len(), 1);
    assert_eq!(reasons[0]["code"], "coordinator.unattended.runs-held");
    let expected = format!("held or to be held while it serves: {expected_count};");
    assert!(
        reasons[0]["message"].as_str().unwrap().contains(&expected),
        "unchanged plan runs-held count must match {expected_count}"
    );
}

pub(crate) async fn get_run_status(
    http: &reqwest::Client,
    origin: &str,
    operator: &str,
    run: Uuid,
) -> Value {
    let response = http
        .get(format!("{origin}/v1/runs/{run}"))
        .bearer_auth(operator)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "run status request must succeed");
    response.json().await.unwrap()
}

async fn get_run_inspection(
    http: &reqwest::Client,
    origin: &str,
    operator: &str,
    run: Uuid,
) -> Value {
    let response = http
        .get(format!("{origin}/v1/runs/{run}/inspect"))
        .bearer_auth(operator)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        200,
        "run inspection request must succeed"
    );
    response.json().await.unwrap()
}

async fn get_doctor(http: &reqwest::Client, origin: &str, operator: &str) -> Value {
    let response = http
        .get(format!("{origin}/v1/doctor"))
        .bearer_auth(operator)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "doctor request must succeed");
    response.json().await.unwrap()
}

/// Prove an authorized `POST /v1/retention` with valid `before` and `limit`
/// plus `dryRun: true` is refused `400 request.invalid` by the v0.59.0 parser
/// before reaching `retain_terminal`, confirmed by exact problem code, absence
/// of any retention audit entry, and a matching valid control absent `dryRun`
/// on a safe empty state. Returns a value-free error on any contract mismatch.
pub(crate) async fn verify_v059_retention_dry_run_refusal(
    http: &reqwest::Client,
    origin: &str,
    operator: &str,
    before: chrono::DateTime<Utc>,
    limit: u32,
    audit_path: &Path,
) -> std::result::Result<(), String> {
    let check = |ok: bool, msg: &str| ok.then_some(()).ok_or_else(|| msg.to_owned());
    let prior = audit_entries_for_action(audit_path, "retention", true)?.len();
    let cutoff = before.to_rfc3339();
    let url = format!("{origin}/v1/retention");

    let dry_run = http
        .post(&url)
        .bearer_auth(operator)
        .json(&json!({"before": cutoff, "limit": limit, "dryRun": true}))
        .send()
        .await
        .map_err(|_| "dryRun retention probe failed".to_owned())?;
    if dry_run.status() != 400 {
        return Err(format!(
            "dryRun refusal expected HTTP 400, got {}",
            dry_run.status().as_u16()
        ));
    }
    let problem_media = dry_run
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/problem+json"));
    check(
        problem_media,
        "dryRun refusal expected application/problem+json",
    )?;
    let body: Value = dry_run
        .json()
        .await
        .map_err(|_| "dryRun refusal body was not valid JSON".to_owned())?;
    check(
        body["code"].as_str() == Some("request.invalid"),
        "dryRun refusal expected code request.invalid",
    )?;
    check(
        body["status"].as_u64() == Some(400) && body.get("erased").is_none(),
        "dryRun refusal expected problem status 400 without erased",
    )?;
    let after_dry_run = audit_entries_for_action(audit_path, "retention", true)?.len();
    if after_dry_run != prior {
        return Err(format!(
            "dryRun refusal wrote retention audit (before={prior}, after={after_dry_run})"
        ));
    }

    let control = http
        .post(&url)
        .bearer_auth(operator)
        .json(&json!({"before": cutoff, "limit": limit}))
        .send()
        .await
        .map_err(|_| "retention control request failed".to_owned())?;
    if control.status() != 200 {
        return Err(format!(
            "retention control expected HTTP 200, got {}",
            control.status().as_u16()
        ));
    }
    let control_body: Value = control
        .json()
        .await
        .map_err(|_| "retention control body was not valid JSON".to_owned())?;
    check(
        control_body.as_object().map(serde_json::Map::len) == Some(1)
            && control_body["erased"].as_u64() == Some(0),
        "retention control on empty state expected exact {\"erased\":0}",
    )?;

    let after_control = audit_entries_for_action(audit_path, "retention", false)?;
    if after_control.len() != prior + 2 {
        return Err(format!(
            "retention control expected {} retention audit entries, got {}",
            prior + 2,
            after_control.len()
        ));
    }
    let pair = &after_control[prior..];
    let corr = pair[0]["correlation"].as_str();
    check(
        pair[0]["phase"].as_str() == Some("request")
            && pair[1]["phase"].as_str() == Some("response")
            && corr.is_some_and(|v| !v.is_empty())
            && corr == pair[1]["correlation"].as_str()
            && pair[1]["record"]["outcome"].as_str() == Some("accepted"),
        "retention control audit pair did not record accepted request/response with shared correlation",
    )
}

#[derive(Clone, Copy)]
pub(crate) struct RetainCliTarget<'a> {
    pub(crate) origin: &'a str,
    pub(crate) token_file: &'a Path,
    pub(crate) before: chrono::DateTime<Utc>,
    pub(crate) limit: u32,
    pub(crate) audit_path: &'a Path,
}

impl RetainCliTarget<'_> {
    pub(crate) fn cli_args(&self, apply: bool) -> Vec<OsString> {
        let (before, limit) = (self.before.to_rfc3339(), self.limit.to_string());
        let mut args: Vec<OsString> = [
            "--format", "json", "retain", "--before", &before, "--limit", &limit,
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        if apply {
            args.push(OsString::from("--apply"));
        }
        args.extend([
            "--url".into(),
            self.origin.into(),
            "--token-file".into(),
            self.token_file.as_os_str().to_os_string(),
        ]);
        args
    }
}

#[derive(Clone, Copy)]
pub(crate) enum RetainExpectation {
    OlderServerRefusal,
    V059ErasedZero,
    PreviewZero,
    AppliedZero,
}

impl RetainExpectation {
    pub(crate) fn apply(self) -> bool {
        matches!(self, Self::AppliedZero)
    }

    fn step_spec(self) -> (i32, Option<&'static str>, &'static str) {
        match self {
            Self::OlderServerRefusal => (1, None, "current CLI preview"),
            Self::V059ErasedZero => (0, Some("retention"), "v0.59.0 CLI retain"),
            Self::PreviewZero => (0, Some("retention-preview"), "current CLI preview"),
            Self::AppliedZero => (0, Some("retention"), "current CLI --apply"),
        }
    }
}

pub(crate) struct RetainCliOutput {
    pub(crate) exit_code: Option<i32>,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

#[derive(Clone, Copy)]
pub(crate) struct RetentionAuditCounts {
    retention: usize,
    preview: usize,
}

impl RetentionAuditCounts {
    pub(crate) fn read(audit_path: &Path) -> std::result::Result<Self, String> {
        Ok(Self {
            retention: audit_entries_for_action(audit_path, "retention", true)?.len(),
            preview: audit_entries_for_action(audit_path, "retention-preview", true)?.len(),
        })
    }

    fn verify_step(
        &mut self,
        audit_path: &Path,
        action: Option<&str>,
        label: &str,
    ) -> std::result::Result<(), String> {
        let check_unchanged = |name, expected, unexpected: bool| {
            let actual = audit_entries_for_action(audit_path, name, true)?.len();
            if actual != expected {
                let kind = if unexpected { "unexpected " } else { "" };
                return Err(format!(
                    "{label}: wrote {kind}{name} audit (before={expected}, after={actual})"
                ));
            }
            Ok(())
        };
        let Some(action) = action else {
            check_unchanged("retention", self.retention, false)?;
            return check_unchanged("retention-preview", self.preview, false);
        };
        let (prior, other_action, other_prior) = if action == "retention" {
            (&mut self.retention, "retention-preview", self.preview)
        } else {
            (&mut self.preview, "retention", self.retention)
        };
        let entries = audit_entries_for_action(audit_path, action, false)?;
        if entries.len() != *prior + 2 {
            return Err(format!(
                "{label}: expected {} {action} audit entries, got {}",
                *prior + 2,
                entries.len()
            ));
        }
        let pair = &entries[*prior..];
        let corr = pair[0]["correlation"].as_str();
        if pair[0]["phase"].as_str() != Some("request")
            || pair[1]["phase"].as_str() != Some("response")
            || corr.is_none_or(str::is_empty)
            || corr != pair[1]["correlation"].as_str()
            || pair[1]["record"]["outcome"].as_str() != Some("accepted")
        {
            return Err(format!(
                "{label}: {action} audit pair did not record accepted request/response with shared correlation"
            ));
        }
        check_unchanged(other_action, other_prior, true)?;
        *prior += 2;
        Ok(())
    }
}

pub(crate) fn verify_retain_step_result(
    output: &RetainCliOutput,
    audit_path: &Path,
    counts: &mut RetentionAuditCounts,
    expectation: RetainExpectation,
    label: &str,
) -> std::result::Result<(), String> {
    let check = |ok: bool, msg: &str| ok.then_some(()).ok_or_else(|| format!("{label}: {msg}"));
    let (expected_exit, audit_action, _) = expectation.step_spec();
    if output.exit_code != Some(expected_exit) {
        return Err(format!(
            "{label}: expected exit {expected_exit}, got {:?} (stdout_bytes={}, stderr_bytes={})",
            output.exit_code,
            output.stdout.len(),
            output.stderr.len()
        ));
    }
    if !output.stderr.is_empty() {
        return Err(format!(
            "{label}: expected empty stderr in json mode (stderr_bytes={})",
            output.stderr.len()
        ));
    }
    let report: Value = serde_json::from_slice(&output.stdout).map_err(|_| {
        format!(
            "{label}: coordinatorctl did not emit valid JSON (stdout_bytes={}, stderr_bytes={})",
            output.stdout.len(),
            output.stderr.len()
        )
    })?;
    let diagnostics = report["diagnostics"]
        .as_array()
        .ok_or_else(|| format!("{label}: unexpected CoordinatorCtlReport envelope"))?;
    check(
        report["kind"].as_str() == Some("CoordinatorCtlReport")
            && report["command"].as_str() == Some("retain")
            && report["ok"].as_bool() == Some(expected_exit == 0),
        "unexpected CoordinatorCtlReport envelope",
    )?;
    let fields = [
        report.get("applied"),
        report.get("dryRun"),
        report.get("eligible"),
        report.get("erased"),
    ];
    let (f, t, z) = (Value::Bool(false), Value::Bool(true), Value::from(0u64));
    let completed = match expectation {
        RetainExpectation::OlderServerRefusal => {
            check(
                report["status"].as_str() == Some("domain-refusal")
                    && fields == [None, None, None, None],
                "expected domain-refusal without retention outcome fields",
            )?;
            check(
                diagnostics.len() == 1
                    && diagnostics[0]["code"].as_str()
                        == Some("coordinator.command.service-refused")
                    && diagnostics[0]["message"]
                        .as_str()
                        .is_some_and(|message| message.contains("request.invalid")),
                "expected request.invalid diagnostic",
            )?;
            check(
                diagnostics[0]["suggestedAction"].as_str()
                    == Some(RETAIN_PREVIEW_UNSUPPORTED_ADVICE),
                "expected verbatim older-server retention preview advice",
            )?;
            None
        }
        RetainExpectation::V059ErasedZero => Some((
            "completed",
            [None, None, None, Some(&z)],
            "expected old erase report with erased=0",
        )),
        RetainExpectation::PreviewZero => Some((
            "complete",
            [Some(&f), Some(&t), Some(&z), None],
            "expected applied=false, dryRun=true, eligible=0",
        )),
        RetainExpectation::AppliedZero => Some((
            "complete",
            [Some(&t), None, None, Some(&z)],
            "expected applied=true and erased=0",
        )),
    };
    if let Some((status, want, msg)) = completed {
        check(
            report["status"].as_str() == Some(status) && diagnostics.is_empty() && fields == want,
            msg,
        )?;
    }
    counts.verify_step(audit_path, audit_action, label)
}

pub(crate) async fn verify_retain_cli_steps(
    steps: &[(&CoordinatorBinaries, RetainExpectation)],
    target: RetainCliTarget<'_>,
    server_label: &str,
    counts: &mut RetentionAuditCounts,
) -> std::result::Result<(), String> {
    for &(bins, expectation) in steps {
        let label = format!("{} against {server_label}", expectation.step_spec().2);
        let bin = bins.coordinatorctl.clone();
        let args = target.cli_args(expectation.apply());
        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new(bin).args(args).output()
        })
        .await
        .map_err(|_| format!("{label}: coordinatorctl worker task failed"))?
        .map_err(|_| format!("{label}: failed to execute coordinatorctl"))?;
        let captured = RetainCliOutput {
            exit_code: output.status.code(),
            stdout: output.stdout,
            stderr: output.stderr,
        };
        verify_retain_step_result(&captured, target.audit_path, counts, expectation, &label)?;
    }
    Ok(())
}

/// Verify current `coordinatorctl retain` against a v0.59.0 server on an empty
/// state: default preview refuses with exit 1, the verbatim older-server advice,
/// and no erase audit; explicit `--apply` succeeds with `erased: 0`,
/// `applied: true`, and one accepted `retention` audit pair.
pub(crate) async fn verify_v059_server_cli_retention_compatibility(
    current: &CoordinatorBinaries,
    target: RetainCliTarget<'_>,
) -> std::result::Result<(), String> {
    let mut counts = RetentionAuditCounts::read(target.audit_path)?;
    verify_retain_cli_steps(
        &[
            (current, RetainExpectation::OlderServerRefusal),
            (current, RetainExpectation::AppliedZero),
        ],
        target,
        "v0.59.0 server",
        &mut counts,
    )
    .await
}

/// Verify real CLI retention compatibility against the current server before
/// any terminal run exists (zero eligible runs): v0.59.0 CLI retains old erase
/// semantics under `retention`, current CLI default previews under
/// `retention-preview`, and current CLI `--apply` erases under `retention`.
pub(crate) async fn verify_current_server_cli_retention_compatibility(
    v059: &CoordinatorBinaries,
    current: &CoordinatorBinaries,
    target: RetainCliTarget<'_>,
) -> std::result::Result<(), String> {
    let mut counts = RetentionAuditCounts::read(target.audit_path)?;
    verify_retain_cli_steps(
        &[
            (v059, RetainExpectation::V059ErasedZero),
            (current, RetainExpectation::PreviewZero),
            (current, RetainExpectation::AppliedZero),
        ],
        target,
        "current server",
        &mut counts,
    )
    .await
}

async fn assert_run_retention_state(f: &TwoFlowFixture, allow_terminal: bool, context: &str) {
    let row = f
        .admin
        .query_one(
            &format!(
                "SELECT count(*) FILTER (WHERE completed_at IS NOT NULL), \
                        count(*) FILTER (WHERE payload_erased_at IS NOT NULL) \
                 FROM {}.runs",
                f.namespace
            ),
            &[],
        )
        .await
        .unwrap();
    let (terminal, erased): (i64, i64) = (row.get(0), row.get(1));
    assert_eq!(erased, 0, "{context}: expected zero erased run payloads");
    if !allow_terminal {
        assert_eq!(terminal, 0, "{context}: expected zero terminal runs");
    }
}

pub(crate) fn assert_retention_audit_totals(
    audit_path: &Path,
    expected_retention: usize,
    expected_preview: usize,
    context: &str,
) {
    let count = |action, allow_absent| {
        audit_entries_for_action(audit_path, action, allow_absent)
            .unwrap_or_else(|error| panic!("{error}"))
            .len()
    };
    assert_eq!(
        count("retention", expected_retention == 0),
        expected_retention,
        "{context}: unexpected retention audit entry count"
    );
    assert_eq!(
        count("retention-preview", expected_preview == 0),
        expected_preview,
        "{context}: unexpected retention-preview audit entry count"
    );
}

async fn assert_runs_empty(f: &TwoFlowFixture, context: &str) {
    let count: i64 = f
        .admin
        .query_one(&format!("SELECT count(*) FROM {}.runs", f.namespace), &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0, "{context}: expected empty runs table");
}

async fn post_run_action(
    http: &reqwest::Client,
    origin: &str,
    operator: &str,
    run: Uuid,
    action: &str,
    reason_code: &str,
    operator_reference: &str,
) -> Value {
    let response = http
        .post(format!("{origin}/v1/runs/{run}/{action}"))
        .bearer_auth(operator)
        .json(&json!({
            "reasonCode": reason_code,
            "operatorReference": operator_reference,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "run {action} request must succeed");
    response.json().await.unwrap()
}

async fn admit_delayed_run(
    http: &reqwest::Client,
    origin: &str,
    producer: &str,
    idempotency_key: &str,
    application_id: &str,
    send_after_offset: chrono::Duration,
) -> (Uuid, String) {
    let (status, body) = start_run(
        http,
        origin,
        producer,
        idempotency_key,
        DELAYED,
        json!({
            "applicationId": application_id,
            "sendAfter": (Utc::now() + send_after_offset).to_rfc3339(),
        }),
    )
    .await;
    assert_eq!(status, 200, "admitting {idempotency_key} must succeed");
    let run = Uuid::parse_str(body["runId"].as_str().unwrap()).unwrap();
    let revision = body["workflowRevision"].as_str().unwrap().to_owned();
    (run, revision)
}

pub(crate) async fn await_run_state(
    http: &reqwest::Client,
    origin: &str,
    operator: &str,
    run: Uuid,
    target_state: &str,
) -> Value {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let status = get_run_status(http, origin, operator, run).await;
            match status["state"].as_str() {
                Some(state) if state == target_state => return status,
                Some(
                    unexpected @ ("finished"
                    | "failed"
                    | "attention"
                    | "expired"
                    | "cancelled"
                    | "cancelled-after-effect"),
                ) => {
                    panic!(
                        "run entered unexpected state={unexpected} while waiting for target={target_state}, failureCode={:?}",
                        status["failureCode"].as_str()
                    );
                }
                _ => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("run did not reach state={target_state} within 20 seconds"))
}

#[allow(clippy::too_many_arguments)]
fn assert_run_status(
    status: &Value,
    run_id: Uuid,
    revision: &str,
    state: &str,
    failure_code: Option<&str>,
    step: &str,
    cancel_requested: bool,
    uncertain: bool,
) {
    assert_eq!(status["runId"], run_id.to_string());
    assert_eq!(status["workflow"], DELAYED);
    assert_eq!(status["workflowRevision"], revision);
    assert_eq!(status["state"], state);
    assert_eq!(status["failureCode"].as_str(), failure_code);
    assert_eq!(status["step"], step);
    assert_eq!(status["cancelRequested"], cancel_requested);
    assert_eq!(status["uncertain"], uncertain);
}

#[allow(clippy::too_many_arguments)]
fn assert_notify_step_and_effect(
    inspection: &Value,
    expected_effect_state: Option<&str>,
    expected_step_state: &str,
    expected_step_uncertain: bool,
    expected_step_failure_code: Option<&str>,
    expected_retry_allowed: bool,
    expected_retry_reason: Option<&str>,
) {
    let effects = inspection["effects"].as_array().expect("effects array");
    match expected_effect_state {
        None => assert!(
            effects.is_empty(),
            "expected empty effects when definition is unavailable"
        ),
        Some(effect_state) => {
            assert_eq!(effects.len(), 1, "expected exactly one notify effect entry");
            assert_eq!(effects[0]["step"], "notify");
            assert_eq!(effects[0]["state"], effect_state);
            assert_eq!(effects[0]["operation"]["id"], SUBMIT_MESSAGE_OP_ID);
            assert_eq!(effects[0]["operation"]["readReceipt"], true);
            assert_eq!(
                effects[0]["operation"]["recovery"],
                "same-command-and-receipt"
            );
        }
    }

    let steps = inspection["steps"].as_array().expect("steps array");
    assert!(
        !steps.iter().any(|step| step["step"] == "accepted"),
        "accepted step must not be enqueued for cancelled or unresolved notify"
    );
    let notify = steps
        .iter()
        .find(|step| step["step"] == "notify")
        .expect("notify step must be present in inspection");
    assert_eq!(notify["state"], expected_step_state);
    assert_eq!(notify["attempt"], 1);
    assert_eq!(notify["commandPrepared"], true);
    assert_eq!(notify["uncertain"], expected_step_uncertain);
    assert_eq!(notify["failureCode"].as_str(), expected_step_failure_code);

    assert_eq!(
        inspection["recovery"]["retryAllowed"],
        expected_retry_allowed
    );
    assert_eq!(
        inspection["recovery"]["reason"].as_str(),
        expected_retry_reason
    );
}

struct RehearsalState<'a> {
    f: &'a TwoFlowFixture,
    v059: &'a CoordinatorBinaries,
    current: &'a CoordinatorBinaries,
    http: &'a reqwest::Client,
    origin: &'a str,
    producer: &'a str,
    operator: &'a str,
    v3_runtime_path: &'a Path,
    v4_runtime_path: &'a Path,
    audit_path: &'a Path,
    v4_package_digest: &'a str,
    expected_hold_audit_entries: usize,
    v3_waiting: TrackedRun,
    v3_uncertain: TrackedRun,
    v4_finished: TrackedRun,
    v4_waiting: TrackedRun,
}

impl RehearsalState<'_> {
    async fn assert_all_runs_unchanged(&self, context: &str) {
        assert_runs_unchanged(
            self.f,
            &[
                &self.v3_waiting,
                &self.v3_uncertain,
                &self.v4_finished,
                &self.v4_waiting,
            ],
            context,
        )
        .await;
    }

    async fn assert_v059_tools_while_v4_active(&self) {
        // Real v0.59.0 CLI tools refuse the active v4 package before touching
        // PostgreSQL with the exact definition.abi diagnostic.
        for command in ["plan", "deployment-status", "apply"] {
            let refused = self.v059.cli(self.v4_runtime_path, command, false);
            assert_package_abi_refused(&refused, DELAYED, self.v4_package_digest);
        }
        RunningService::assert_refuses_start(self.v059, self.v4_runtime_path, false).await;

        // With v4 active, v0.59.0 deployment-status and coordinator startup
        // refuse the previous v3 runtime as inactive, while v0.59.0 plan
        // reports workflow-replaced without observing held runs.
        let v3_status = self
            .v059
            .cli(self.v3_runtime_path, "deployment-status", false);
        let diagnostics = v3_status["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0]["code"], "coordinator.deployment.refused");
        assert_eq!(
            diagnostics[0]["message"],
            "the deployment contract was refused"
        );
        assert!(
            diagnostics[0]["suggestedAction"]
                .as_str()
                .unwrap()
                .contains("coordinatorctl plan/apply"),
            "inactive v3 deployment-status refusal must point to plan/apply"
        );

        let v3_plan = self.v059.cli(self.v3_runtime_path, "plan", true);
        assert_workflow_replaced_plan(&v3_plan, DELAYED);

        RunningService::assert_refuses_start(self.v059, self.v3_runtime_path, false).await;
        RunningService::assert_refuses_start(self.v059, self.v3_runtime_path, true).await;

        assert_eq!(self.f.activations().await, 2);
        self.assert_all_runs_unchanged("v0.59.0 checks while v4 active")
            .await;
        assert_eq!(
            definition_refused_audit(self.audit_path).len(),
            self.expected_hold_audit_entries
        );
    }

    async fn exercise_v059_reactivation_and_recovery_only(
        &mut self,
        mocks: &OutboundMocks,
        v3_uncertain_application_id: &str,
        submit_idempotency_key: &str,
    ) {
        // Re-activating v3 succeeds as a replacement activation and leaves both
        // held v3 runs held while keeping both v4 runs untouched.
        let reactivated = self.v059.cli(self.v3_runtime_path, "apply", true);
        assert_eq!(reactivated["workflows"][0]["workflow"], DELAYED);
        assert_eq!(reactivated["workflows"][0]["change"], "replace");
        assert_eq!(self.f.activations().await, 3);
        self.assert_all_runs_unchanged("v3 reactivation keeps v3 held and v4 untouched")
            .await;

        // Under v0.59.0 with v3 active, deployment-status and unchanged plan
        // report only the waiting v4 run under definition.abi (neither v3 run)
        // without holding or mutating any run.
        let v059_status = self
            .v059
            .cli(self.v3_runtime_path, "deployment-status", true);
        assert_eq!(v059_status["status"], "checked");
        assert_held_runs_reported(
            v059_status["heldRuns"].as_array().expect("heldRuns"),
            &[(
                self.v4_waiting.id,
                &self.v4_waiting.revision,
                "definition.abi",
            )],
        );
        let v059_unchanged_plan = self.v059.cli(self.v3_runtime_path, "plan", true);
        assert_unchanged_runs_held_plan(&v059_unchanged_plan, DELAYED, 1);
        self.assert_all_runs_unchanged("v0.59.0 deployment-status and plan after reactivation")
            .await;

        // Start v0.59.0 in recovery-only mode (never normal worker, never
        // /v1/doctor): readiness stays 503, admissions are refused with
        // 409 admission.recovery-only, check_serving does not hold the waiting
        // v4 run, and both held v3 runs stay held until recovered.
        let v059_recovery = RunningService::start(
            self.v059,
            self.v3_runtime_path,
            self.http,
            self.origin,
            true,
        )
        .await;

        let ready = self
            .http
            .get(format!("{}/ready", self.origin))
            .send()
            .await
            .unwrap();
        assert_eq!(ready.status(), 503);
        let ready_body: Value = ready.json().await.unwrap();
        assert_eq!(ready_body["ready"], false);

        let (start_status, start_body) = start_run(
            self.http,
            self.origin,
            self.producer,
            "v059-recovery-only-refused",
            DELAYED,
            json!({
                "applicationId": Uuid::new_v4().to_string(),
                "sendAfter": (Utc::now() + chrono::Duration::minutes(20)).to_rfc3339(),
            }),
        )
        .await;
        assert_eq!(start_status, 409);
        assert_eq!(start_body["code"], "admission.recovery-only");

        let v4_waiting_during_recovery =
            get_run_status(self.http, self.origin, self.operator, self.v4_waiting.id).await;
        assert_run_status(
            &v4_waiting_during_recovery,
            self.v4_waiting.id,
            &self.v4_waiting.revision,
            "running",
            None,
            "due",
            false,
            false,
        );
        self.v4_waiting
            .assert_unchanged(self.f, "waiting v4 during v0.59.0 recovery-only")
            .await;

        // 1. Non-uncertain held v3 run settles directly to cancelled on cancel.
        let v3_waiting_before =
            get_run_status(self.http, self.origin, self.operator, self.v3_waiting.id).await;
        assert_run_status(
            &v3_waiting_before,
            self.v3_waiting.id,
            &self.v3_waiting.revision,
            "attention",
            Some("definition-refused"),
            "due",
            false,
            false,
        );
        let v3_waiting_inspect =
            get_run_inspection(self.http, self.origin, self.operator, self.v3_waiting.id).await;
        assert_eq!(v3_waiting_inspect["run"]["state"], "attention");
        assert_eq!(
            v3_waiting_inspect["run"]["failureCode"],
            "definition-refused"
        );
        assert_eq!(v3_waiting_inspect["recovery"]["retryAllowed"], false);
        assert_eq!(v3_waiting_inspect["recovery"]["reason"], "not-recoverable");

        let cancelled = post_run_action(
            self.http,
            self.origin,
            self.operator,
            self.v3_waiting.id,
            "cancel",
            "request-withdrawn",
            "REHEARSAL-CANCEL-WAITING-V3",
        )
        .await;
        assert_run_status(
            &cancelled,
            self.v3_waiting.id,
            &self.v3_waiting.revision,
            "cancelled",
            Some("cancelled"),
            "due",
            true,
            false,
        );
        self.v3_waiting
            .assert_progress_and_snapshot(
                self.f,
                progress_tuple(
                    "cancelled",
                    Some("cancelled"),
                    "due",
                    "cancelled",
                    0,
                    false,
                    false,
                ),
                "waiting v3 run cancelled in v0.59.0 recovery-only",
            )
            .await;
        assert_eq!(
            self.f.run_cancellation_state(self.v3_waiting.id).await,
            (true, true)
        );

        // 2. Uncertain v3 SubmitMessage run: cancel alone leaves attention and
        // uncertainty, then confirmed receipt reconciliation settles
        // cancelled-after-effect with zero redelivery.
        let v3_uncertain_before =
            get_run_status(self.http, self.origin, self.operator, self.v3_uncertain.id).await;
        assert_run_status(
            &v3_uncertain_before,
            self.v3_uncertain.id,
            &self.v3_uncertain.revision,
            "attention",
            Some("definition-refused"),
            "notify",
            false,
            true,
        );
        let v3_uncertain_inspect =
            get_run_inspection(self.http, self.origin, self.operator, self.v3_uncertain.id).await;
        assert_run_status(
            &v3_uncertain_inspect["run"],
            self.v3_uncertain.id,
            &self.v3_uncertain.revision,
            "attention",
            Some("definition-refused"),
            "notify",
            false,
            true,
        );
        assert_eq!(
            v3_uncertain_inspect["recovery"]["operation"]["id"],
            SUBMIT_MESSAGE_OP_ID
        );
        // Observed v0.59.0 contract: inspect restores the v3 snapshot and
        // reports retryAllowed=true on an unknown SameCommandAndReceipt step
        // without checking runs.failure_code == 'definition-refused'.
        assert_notify_step_and_effect(
            &v3_uncertain_inspect,
            Some("unknown"),
            "unknown",
            true,
            Some("transport-uncertain"),
            true,
            None,
        );

        let cancel_uncertain = post_run_action(
            self.http,
            self.origin,
            self.operator,
            self.v3_uncertain.id,
            "cancel",
            "request-withdrawn",
            "REHEARSAL-CANCEL-UNCERTAIN-V3",
        )
        .await;
        assert_run_status(
            &cancel_uncertain,
            self.v3_uncertain.id,
            &self.v3_uncertain.revision,
            "attention",
            Some("definition-refused"),
            "notify",
            true,
            true,
        );
        self.v3_uncertain
            .assert_unchanged(self.f, "cancel alone leaves uncertain v3 run in attention")
            .await;
        assert_eq!(
            self.f.run_cancellation_state(self.v3_uncertain.id).await,
            (false, true),
            "cancel alone records cancel_requested without completing an uncertain run"
        );
        let inspect_after_cancel =
            get_run_inspection(self.http, self.origin, self.operator, self.v3_uncertain.id).await;
        assert_run_status(
            &inspect_after_cancel["run"],
            self.v3_uncertain.id,
            &self.v3_uncertain.revision,
            "attention",
            Some("definition-refused"),
            "notify",
            true,
            true,
        );
        assert_notify_step_and_effect(
            &inspect_after_cancel,
            Some("unknown"),
            "unknown",
            true,
            Some("transport-uncertain"),
            false,
            Some("cancelled"),
        );
        mocks
            .assert_messaging_request_counts(1, 0, "cancel alone sends no messaging call")
            .await;

        let receipt_message_id = Uuid::new_v4().to_string();
        mocks
            .mount_messaging_confirmed_receipt(
                submit_idempotency_key,
                v3_uncertain_application_id,
                &receipt_message_id,
            )
            .await;
        let reconciled = post_run_action(
            self.http,
            self.origin,
            self.operator,
            self.v3_uncertain.id,
            "reconcile",
            "response-lost",
            "REHEARSAL-RECONCILE-UNCERTAIN-V3",
        )
        .await;
        assert_run_status(
            &reconciled["run"],
            self.v3_uncertain.id,
            &self.v3_uncertain.revision,
            "cancelled-after-effect",
            None,
            "notify",
            true,
            false,
        );
        assert!(reconciled["run"]["outcome"].is_null());
        assert!(reconciled["run"]["output"].is_null());
        assert_notify_step_and_effect(
            &reconciled,
            Some("accepted"),
            "delivered",
            false,
            None,
            false,
            Some("cancelled"),
        );
        self.v3_uncertain
            .assert_progress_and_snapshot(
                self.f,
                progress_tuple(
                    "cancelled-after-effect",
                    None,
                    "notify",
                    "delivered",
                    1,
                    true,
                    false,
                ),
                "confirmed receipt settles uncertain cancelled v3 run as cancelled-after-effect",
            )
            .await;
        assert_eq!(
            self.f.run_cancellation_state(self.v3_uncertain.id).await,
            (true, true)
        );
        mocks.messaging.verify().await;
        mocks
            .assert_messaging_request_counts(
                1,
                1,
                "confirmed receipt reconciliation performs one receipt lookup and zero redeliveries",
            )
            .await;

        // Waiting and finished v4 runs and the cancelled waiting v3 run remain
        // untouched, with no new definition-refused hold audit entries.
        self.assert_all_runs_unchanged("after v0.59.0 recovery-only settlement")
            .await;
        let v4_waiting_after =
            get_run_status(self.http, self.origin, self.operator, self.v4_waiting.id).await;
        assert_run_status(
            &v4_waiting_after,
            self.v4_waiting.id,
            &self.v4_waiting.revision,
            "running",
            None,
            "due",
            false,
            false,
        );
        assert_eq!(
            definition_refused_audit(self.audit_path).len(),
            self.expected_hold_audit_entries
        );

        let _ = v059_recovery.stop().await;
    }

    async fn verify_reapplied_v4_serving_and_retained_state(&self, mocks: &OutboundMocks) {
        let reapply_plan = self.current.cli(self.v4_runtime_path, "plan", true);
        assert_workflow_replaced_plan(&reapply_plan, DELAYED);

        let reapplied = self.current.cli(self.v4_runtime_path, "apply", true);
        assert_eq!(reapplied["workflows"][0]["workflow"], DELAYED);
        assert_eq!(reapplied["workflows"][0]["change"], "replace");
        assert_eq!(self.f.activations().await, 4);

        // With both held v3 runs now terminal (cancelled and
        // cancelled-after-effect), unchanged v4 plan applies unattended and
        // deployment-status reports zero held runs.
        let clean_plan = self.current.cli(self.v4_runtime_path, "plan", true);
        assert_eq!(clean_plan["workflows"][0]["workflow"], DELAYED);
        assert_eq!(clean_plan["workflows"][0]["change"], "unchanged");
        assert_eq!(clean_plan["appliesUnattended"], true);
        assert!(clean_plan["unattendedReasons"]
            .as_array()
            .unwrap()
            .is_empty());

        let clean_status = self
            .current
            .cli(self.v4_runtime_path, "deployment-status", true);
        assert_eq!(clean_status["status"], "complete");
        assert_eq!(clean_status["outcome"], "checked");
        assert!(clean_status["heldRuns"].as_array().unwrap().is_empty());

        let current_reapplied = RunningService::start(
            self.current,
            self.v4_runtime_path,
            self.http,
            self.origin,
            false,
        )
        .await;

        let ready = self
            .http
            .get(format!("{}/ready", self.origin))
            .send()
            .await
            .unwrap();
        assert_eq!(ready.status(), 200);
        let ready_body: Value = ready.json().await.unwrap();
        assert_eq!(ready_body["ready"], true);
        assert_eq!(ready_body["status"], "ready");

        let doctor = get_doctor(self.http, self.origin, self.operator).await;
        assert_eq!(doctor["activationReady"], true);
        assert_eq!(doctor["state"]["heldRunCount"], 0);
        assert!(doctor["state"]["heldRuns"].as_array().unwrap().is_empty());
        assert_eq!(doctor["state"]["uncertain"], 0);
        assert_eq!(doctor["state"]["states"]["cancelled"], 1);
        assert_eq!(doctor["state"]["states"]["cancelled-after-effect"], 1);
        assert_eq!(doctor["state"]["states"]["finished"], 1);
        assert_eq!(doctor["state"]["states"]["running"], 1);

        let attention_page: Value = self
            .http
            .get(format!("{}/v1/runs?limit=10&attention=true", self.origin))
            .bearer_auth(self.operator)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(attention_page["runs"].as_array().unwrap().is_empty());

        let v3_waiting_after =
            get_run_status(self.http, self.origin, self.operator, self.v3_waiting.id).await;
        assert_run_status(
            &v3_waiting_after,
            self.v3_waiting.id,
            &self.v3_waiting.revision,
            "cancelled",
            Some("cancelled"),
            "due",
            true,
            false,
        );

        let v3_uncertain_after =
            get_run_status(self.http, self.origin, self.operator, self.v3_uncertain.id).await;
        assert_run_status(
            &v3_uncertain_after,
            self.v3_uncertain.id,
            &self.v3_uncertain.revision,
            "cancelled-after-effect",
            None,
            "notify",
            true,
            false,
        );
        assert!(v3_uncertain_after["outcome"].is_null());
        assert!(v3_uncertain_after["output"].is_null());

        let v4_finished_after =
            get_run_status(self.http, self.origin, self.operator, self.v4_finished.id).await;
        assert_run_status(
            &v4_finished_after,
            self.v4_finished.id,
            &self.v4_finished.revision,
            "finished",
            None,
            "skipped",
            false,
            false,
        );
        assert_eq!(v4_finished_after["outcome"], "no-current-permission");

        let v4_waiting_after =
            get_run_status(self.http, self.origin, self.operator, self.v4_waiting.id).await;
        assert_run_status(
            &v4_waiting_after,
            self.v4_waiting.id,
            &self.v4_waiting.revision,
            "running",
            None,
            "due",
            false,
            false,
        );

        let v4_waiting_inspect =
            get_run_inspection(self.http, self.origin, self.operator, self.v4_waiting.id).await;
        assert_eq!(v4_waiting_inspect["run"]["state"], "running");
        assert_eq!(
            v4_waiting_inspect["run"]["workflowRevision"],
            self.v4_waiting.revision
        );
        assert_eq!(v4_waiting_inspect["recovery"]["retryAllowed"], false);
        assert_eq!(v4_waiting_inspect["recovery"]["reason"], "not-recoverable");

        // Prove admissions and worker execution work normally after reapplying v4.
        let post_reapply_application_id = Uuid::new_v4().to_string();
        mocks
            .mount_breg_application(&post_reapply_application_id, false)
            .await;
        let (post_reapply_run, _) = admit_delayed_run(
            self.http,
            self.origin,
            self.producer,
            "current-post-reapply-v4",
            &post_reapply_application_id,
            chrono::Duration::minutes(-1),
        )
        .await;
        let post_reapply_final = await_run_state(
            self.http,
            self.origin,
            self.operator,
            post_reapply_run,
            "finished",
        )
        .await;
        assert_eq!(post_reapply_final["state"], "finished");
        assert_eq!(post_reapply_final["outcome"], "no-current-permission");
        assert_eq!(
            post_reapply_final["workflowRevision"],
            self.v4_waiting.revision
        );
        mocks.breg.verify().await;
        mocks.messaging.verify().await;
        mocks
            .assert_messaging_request_counts(1, 1, "reapplying v4 never redelivers messaging")
            .await;

        self.assert_all_runs_unchanged("after post-reapply fresh v4 run")
            .await;
        assert_run_retention_state(self.f, true, "end of rehearsal").await;
        assert_eq!(
            definition_refused_audit(self.audit_path).len(),
            self.expected_hold_audit_entries
        );

        let _ = current_reapplied.stop().await;
    }
}

pub(crate) async fn run_v059_to_current_real_binaries_rehearsal() {
    let v059 = CoordinatorBinaries::v059_from_env();
    let current = CoordinatorBinaries::current();

    let mut f = TwoFlowFixture::start().await;
    let mocks = OutboundMocks::start().await;
    mocks.configure(&mut f.doc);

    let v3_waiting_application_id = Uuid::new_v4().to_string();
    let v3_uncertain_application_id = Uuid::new_v4().to_string();
    let v4_finished_application_id = Uuid::new_v4().to_string();
    let v4_waiting_application_id = Uuid::new_v4().to_string();

    mocks
        .mount_breg_application(&v3_uncertain_application_id, true)
        .await;
    mocks
        .mount_messaging_uncertain_submit(&v3_uncertain_application_id)
        .await;

    let bind = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, next_service_port()));
    let origin = format!("http://{bind}");
    f.doc["deployment"]["listener"]["bind"] = json!(bind.to_string());

    // 1. Package and activate delayed-follow-up with the real v0.59.0 binaries.
    let v3_pkg_dir = f.root_path.join("v059-delayed-package");
    let v3_pin = v059.package(&f.delayed_project, &v3_pkg_dir);
    let v3_package_digest = v3_pin["expectedDigest"].as_str().unwrap().to_owned();
    let v3_abi = package_interpreter_abi(&v3_pkg_dir);
    assert!(
        v3_abi.starts_with(V059_INTERPRETER_ABI_PREFIX),
        "expected v0.59.0 package to record ABI v3"
    );
    let v3_runtime_path = f.write_runtime_file("v059-runtime.yaml", &[(DELAYED, &v3_pin)]);
    let initial_apply = v059.cli(&v3_runtime_path, "apply", true);
    assert_eq!(initial_apply["workflows"][0]["workflow"], DELAYED);
    assert_eq!(initial_apply["workflows"][0]["change"], "install");
    assert_eq!(f.activations().await, 1);

    // 2. Serve with v0.59.0, verify the v0.59.0 parser refuses POST /v1/retention
    // with dryRun:true before retain_terminal on the safe empty state, then
    // admit one waiting v3 run and one due v3 run whose SubmitMessage receives
    // a deterministic HTTP 500 uncertainty outcome, and stop cleanly.
    let audit_path = f.root_path.join("audit.jsonl");
    let http = registry_platform_httputil::reqwest_client();
    let v059_service = RunningService::start(&v059, &v3_runtime_path, &http, &origin, false).await;
    let producer = f.token("producer-a", "owner-a", "coordinator:start");
    let operator = f.token("operator", "operator", "coordinator:operate");
    let operator_token_path = f.root_path.join("operator-token");
    private(&operator_token_path, operator.as_bytes());
    assert_runs_empty(&f, "before v0.59.0 retention parser check").await;
    let retention_cutoff =
        super::database_clock::retention_cutoff(&f.admin).await - chrono::Duration::seconds(1);
    verify_v059_retention_dry_run_refusal(
        &http,
        &origin,
        &operator,
        retention_cutoff,
        100,
        &audit_path,
    )
    .await
    .unwrap_or_else(|error| panic!("{error}"));
    verify_v059_server_cli_retention_compatibility(
        &current,
        RetainCliTarget {
            origin: &origin,
            token_file: &operator_token_path,
            before: retention_cutoff,
            limit: 100,
            audit_path: &audit_path,
        },
    )
    .await
    .unwrap_or_else(|error| panic!("{error}"));
    assert_runs_empty(
        &f,
        "after empty-state v0.59.0 retention compatibility checks",
    )
    .await;
    assert_retention_audit_totals(
        &audit_path,
        4,
        0,
        "empty-state v0.59.0 HTTP control plus current CLI --apply",
    );
    let (v3_waiting_id, v3_revision) = admit_delayed_run(
        &http,
        &origin,
        &producer,
        "v059-waiting-v3",
        &v3_waiting_application_id,
        chrono::Duration::minutes(20),
    )
    .await;
    let (v3_uncertain_id, v3_uncertain_revision) = admit_delayed_run(
        &http,
        &origin,
        &producer,
        "v059-uncertain-submit-v3",
        &v3_uncertain_application_id,
        chrono::Duration::minutes(-1),
    )
    .await;
    assert_eq!(v3_uncertain_revision, v3_revision);

    let uncertain_before_hold =
        await_run_state(&http, &origin, &operator, v3_uncertain_id, "attention").await;
    assert_run_status(
        &uncertain_before_hold,
        v3_uncertain_id,
        &v3_revision,
        "attention",
        Some("transport-uncertain"),
        "notify",
        false,
        true,
    );
    let _ = v059_service.stop().await;

    mocks.breg.verify().await;
    let submit_idempotency_key = mocks
        .capture_single_uncertain_submit(&v3_uncertain_application_id)
        .await;

    let mut v3_waiting = TrackedRun::capture(&f, v3_waiting_id, v3_revision.clone()).await;
    assert_eq!(
        v3_waiting.progress,
        progress_tuple("running", None, "due", "pending", 0, false, false)
    );
    let mut v3_uncertain = TrackedRun::capture(&f, v3_uncertain_id, v3_revision.clone()).await;
    assert_eq!(
        v3_uncertain.progress,
        progress_tuple(
            "attention",
            Some("transport-uncertain"),
            "notify",
            "unknown",
            1,
            true,
            true,
        )
    );

    // 3. Current plan on the v0.59.0 package refuses before touching the DB
    // with the exact definition.abi diagnostic.
    let old_plan = current.cli(&v3_runtime_path, "plan", false);
    assert_package_abi_refused(&old_plan, DELAYED, &v3_package_digest);
    assert_eq!(f.activations().await, 1);
    assert_runs_unchanged(&f, &[&v3_waiting, &v3_uncertain], "current plan on v3").await;

    // 4. Current replacement package plan reports workflow-replaced and does
    // not observe held runs yet.
    let v4_pkg_dir = f.root_path.join("current-delayed-package");
    let v4_pin = current.package(&f.delayed_project, &v4_pkg_dir);
    let v4_package_digest = v4_pin["expectedDigest"].as_str().unwrap().to_owned();
    assert_ne!(v4_package_digest, v3_package_digest);
    let v4_abi = package_interpreter_abi(&v4_pkg_dir);
    assert!(
        v4_abi.starts_with(CURRENT_INTERPRETER_ABI_PREFIX),
        "expected current package to record ABI v4"
    );
    let v4_runtime_path = f.write_runtime_file("current-runtime.yaml", &[(DELAYED, &v4_pin)]);
    let replace_plan = current.cli(&v4_runtime_path, "plan", true);
    assert_workflow_replaced_plan(&replace_plan, DELAYED);
    assert_eq!(f.activations().await, 1);
    assert_runs_unchanged(
        &f,
        &[&v3_waiting, &v3_uncertain],
        "current replacement plan",
    )
    .await;

    // 5. Current apply promotes the v4 package, and a subsequent unchanged plan
    // observes both retained v3 runs as runs-held.
    let promoted = current.cli(&v4_runtime_path, "apply", true);
    assert_eq!(promoted["workflows"][0]["workflow"], DELAYED);
    assert_eq!(promoted["workflows"][0]["change"], "replace");
    assert_eq!(f.activations().await, 2);
    assert_runs_unchanged(
        &f,
        &[&v3_waiting, &v3_uncertain],
        "apply leaves retained v3 runs for check_serving",
    )
    .await;

    let unchanged_plan = current.cli(&v4_runtime_path, "plan", true);
    assert_unchanged_runs_held_plan(&unchanged_plan, DELAYED, 2);
    assert_runs_unchanged(&f, &[&v3_waiting, &v3_uncertain], "unchanged plan on v4").await;

    // 6. Current deployment-status lists both retained v3 runs under
    // definition.abi without holding or mutating them.
    let expected_held_v3 = [
        (v3_waiting.id, v3_revision.as_str(), "definition.abi"),
        (v3_uncertain.id, v3_revision.as_str(), "definition.abi"),
    ];
    let checked = current.cli(&v4_runtime_path, "deployment-status", true);
    assert_eq!(checked["status"], "complete");
    assert_eq!(checked["outcome"], "checked");
    assert_held_runs_reported(
        checked["heldRuns"].as_array().expect("heldRuns"),
        &expected_held_v3,
    );
    assert_runs_unchanged(
        &f,
        &[&v3_waiting, &v3_uncertain],
        "deployment-status holds nothing",
    )
    .await;

    // 7. Starting the real current service runs check_serving, holds both
    // retained v3 runs with their original snapshots intact, refuses current
    // retry/reconcile/cancel on both, completes a fresh v4 run, and admits an
    // additional waiting v4 run alongside it before orderly stop.
    mocks
        .mount_breg_application(&v4_finished_application_id, false)
        .await;
    assert!(definition_refused_audit(&audit_path).is_empty());
    let current_service =
        RunningService::start(&current, &v4_runtime_path, &http, &origin, false).await;

    v3_waiting
        .assert_progress_and_snapshot(
            &f,
            progress_tuple(
                "attention",
                Some("definition-refused"),
                "due",
                "pending",
                0,
                false,
                false,
            ),
            "check_serving holds waiting v3 run",
        )
        .await;
    v3_uncertain
        .assert_progress_and_snapshot(
            &f,
            progress_tuple(
                "attention",
                Some("definition-refused"),
                "notify",
                "unknown",
                1,
                true,
                true,
            ),
            "check_serving holds uncertain v3 run while preserving job uncertainty",
        )
        .await;
    assert_definition_refused_audit_for(
        &audit_path,
        &[v3_waiting.id, v3_uncertain.id],
        "definition.abi",
    );
    assert_held_runs_operator_views(&http, &origin, &operator, &expected_held_v3).await;

    let current_doctor = get_doctor(&http, &origin, &operator).await;
    assert_eq!(current_doctor["state"]["uncertain"], 1);
    let current_uncertain_inspect =
        get_run_inspection(&http, &origin, &operator, v3_uncertain.id).await;
    assert_run_status(
        &current_uncertain_inspect["run"],
        v3_uncertain.id,
        &v3_revision,
        "attention",
        Some("definition-refused"),
        "notify",
        false,
        true,
    );
    assert!(current_uncertain_inspect["recovery"]["operation"].is_null());
    assert_notify_step_and_effect(
        &current_uncertain_inspect,
        None,
        "unknown",
        true,
        Some("transport-uncertain"),
        false,
        Some("snapshot-incompatible"),
    );

    assert_held_run_recovery_refused(&http, &origin, &operator, v3_waiting.id).await;
    assert_held_run_recovery_refused(&http, &origin, &operator, v3_uncertain.id).await;
    assert_runs_unchanged(
        &f,
        &[&v3_waiting, &v3_uncertain],
        "current recovery refusal leaves held v3 runs untouched",
    )
    .await;
    mocks
        .assert_messaging_request_counts(1, 0, "current recovery refusal makes no messaging calls")
        .await;

    // Before any terminal run exists, verify real CLI retention compatibility
    // against the current server with zero eligible runs: v0.59.0 CLI retains
    // old erase semantics, current CLI default previews under the distinct
    // retention-preview audit action, and current CLI --apply erases under
    // retention, leaving zero erased payloads and both held v3 runs untouched.
    assert_run_retention_state(&f, false, "before current-server CLI retention checks").await;
    let current_retention_cutoff =
        super::database_clock::retention_cutoff(&f.admin).await - chrono::Duration::seconds(1);
    verify_current_server_cli_retention_compatibility(
        &v059,
        &current,
        RetainCliTarget {
            origin: &origin,
            token_file: &operator_token_path,
            before: current_retention_cutoff,
            limit: 100,
            audit_path: &audit_path,
        },
    )
    .await
    .unwrap_or_else(|error| panic!("{error}"));
    assert_run_retention_state(&f, false, "after current-server CLI retention checks").await;
    assert_runs_unchanged(
        &f,
        &[&v3_waiting, &v3_uncertain],
        "current-server CLI retention checks leave retained v3 runs untouched",
    )
    .await;
    assert_retention_audit_totals(
        &audit_path,
        8,
        2,
        "cumulative retention and retention-preview audit entries",
    );
    assert_eq!(
        definition_refused_audit(&audit_path).len(),
        4,
        "retention checks must not add definition-refused audit entries"
    );
    mocks
        .assert_messaging_request_counts(
            1,
            0,
            "current-server CLI retention checks make no messaging calls",
        )
        .await;

    let (v4_finished_id, v4_revision) = admit_delayed_run(
        &http,
        &origin,
        &producer,
        "current-fresh-v4",
        &v4_finished_application_id,
        chrono::Duration::minutes(-1),
    )
    .await;
    assert_ne!(v4_revision, v3_revision);

    let v4_final = await_run_state(&http, &origin, &operator, v4_finished_id, "finished").await;
    assert_eq!(v4_final["state"], "finished");
    assert_eq!(v4_final["outcome"], "no-current-permission");
    assert_eq!(v4_final["workflowRevision"], v4_revision);
    mocks.breg.verify().await;

    let (v4_waiting_id, v4_waiting_revision) = admit_delayed_run(
        &http,
        &origin,
        &producer,
        "current-waiting-v4",
        &v4_waiting_application_id,
        chrono::Duration::minutes(20),
    )
    .await;
    assert_ne!(v4_waiting_id, v4_finished_id);
    assert_eq!(v4_waiting_revision, v4_revision);

    let v4_waiting_status = get_run_status(&http, &origin, &operator, v4_waiting_id).await;
    assert_run_status(
        &v4_waiting_status,
        v4_waiting_id,
        &v4_revision,
        "running",
        None,
        "due",
        false,
        false,
    );

    let v4_waiting = TrackedRun::capture(&f, v4_waiting_id, v4_revision.clone()).await;
    assert_eq!(
        v4_waiting.progress,
        progress_tuple("running", None, "due", "pending", 0, false, false)
    );
    let v4_finished = TrackedRun::capture(&f, v4_finished_id, v4_revision).await;

    assert_runs_unchanged(
        &f,
        &[&v3_waiting, &v3_uncertain],
        "retained v3 runs stay held after fresh v4 runs",
    )
    .await;

    let _ = current_service.stop().await;
    let post_stop_status = current.cli(&v4_runtime_path, "deployment-status", true);
    assert_held_runs_reported(
        post_stop_status["heldRuns"].as_array().expect("heldRuns"),
        &expected_held_v3,
    );

    let mut rehearsal = RehearsalState {
        f: &f,
        v059: &v059,
        current: &current,
        http: &http,
        origin: &origin,
        producer: &producer,
        operator: &operator,
        v3_runtime_path: &v3_runtime_path,
        v4_runtime_path: &v4_runtime_path,
        audit_path: &audit_path,
        v4_package_digest: &v4_package_digest,
        expected_hold_audit_entries: 4,
        v3_waiting,
        v3_uncertain,
        v4_finished,
        v4_waiting,
    };

    // 8. Check how real v0.59.0 tools handle the active v4 package and the
    // previous v3 runtime while v4 is active.
    rehearsal.assert_v059_tools_while_v4_active().await;

    // 9-10. Re-activate v3 with v0.59.0, prove held v3 runs stay held, start
    // v0.59.0 in recovery-only mode, settle the waiting v3 run via cancel and
    // settle the uncertain SubmitMessage v3 run via cancel then confirmed
    // receipt reconciliation, preserving snapshots and the waiting v4 run.
    rehearsal
        .exercise_v059_reactivation_and_recovery_only(
            &mocks,
            &v3_uncertain_application_id,
            &submit_idempotency_key,
        )
        .await;

    // 11. Reapply current v4 and verify clean serving and retained v4 state.
    rehearsal
        .verify_reapplied_v4_serving_and_retained_state(&mocks)
        .await;

    mocks.stop().await;
    f.stop().await;
}

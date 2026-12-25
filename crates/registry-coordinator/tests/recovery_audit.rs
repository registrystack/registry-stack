// SPDX-License-Identifier: Apache-2.0
//! Recovery reasons are journaled in clear with closed codes and bounded references.
#![cfg(feature = "postgres-test")]
use async_trait::async_trait;
use chrono::{Duration, Utc};
use registry_coordinator::{
    case_reference::CaseReferenceValue,
    definition::Definition,
    protected_state::StateKeys,
    protocol::{AdapterSet, CallOutcome, CallRequest},
    reason::{CoordinatorReason, CoordinatorReasonCode, OperatorReference},
    store::{parse_audit_entry, Actor, RunListFilter, Store, StoreSecurity, AUDIT_SCHEMA},
};
use registry_platform_audit::{AuditProfile, AuditWriter};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::Write,
    sync::{Arc, Mutex},
};
use uuid::Uuid;

const OPERATOR_REF: &str = "INC-2026-1482";

fn reason(code: CoordinatorReasonCode, reference: Option<&str>) -> CoordinatorReason {
    CoordinatorReason {
        reason_code: code,
        operator_reference: reference
            .map(|r| OperatorReference::parse(r).expect("valid operator reference")),
    }
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);
impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl Capture {
    fn raw_lines(&self) -> Vec<String> {
        let bytes = self.0.lock().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        text.lines().map(ToOwned::to_owned).collect()
    }
    fn entries(&self) -> Vec<Value> {
        self.raw_lines()
            .into_iter()
            .map(|line| serde_json::from_str(&line).unwrap())
            .collect()
    }
    fn clear(&self) {
        self.0.lock().unwrap().clear();
    }
}
struct LimitedSink {
    capture: Capture,
    remaining: usize,
}
impl Write for LimitedSink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Err(std::io::Error::other("synthetic audit outage"));
        }
        self.remaining -= 1;
        self.capture.write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
struct NoIo;
#[async_trait]
impl AdapterSet for NoIo {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }
    async fn call(&self, _: &CallRequest) -> CallOutcome {
        panic!("recovery audit must not dispatch a new command")
    }
}
fn actor(subject: &str, operator: bool) -> Actor {
    Actor {
        issuer: "https://issuer.example.invalid".into(),
        subject: subject.into(),
        client_id: "operator-client".into(),
        operator,
    }
}
fn profile() -> AuditProfile {
    AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(vec![0x33; 32])).unwrap()
}
struct Harness {
    url: String,
    namespace: String,
    store: Store,
    capture: Capture,
    run: Uuid,
}
impl Harness {
    async fn open(&self, sink: impl Write + Send + 'static) -> Store {
        Store::open(
            &self.url,
            &self.namespace,
            StoreSecurity {
                database_id: self.namespace.clone(),
                keys: StateKeys::new(1, BTreeMap::from([(1, [0x11; 32])]), [0x22; 32]).unwrap(),
                audit: AuditWriter::from_line_sink(
                    Box::new(sink),
                    registry_platform_config::Posture::Production,
                ),
                audit_profile: profile(),
            },
            None,
        )
        .await
        .unwrap()
    }
}
async fn harness() -> Harness {
    let url = std::env::var("COORDINATOR_TEST_DATABASE_URL")
        .expect("COORDINATOR_TEST_DATABASE_URL must name disposable synthetic PostgreSQL");
    let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
    let bootstrap = Store::connect(&url, &namespace).await.unwrap();
    bootstrap.migrate().await.unwrap();
    let capture = Capture::default();
    let mut h = Harness {
        url,
        namespace,
        store: bootstrap,
        capture,
        run: Uuid::nil(),
    };
    h.store = h.open(h.capture.clone()).await;
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("workflow.yaml"),
        r#"apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: recovery-audit, version: v1}
transforms:
  timer:
    runtime: rhai
    source: functions.rhai
    entrypoint: timer
    inputs: {input: {type: object}}
    output: {type: string, format: date-time}
workflow:
  caseReference: {path: /number, label: Application number}
  input:
    type: object
    properties:
      at: {type: string}
      number: {type: string, pattern: '^AP-[0-9-]+$', maxLength: 13}
  deadlineSeconds: 3600
  start: wait
  steps:
    wait:
      type: wait-until
      waitUntil: {type: transform, transform: timer, inputs: {input: {type: input}}}
      next: done
    done: {type: finish, outcome: done}
  outcomes: {done: {type: 'null'}}
"#,
    )
    .unwrap();
    std::fs::write(
        project.path().join("functions.rhai"),
        "fn timer(args) { args.input.at }",
    )
    .unwrap();
    let definition = Definition::load(project.path()).unwrap();
    h.run = h
        .store
        .admit_owned(
            &definition,
            json!({"at":(Utc::now()+Duration::minutes(10)).to_rfc3339(),"number":"AP-2026-00099"}),
            &actor("owner", false),
            "original-key",
            "binding-a",
        )
        .await
        .unwrap();
    h.capture.clear();
    h
}
fn assert_pair(
    entries: &[Value],
    action: &str,
    expected_code: &str,
    expected_reference: Option<&str>,
    outcome: &str,
) {
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["schema"], AUDIT_SCHEMA);
    assert_eq!(entries[1]["schema"], AUDIT_SCHEMA);
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[1]["phase"], "response");
    assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
    let expected_len = if expected_reference.is_some() { 5 } else { 4 };
    assert_eq!(
        entries[0]["record"].as_object().unwrap().len(),
        expected_len
    );
    assert_eq!(entries[1]["record"].as_object().unwrap().len(), 2);
    assert_eq!(entries[0]["record"]["action"], action);
    assert_eq!(entries[1]["record"]["action"], action);
    assert_eq!(entries[0]["record"]["reasonCode"], expected_code);
    assert_eq!(
        entries[0]["record"]
            .get("operatorReference")
            .and_then(Value::as_str),
        expected_reference
    );
    assert!(entries[0]["record"].get("reasonRef").is_none());
    assert!(entries[1]["record"].get("reasonCode").is_none());
    assert!(entries[1]["record"].get("operatorReference").is_none());
    assert!(entries[1]["record"].get("reasonRef").is_none());
    assert_eq!(entries[1]["record"]["outcome"], outcome);
}

#[tokio::test]
async fn every_recovery_action_audits_clear_reason_code_and_optional_operator_reference() {
    let h = harness().await;
    let owner = actor("owner", false);
    let operator = actor("operator", true);
    let original_deadline = h.store.status(h.run).await.unwrap().deadline_at;
    let retry_reason = reason(CoordinatorReasonCode::ReceiverRecovered, None);
    let reconcile_reason = reason(CoordinatorReasonCode::ResponseLost, Some(OPERATOR_REF));
    let cancel_reason = reason(CoordinatorReasonCode::RequestWithdrawn, None);
    let restore_reason = reason(CoordinatorReasonCode::DatabaseRestore, Some(OPERATOR_REF));
    assert!(h
        .store
        .retry_same_owned(h.run, "binding-a", &owner, &retry_reason)
        .await
        .is_err());
    assert!(h
        .store
        .reconcile_owned(h.run, "binding-a", &owner, &reconcile_reason, &NoIo)
        .await
        .is_err());
    h.store
        .cancel_owned(h.run, &owner, &cancel_reason)
        .await
        .unwrap();
    h.store
        .set_restore_hold(&operator, &restore_reason)
        .await
        .unwrap();
    h.store
        .complete_execution_recovery(&operator, &restore_reason, true, true)
        .await
        .unwrap();
    h.store
        .release_restore_hold(&operator, &restore_reason)
        .await
        .unwrap();
    h.store
        .release_admission_hold(&operator, &restore_reason, true, true)
        .await
        .unwrap();
    assert_eq!(
        h.store.status(h.run).await.unwrap().deadline_at,
        original_deadline
    );
    for line in h.capture.raw_lines() {
        let parsed = parse_audit_entry(line.as_bytes()).expect("every v2 line verifies");
        assert_eq!(parsed.schema, AUDIT_SCHEMA);
    }
    let all_entries = h.capture.entries();
    assert_eq!(
        all_entries.len(),
        16,
        "seven operator pairs and one cancellation transition pair"
    );
    let entries: Vec<_> = all_entries
        .into_iter()
        .filter(|entry| entry["record"].get("stepRef").is_none())
        .collect();
    assert_eq!(entries.len(), 14);
    for (pair, (action, code, reference, outcome)) in entries.chunks_exact(2).zip([
        ("retry-same", "receiver-recovered", None, "unknown"),
        ("reconcile", "response-lost", Some(OPERATOR_REF), "unknown"),
        ("cancel", "request-withdrawn", None, "accepted"),
        (
            "restore-hold",
            "database-restore",
            Some(OPERATOR_REF),
            "accepted",
        ),
        (
            "complete-execution-recovery",
            "database-restore",
            Some(OPERATOR_REF),
            "accepted",
        ),
        (
            "release-restore-hold",
            "database-restore",
            Some(OPERATOR_REF),
            "accepted",
        ),
        (
            "release-admission-hold",
            "database-restore",
            Some(OPERATOR_REF),
            "accepted",
        ),
    ]) {
        assert_pair(pair, action, code, reference, outcome);
    }
    h.capture.clear();
    h.store
        .set_restore_hold(&operator, &reason(CoordinatorReasonCode::Incident, None))
        .await
        .unwrap();
    let hold_entries = h.capture.entries();
    assert_pair(&hold_entries, "restore-hold", "incident", None, "accepted");
    h.capture.clear();
    h.store.status_owned(h.run, &owner).await.unwrap();
    let status_entries = h.capture.entries();
    assert_eq!(status_entries[0]["schema"], AUDIT_SCHEMA);
    assert!(status_entries[0]["record"].get("reasonCode").is_none());
    assert!(status_entries[0]["record"]
        .get("operatorReference")
        .is_none());
    assert!(status_entries[0]["record"].get("reasonRef").is_none());
}

#[tokio::test]
async fn missing_required_references_and_foreign_owners_cannot_authorize_recovery() {
    let h = harness().await;
    let owner = actor("owner", false);
    let operator = actor("operator", true);
    let bare_other = reason(CoordinatorReasonCode::Other, None);
    let bare_restore = reason(CoordinatorReasonCode::DatabaseRestore, None);
    let incident = reason(CoordinatorReasonCode::Incident, Some(OPERATOR_REF));

    assert_eq!(
        h.store
            .cancel_owned(h.run, &owner, &bare_other)
            .await
            .unwrap_err()
            .code,
        "reason-reference-required"
    );
    assert_eq!(
        h.store
            .release_restore_hold(&operator, &bare_restore)
            .await
            .unwrap_err()
            .code,
        "reason-reference-required"
    );
    assert_eq!(
        h.store
            .complete_execution_recovery(&operator, &bare_restore, true, true)
            .await
            .unwrap_err()
            .code,
        "reason-reference-required"
    );
    assert_eq!(
        h.store
            .release_admission_hold(&operator, &bare_restore, true, true)
            .await
            .unwrap_err()
            .code,
        "reason-reference-required"
    );
    assert!(h.capture.entries().is_empty());
    assert_eq!(
        h.store
            .set_restore_hold(&owner, &incident)
            .await
            .unwrap_err()
            .code,
        "access.denied"
    );
    assert!(h.capture.entries().is_empty());
    let foreign = actor("foreign", false);
    assert_eq!(
        h.store
            .cancel_owned(h.run, &foreign, &incident)
            .await
            .unwrap_err()
            .code,
        "run-absent"
    );
    assert_pair(
        &h.capture.entries(),
        "cancel",
        "incident",
        Some(OPERATOR_REF),
        "unknown",
    );
    assert_eq!(h.store.status(h.run).await.unwrap().state, "running");
    assert!(!h.store.doctor().await.unwrap().restore_hold);
}

#[tokio::test]
async fn recovery_audit_failure_preserves_request_and_response_release_gates() {
    let h = harness().await;
    let owner = actor("owner", false);
    let operator = actor("operator", true);
    let incident = reason(CoordinatorReasonCode::Incident, Some(OPERATOR_REF));
    let failing = h
        .open(LimitedSink {
            capture: h.capture.clone(),
            remaining: 0,
        })
        .await;
    assert_eq!(
        failing
            .cancel_owned(h.run, &owner, &incident)
            .await
            .unwrap_err()
            .code,
        "audit-unavailable"
    );
    assert_eq!(
        failing
            .set_restore_hold(&operator, &incident)
            .await
            .unwrap_err()
            .code,
        "audit-unavailable"
    );
    assert!(h.capture.entries().is_empty());
    assert_eq!(h.store.status(h.run).await.unwrap().state, "running");
    assert!(!h.store.doctor().await.unwrap().restore_hold);
    let terminal_failing = h
        .open(LimitedSink {
            capture: h.capture.clone(),
            remaining: 3,
        })
        .await;
    assert_eq!(
        terminal_failing
            .cancel_owned(h.run, &owner, &incident)
            .await
            .unwrap_err()
            .code,
        "audit-response-unavailable"
    );
    let entries = h.capture.entries();
    assert_eq!(entries.len(), 3, "operator intent and completed cancellation transition remain, but operator terminal release fails");
    assert_eq!(entries[0]["schema"], AUDIT_SCHEMA);
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[1]["phase"], "request");
    assert_eq!(entries[2]["phase"], "response");
    assert!(entries[1]["record"].get("stepRef").is_some());
    assert_eq!(entries[1]["correlation"], entries[2]["correlation"]);
    assert_eq!(entries[0]["record"]["reasonCode"], "incident");
    assert_eq!(entries[0]["record"]["operatorReference"], OPERATOR_REF);
    assert!(entries[0]["record"].get("reasonRef").is_none());
    assert_eq!(h.store.status(h.run).await.unwrap().state, "cancelled");
}

#[tokio::test]
async fn every_search_for_a_reference_is_in_the_journal_and_the_reference_is_not() {
    let h = harness().await;
    let workflows = ["recovery-audit".to_owned()];
    let search = async |store: &Store, reference: Option<&str>, operator: bool, limit: u32| {
        let filter = RunListFilter {
            case_reference: reference.map(|text| CaseReferenceValue::parse(text).unwrap()),
            ..RunListFilter::default()
        };
        let actor = actor("operator", operator);
        let page = store.list_owned_page(limit, None, filter, &actor, &workflows);
        page.await.map(|page| page.runs.len()).map_err(|e| e.code)
    };
    let refused = |code: &str| Err(code.to_owned());
    for (reference, operator, limit, answer, outcome) in [
        (Some("AP-2026-00017"), true, 10, Ok(0), "accepted"),
        (Some("AP-2026-00018"), true, 10, Ok(0), "accepted"),
        (
            Some("AP-2026-00017"),
            false,
            10,
            refused("access.denied"),
            "unknown",
        ),
        (
            Some("AP-2026-00017"),
            true,
            0,
            refused("list-limit-invalid"),
            "unknown",
        ),
        (None, true, 10, Ok(1), "accepted"),
    ] {
        let before = h.capture.entries().len();
        assert_eq!(search(&h.store, reference, operator, limit).await, answer);
        let entries = &h.capture.entries()[before..];
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[0]["record"]["action"], "list");
        assert_eq!(entries[1]["record"]["outcome"], outcome);
        assert_eq!(
            entries[0]["record"].get("caseReferenceRef").is_some(),
            reference.is_some()
        );
    }
    let searched: Vec<_> = h
        .capture
        .entries()
        .iter()
        .filter_map(|entry| {
            entry["record"]["caseReferenceRef"]
                .as_str()
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(searched.len(), 4);
    assert_ne!(searched[0], searched[1]);
    assert_eq!(
        searched[0], searched[2],
        "the same search has the same mark"
    );
    assert_eq!(searched[0], searched[3]);
    assert!(!h.capture.raw_lines().concat().contains("AP-2026"));

    // A list without a search shows the references too, and its entry does not
    // say so: the search marks do not find who reads the whole list.
    let before = h.capture.entries().len();
    let page = h
        .store
        .list_owned_page(
            10,
            None,
            RunListFilter::default(),
            &actor("operator", true),
            &workflows,
        )
        .await
        .unwrap();
    let shown = page.runs[0].case_reference.as_ref().unwrap();
    assert_eq!(
        serde_json::to_value(shown).unwrap()["value"],
        "AP-2026-00099"
    );
    for entry in &h.capture.entries()[before..] {
        assert_eq!(entry["record"]["action"], "list");
        assert!(entry["record"].get("caseReferenceRef").is_none());
    }
    assert!(!h.capture.raw_lines().concat().contains("AP-2026"));

    // Without a journal there is no search.
    let sink = LimitedSink {
        capture: h.capture.clone(),
        remaining: 0,
    };
    let failing = h.open(sink).await;
    assert_eq!(
        search(&failing, Some("AP-2026-00017"), true, 10).await,
        refused("audit-unavailable")
    );
}

#[tokio::test]
async fn check_now_audits_the_caller_and_the_run_without_a_reason() {
    let h = harness().await;
    let operator = actor("operator", true);
    let (client, connection) = tokio_postgres::connect(&h.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    client
        .execute(
            &format!(
                "INSERT INTO {}.completion_waits(run_id,step,wait_key,timeout_at) VALUES ($1,'wait','synthetic-key',clock_timestamp()+interval '1 hour')",
                h.namespace
            ),
            &[&h.run],
        )
        .await
        .unwrap();
    let answer = h
        .store
        .check_now_owned(h.run, "wait", &operator)
        .await
        .unwrap();
    assert_eq!(answer.step, "wait");
    let entries = h.capture.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["schema"], AUDIT_SCHEMA);
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[1]["phase"], "response");
    assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
    assert_eq!(entries[0]["record"]["action"], "check-now");
    assert_eq!(entries[1]["record"]["action"], "check-now");
    assert_eq!(entries[1]["record"]["outcome"], "accepted");
    assert!(entries[0]["record"]["actorRef"].is_string());
    assert!(entries[0]["record"]["runRef"].is_string());
    assert!(
        entries[0]["record"].get("reasonCode").is_none()
            && entries[0]["record"].get("operatorReference").is_none()
            && entries[0]["record"].get("reasonRef").is_none(),
        "Check now takes no reason"
    );
    assert!(!entries[0].to_string().contains("synthetic-key"));

    h.capture.clear();
    let error = h
        .store
        .check_now_owned(h.run, "done", &operator)
        .await
        .unwrap_err();
    assert_eq!(error.code, "check-not-waiting");
    let entries = h.capture.entries();
    assert_eq!(entries.len(), 2, "a refused Check now is audited too");
    assert_eq!(entries[1]["record"]["outcome"], "unknown");
}

#[tokio::test]
async fn recovery_audit_requires_the_current_reason_record() {
    let h = harness().await;
    let owner = actor("owner", false);
    h.store
        .cancel_owned(
            h.run,
            &owner,
            &reason(CoordinatorReasonCode::RequestWithdrawn, Some(OPERATOR_REF)),
        )
        .await
        .unwrap();
    let v2_lines = h.capture.raw_lines();
    assert!(!v2_lines.is_empty());

    let v1_line = json!({
        "schema": "registry-coordinator/audit/v1",
        "eventId": "00000000-0000-4000-8000-000000000001",
        "time": "2026-01-01T00:00:00Z",
        "phase": "request",
        "posture": "production",
        "correlation": "legacy-corr-1",
        "record": {
            "action": "cancel",
            "actorRef": "actor-hash",
            "runRef": "run-hash",
            "reasonRef": "old-reason-hash",
        },
    })
    .to_string();

    assert!(
        parse_audit_entry(v1_line.as_bytes()).is_err_and(|error| error.code == "audit-unavailable")
    );

    let parsed_v2 = parse_audit_entry(v2_lines[0].as_bytes()).expect("v2 entry stays readable");
    assert_eq!(parsed_v2.schema, AUDIT_SCHEMA);
    assert_eq!(parsed_v2.record["reasonCode"], "request-withdrawn");
    assert_eq!(parsed_v2.record["operatorReference"], OPERATOR_REF);
    assert!(parsed_v2.record.get("reasonRef").is_none());
}

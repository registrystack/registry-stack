// SPDX-License-Identifier: Apache-2.0

//! The operator action layer against PostgreSQL: suspend, revoke, reinstate,
//! pending reinstatements and their approval, the status audit record each
//! change writes, and what the ledger and the audit never hold. Each test
//! runs in its own schema.

mod status_support;

use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};

use registry_evidence::audit::{EvidenceAuditLog, STATUS_AUDIT_SCHEMA};
use registry_evidence::config::AssuranceProfile;
use registry_evidence::status::{
    ApprovalOutcome, CaseReference, CredentialMembers, EntryStatus, OperatorAction, OperatorActor,
    OperatorChange, OperatorReport, PendingOutcome, Provenance, Refusal, SourceTime, StatusEntry,
    StatusError, StatusTarget, TransitionCause, TransitionOutcome, TransitionRequest, Unrecorded,
};
use registry_platform_audit::operator_reason::OperatorReference;
use serde_json::Value;
use status_support::{
    allocate_under, dump_schema, http_read, inspector, ledger, mapping_version, now, reason,
    revision, rows, subject, text, TestLedger,
};
use uuid::Uuid;

const AUDIT_KEY: &[u8] = b"status-operator-audit-key-32-bytes-minimum";
const OPERATOR_CANARY: &str = "OPS-CANARY-7731";
const SECOND_OPERATOR: &str = "OPS-CANARY-9902";
const CASE_CANARY: &str = "CASE-CANARY-4410";
const SELECTOR_CANARY: &str = "Selectorcanary-Mbeki-0417";
const OTHER_SELECTOR_CANARY: &str = "Selectorcanary-Okafor-0923";
/// The requirement every operator test allocates under: a URI, as a bundle
/// writes it and the audit contract requires of `requirement`.
const URI_REQUIREMENT: &str = "urn:example:requirement:practice-permit:v1";

/// An audit log over a fresh file, and the file's path.
async fn audit_log(directory: &Path) -> (EvidenceAuditLog, std::path::PathBuf) {
    let path = directory.join("audit.jsonl");
    let destination =
        registry_platform_audit::FileDestination::new(&path).expect("audit destination is valid");
    let audit = EvidenceAuditLog::initialize(
        registry_platform_audit::AuditDestination::File(destination),
        AUDIT_KEY.to_vec(),
        1,
        registry_platform_config::Posture::Production,
    )
    .await
    .expect("audit initializes");
    (audit, path)
}

fn stated(reference: &str) -> OperatorActor {
    OperatorActor::Stated {
        operator_reference: OperatorReference::parse(reference).unwrap(),
    }
}

fn change(action: OperatorAction, target: StatusTarget) -> OperatorChange {
    change_by(action, target, OPERATOR_CANARY)
}

fn change_by(action: OperatorAction, target: StatusTarget, operator: &str) -> OperatorChange {
    OperatorChange {
        action,
        target,
        actor: stated(operator),
        case_reference: CaseReference::new(CASE_CANARY).unwrap(),
        reason: reason("lost-device"),
    }
}

fn subject_target(value: &str) -> StatusTarget {
    subject_target_under(URI_REQUIREMENT, value)
}

fn subject_target_under(requirement_id: &str, value: &str) -> StatusTarget {
    StatusTarget::Subject {
        requirement_id: requirement_id.to_owned(),
        subjects: vec![subject(value)],
    }
}

async fn apply(
    ledger: &TestLedger,
    audit: &EvidenceAuditLog,
    change: &OperatorChange,
) -> OperatorReport {
    ledger
        .ledger
        .apply_operator_change(&ledger.reserved, audit, AssuranceProfile::Local, change)
        .await
        .expect("operator change runs")
}

async fn status_of(ledger: &TestLedger, entry: &StatusEntry) -> EntryStatus {
    ledger
        .ledger
        .entry_status(&ledger.reserved, entry)
        .await
        .unwrap()
}

async fn allocate(ledger: &TestLedger, selector: &str, count: usize) -> Vec<StatusEntry> {
    allocate_under(
        ledger,
        URI_REQUIREMENT,
        &subject(selector),
        http_read(now()),
        CredentialMembers::Unbound { count },
    )
    .await
    .into_iter()
    .map(|reference| reference.entry().clone())
    .collect()
}

fn report(
    action: &'static str,
    matched: usize,
    changed: usize,
    unchanged: usize,
) -> OperatorReport {
    OperatorReport {
        action,
        matched,
        changed,
        unchanged,
        refused: Default::default(),
    }
}

fn hook(source_revision: i64) -> Provenance {
    Provenance::Hook {
        mapping_version: mapping_version(1),
        event_id: text(&Uuid::new_v4().to_string()),
        revision: revision(source_revision),
        package_revision: text(
            "sha256:0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0",
        ),
        source: text("urn:example:registry"),
    }
}

fn hook_request(entry: &StatusEntry, to: EntryStatus, source_revision: i64) -> TransitionRequest {
    TransitionRequest {
        entry: entry.clone(),
        to,
        reason: reason("source-change"),
        provenance: hook(source_revision),
        source_time: Some(SourceTime::new(now())),
    }
}

async fn register_mapping(ledger: &TestLedger) {
    ledger
        .ledger
        .register_mapping_version(&ledger.reserved, mapping_version(1))
        .await
        .unwrap();
}

/// Suspend `entry` by a hook at `suspended_at`, then raise the pending
/// reinstatement a hook lifting it at `lifted_at` asks for.
async fn raise_pending(
    ledger: &TestLedger,
    entry: &StatusEntry,
    suspended_at: i64,
    lifted_at: i64,
) {
    let suspended = ledger
        .ledger
        .apply_transition(
            &ledger.reserved,
            &hook_request(entry, EntryStatus::Suspended, suspended_at),
        )
        .await
        .unwrap();
    assert!(matches!(suspended, TransitionOutcome::Applied { .. }));
    let lift = hook_request(entry, EntryStatus::Valid, lifted_at);
    assert_eq!(
        ledger
            .ledger
            .apply_transition(&ledger.reserved, &lift)
            .await
            .unwrap(),
        TransitionOutcome::Refused(Refusal::RaisePendingReinstatement)
    );
    assert!(matches!(
        ledger
            .ledger
            .raise_pending_reinstatement(&ledger.reserved, &lift, &Unrecorded)
            .await
            .unwrap(),
        PendingOutcome::Raised { .. }
    ));
}

async fn pending_rows(ledger: &TestLedger) -> Vec<Value> {
    rows(&inspector().await, &ledger.schema, "pending_reinstatements").await
}

#[tokio::test]
async fn an_operator_suspends_and_reinstates_by_entry() {
    let ledger = ledger().await;
    let directory = tempfile::tempdir().unwrap();
    let (audit, _) = audit_log(directory.path()).await;
    let entries = allocate(&ledger, SELECTOR_CANARY, 1).await;
    let target = StatusTarget::Entry(entries[0].clone());

    let suspended = apply(
        &ledger,
        &audit,
        &change(OperatorAction::Suspend, target.clone()),
    )
    .await;
    assert_eq!(suspended, report("suspend", 1, 1, 0));
    assert_eq!(
        status_of(&ledger, &entries[0]).await,
        EntryStatus::Suspended
    );
    let again = apply(
        &ledger,
        &audit,
        &change(OperatorAction::Suspend, target.clone()),
    )
    .await;
    assert_eq!(again, report("suspend", 1, 0, 1));

    let reinstated = apply(&ledger, &audit, &change(OperatorAction::Reinstate, target)).await;
    assert_eq!(reinstated, report("reinstate", 1, 1, 0));
    assert!(reinstated.succeeded());
    assert_eq!(status_of(&ledger, &entries[0]).await, EntryStatus::Valid);
}

#[tokio::test]
async fn an_operator_suspends_and_reinstates_every_live_entry_of_a_subject() {
    let ledger = ledger().await;
    let directory = tempfile::tempdir().unwrap();
    let (audit, _) = audit_log(directory.path()).await;
    let named = allocate(&ledger, SELECTOR_CANARY, 2).await;
    let other = allocate(&ledger, OTHER_SELECTOR_CANARY, 1).await;

    let suspended = apply(
        &ledger,
        &audit,
        &change(OperatorAction::Suspend, subject_target(SELECTOR_CANARY)),
    )
    .await;
    assert_eq!(suspended, report("suspend", 2, 2, 0));
    for entry in &named {
        assert_eq!(status_of(&ledger, entry).await, EntryStatus::Suspended);
    }
    assert_eq!(status_of(&ledger, &other[0]).await, EntryStatus::Valid);

    let reinstated = apply(
        &ledger,
        &audit,
        &change(OperatorAction::Reinstate, subject_target(SELECTOR_CANARY)),
    )
    .await;
    assert_eq!(reinstated, report("reinstate", 2, 2, 0));
    for entry in &named {
        assert_eq!(status_of(&ledger, entry).await, EntryStatus::Valid);
    }

    // A subject with no entry for the requirement names nothing.
    let nobody = apply(
        &ledger,
        &audit,
        &change(OperatorAction::Suspend, subject_target("Nobody-issued")),
    )
    .await;
    assert_eq!(nobody, report("suspend", 0, 0, 0));
    assert!(!nobody.succeeded());
}

#[tokio::test]
async fn revocation_is_terminal_and_a_later_reinstatement_is_refused_with_a_stable_reason() {
    let ledger = ledger().await;
    let directory = tempfile::tempdir().unwrap();
    let (audit, audit_path) = audit_log(directory.path()).await;
    let entries = allocate(&ledger, SELECTOR_CANARY, 1).await;
    let target = StatusTarget::Entry(entries[0].clone());

    assert_eq!(
        apply(
            &ledger,
            &audit,
            &change(OperatorAction::Revoke, target.clone())
        )
        .await,
        report("revoke", 1, 1, 0)
    );
    for action in [OperatorAction::Reinstate, OperatorAction::Suspend] {
        let refused = apply(&ledger, &audit, &change(action, target.clone())).await;
        assert_eq!(refused.refused.get("revoked"), Some(&1), "{action:?}");
        assert_eq!(refused.changed, 0);
        assert!(!refused.succeeded());
    }
    assert_eq!(status_of(&ledger, &entries[0]).await, EntryStatus::Invalid);
    let outcomes: Vec<String> = status_records(&audit_path)
        .iter()
        .map(|record| record["outcome"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        outcomes,
        ["applied", "refused-terminal", "refused-terminal"]
    );

    // An entry the ledger never allocated is refused by name, not an error.
    let unknown = StatusTarget::Entry(StatusEntry::new(entries[0].list_id().clone(), 999_999));
    let refused = apply(&ledger, &audit, &change(OperatorAction::Suspend, unknown)).await;
    assert_eq!(refused.refused.get("unknown-entry"), Some(&1));
}

#[tokio::test]
async fn a_pending_reinstatement_is_listed_and_approved_by_an_operator() {
    let ledger = ledger().await;
    register_mapping(&ledger).await;
    let directory = tempfile::tempdir().unwrap();
    let (audit, audit_path) = audit_log(directory.path()).await;
    let entries = allocate(&ledger, SELECTOR_CANARY, 1).await;
    raise_pending(&ledger, &entries[0], 1, 2).await;

    let listed = ledger
        .ledger
        .pending_report(&ledger.reserved, None)
        .await
        .unwrap();
    assert_eq!(listed.pending.len(), 1);
    let item = &listed.pending[0];
    assert_eq!(
        item.entry,
        format!("{}/{}", entries[0].list_id(), entries[0].idx())
    );
    assert_eq!(item.requirement, URI_REQUIREMENT);
    assert_eq!(item.cause, "hook");
    assert_eq!(item.source_revision, Some(2));
    // The listing filtered to the subject shows the same row; another
    // subject's filter shows none.
    for (selector, expected) in [(SELECTOR_CANARY, 1), (OTHER_SELECTOR_CANARY, 0)] {
        let filtered = ledger
            .ledger
            .pending_report(&ledger.reserved, Some(&subject_target(selector)))
            .await
            .unwrap();
        assert_eq!(filtered.pending.len(), expected);
    }

    let approved = apply(
        &ledger,
        &audit,
        &change_by(
            OperatorAction::Approve,
            subject_target(SELECTOR_CANARY),
            SECOND_OPERATOR,
        ),
    )
    .await;
    assert_eq!(approved, report("approve", 1, 1, 0));
    assert_eq!(status_of(&ledger, &entries[0]).await, EntryStatus::Valid);
    let pending = pending_rows(&ledger).await;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["closed_by"], "reinstated");
    assert!(pending[0]["closing_transition_id"].is_string());
    assert!(ledger
        .ledger
        .pending_report(&ledger.reserved, None)
        .await
        .unwrap()
        .pending
        .is_empty());

    // Nothing is pending any more, so a second approval is refused.
    let again = apply(
        &ledger,
        &audit,
        &change(
            OperatorAction::Approve,
            StatusTarget::Entry(entries[0].clone()),
        ),
    )
    .await;
    assert_eq!(again.refused.get("not-pending"), Some(&1));

    let records = status_records(&audit_path);
    assert_eq!(records.len(), 1, "only the approval changed status");
    assert_eq!(records[0]["event"], "reinstatement-approval");
    assert_eq!(records[0]["from"], "suspended");
    assert_eq!(records[0]["to"], "valid");
}

#[tokio::test]
async fn a_pending_reinstatement_is_raised_once_and_only_for_a_suspended_entry() {
    let ledger = ledger().await;
    register_mapping(&ledger).await;
    let entries = allocate(&ledger, SELECTOR_CANARY, 2).await;
    raise_pending(&ledger, &entries[0], 1, 2).await;
    let lift = hook_request(&entries[0], EntryStatus::Valid, 3);
    assert!(matches!(
        ledger
            .ledger
            .raise_pending_reinstatement(&ledger.reserved, &lift, &Unrecorded)
            .await
            .unwrap(),
        PendingOutcome::AlreadyPending { .. }
    ));
    let valid = hook_request(&entries[1], EntryStatus::Valid, 3);
    assert_eq!(
        ledger
            .ledger
            .raise_pending_reinstatement(&ledger.reserved, &valid, &Unrecorded)
            .await
            .unwrap(),
        PendingOutcome::NotSuspended(EntryStatus::Valid)
    );
    let operator = TransitionRequest {
        entry: entries[0].clone(),
        to: EntryStatus::Valid,
        reason: reason("lost-device"),
        provenance: Provenance::Operator {
            principals: vec![text("operator-a")],
            case_reference: text("case-1"),
        },
        source_time: None,
    };
    assert!(matches!(
        ledger
            .ledger
            .raise_pending_reinstatement(&ledger.reserved, &operator, &Unrecorded)
            .await,
        Err(StatusError::InvalidInput(_))
    ));
    assert_eq!(pending_rows(&ledger).await.len(), 1);
}

#[tokio::test]
async fn a_later_revocation_closes_the_open_pending_reinstatement() {
    let ledger = ledger().await;
    register_mapping(&ledger).await;
    let directory = tempfile::tempdir().unwrap();
    let (audit, _) = audit_log(directory.path()).await;
    let entries = allocate(&ledger, SELECTOR_CANARY, 1).await;
    raise_pending(&ledger, &entries[0], 1, 2).await;

    apply(
        &ledger,
        &audit,
        &change(
            OperatorAction::Revoke,
            StatusTarget::Entry(entries[0].clone()),
        ),
    )
    .await;
    let pending = pending_rows(&ledger).await;
    assert_eq!(pending[0]["closed_by"], "revoked");
    let approved = apply(
        &ledger,
        &audit,
        &change(
            OperatorAction::Approve,
            StatusTarget::Entry(entries[0].clone()),
        ),
    )
    .await;
    assert_eq!(approved.refused.get("not-pending"), Some(&1));
    assert_eq!(status_of(&ledger, &entries[0]).await, EntryStatus::Invalid);
}

#[tokio::test]
async fn only_a_newer_suspension_closes_the_open_pending_reinstatement() {
    let ledger = ledger().await;
    register_mapping(&ledger).await;
    let directory = tempfile::tempdir().unwrap();
    let (audit, _) = audit_log(directory.path()).await;
    let entries = allocate(&ledger, SELECTOR_CANARY, 2).await;
    raise_pending(&ledger, &entries[0], 1, 3).await;

    // A suspension at revision 2 predates the source change behind the
    // pending reinstatement, so the row stays open.
    let older = ledger
        .ledger
        .apply_transition(
            &ledger.reserved,
            &hook_request(&entries[0], EntryStatus::Suspended, 2),
        )
        .await
        .unwrap();
    assert_eq!(older, TransitionOutcome::Unchanged(EntryStatus::Suspended));
    assert!(pending_rows(&ledger).await[0]["closed_at"].is_null());

    // A suspension at revision 4 is newer: it closes the row.
    ledger
        .ledger
        .apply_transition(
            &ledger.reserved,
            &hook_request(&entries[0], EntryStatus::Suspended, 4),
        )
        .await
        .unwrap();
    let pending = pending_rows(&ledger).await;
    assert_eq!(pending[0]["closed_by"], "suspended");
    assert!(pending[0]["closing_transition_id"].is_null());

    // An operator's suspension carries no revision and closes the row too.
    raise_pending(&ledger, &entries[1], 1, 9).await;
    apply(
        &ledger,
        &audit,
        &change(
            OperatorAction::Suspend,
            StatusTarget::Entry(entries[1].clone()),
        ),
    )
    .await;
    let pending = pending_rows(&ledger).await;
    assert!(pending.iter().all(|row| row["closed_by"] == "suspended"));
}

/// The transitions row an operator change writes and the row the hook path
/// writes for the same move, apart from their cause and actor columns.
async fn transitions_rows_for(
    moves: &[(EntryStatus, EntryStatus)],
    by_operator: bool,
) -> Vec<Value> {
    let ledger = ledger().await;
    register_mapping(&ledger).await;
    let directory = tempfile::tempdir().unwrap();
    let (audit, _) = audit_log(directory.path()).await;
    let entries = allocate(&ledger, SELECTOR_CANARY, 1).await;
    let target = StatusTarget::Entry(entries[0].clone());
    for (step, (_, to)) in moves.iter().enumerate() {
        if by_operator {
            let action = match to {
                EntryStatus::Suspended => OperatorAction::Suspend,
                EntryStatus::Invalid => OperatorAction::Revoke,
                EntryStatus::Valid => OperatorAction::Reinstate,
            };
            let mut operator_change = change(action, target.clone());
            operator_change.reason = reason("source-change");
            assert_eq!(apply(&ledger, &audit, &operator_change).await.changed, 1);
        } else {
            let request = hook_request(&entries[0], *to, i64::try_from(step).unwrap() + 1);
            assert!(matches!(
                ledger
                    .ledger
                    .apply_transition(&ledger.reserved, &request)
                    .await
                    .unwrap(),
                TransitionOutcome::Applied { .. }
            ));
        }
    }
    let actor_columns = [
        "transition_id",
        "list_id",
        "idx",
        "occurred_at",
        "cause",
        "mapping_version",
        "event_id",
        "source_revision",
        "package_revision",
        "event_source",
        "operator_principals",
        "case_reference",
        "run_id",
        "extract_digest",
    ];
    let mut transitions = rows(&inspector().await, &ledger.schema, "transitions").await;
    transitions.sort_by_key(|row| row["occurred_at"].as_str().unwrap().to_owned());
    transitions
        .into_iter()
        .map(|mut row| {
            for column in actor_columns {
                row.as_object_mut().unwrap().remove(column);
            }
            row
        })
        .collect()
}

async fn assert_same_rows(moves: &[(EntryStatus, EntryStatus)]) {
    let operator = transitions_rows_for(moves, true).await;
    let hook = transitions_rows_for(moves, false).await;
    assert_eq!(operator.len(), moves.len());
    assert_eq!(operator, hook);
}

#[tokio::test]
async fn a_suspension_by_an_operator_writes_the_row_a_hook_writes() {
    assert_same_rows(&[(EntryStatus::Valid, EntryStatus::Suspended)]).await;
}

#[tokio::test]
async fn a_revocation_by_an_operator_writes_the_row_a_hook_writes() {
    assert_same_rows(&[(EntryStatus::Valid, EntryStatus::Invalid)]).await;
}

#[tokio::test]
async fn a_revocation_of_a_suspension_by_an_operator_writes_the_rows_a_hook_writes() {
    assert_same_rows(&[
        (EntryStatus::Valid, EntryStatus::Suspended),
        (EntryStatus::Suspended, EntryStatus::Invalid),
    ])
    .await;
}

#[tokio::test]
async fn an_approved_reinstatement_writes_the_row_a_direct_reinstatement_writes() {
    // Only an operator moves SUSPENDED to VALID, so the approval of a
    // hook's pending reinstatement is compared with a direct one.
    let direct = transitions_rows_for(
        &[
            (EntryStatus::Valid, EntryStatus::Suspended),
            (EntryStatus::Suspended, EntryStatus::Valid),
        ],
        true,
    )
    .await;
    let ledger = ledger().await;
    register_mapping(&ledger).await;
    let directory = tempfile::tempdir().unwrap();
    let (audit, _) = audit_log(directory.path()).await;
    let entries = allocate(&ledger, SELECTOR_CANARY, 1).await;
    let target = StatusTarget::Entry(entries[0].clone());
    let mut suspend = change(OperatorAction::Suspend, target.clone());
    suspend.reason = reason("source-change");
    apply(&ledger, &audit, &suspend).await;
    let lift = hook_request(&entries[0], EntryStatus::Valid, 1);
    ledger
        .ledger
        .raise_pending_reinstatement(&ledger.reserved, &lift, &Unrecorded)
        .await
        .unwrap();
    let mut approve = change(OperatorAction::Approve, target);
    approve.reason = reason("source-change");
    assert_eq!(apply(&ledger, &audit, &approve).await.changed, 1);
    let mut approved = rows(&inspector().await, &ledger.schema, "transitions").await;
    approved.sort_by_key(|row| row["occurred_at"].as_str().unwrap().to_owned());
    let approved: Vec<Value> = approved
        .into_iter()
        .map(|mut row| {
            for column in [
                "transition_id",
                "list_id",
                "idx",
                "occurred_at",
                "operator_principals",
                "case_reference",
                "cause",
                "mapping_version",
                "event_id",
                "source_revision",
                "package_revision",
                "event_source",
                "run_id",
                "extract_digest",
            ] {
                row.as_object_mut().unwrap().remove(column);
            }
            row
        })
        .collect();
    assert_eq!(approved, direct);
}

#[tokio::test]
async fn approval_takes_an_operator_and_reconciliation_has_no_path_to_valid() {
    // The reconciliation run is not built yet. What the ledger enforces for
    // it today: it never moves an entry towards VALID, and it can neither
    // approve a pending reinstatement nor act through the operator layer,
    // which always writes operator provenance.
    let ledger = ledger().await;
    register_mapping(&ledger).await;
    let entries = allocate(&ledger, SELECTOR_CANARY, 1).await;
    raise_pending(&ledger, &entries[0], 1, 2).await;
    let reconciliation = Provenance::Reconciliation {
        mapping_version: mapping_version(1),
        run_id: Uuid::new_v4(),
        extract_digest: [0x3c; 32],
        revision: Some(revision(5)),
    };
    assert!(matches!(
        ledger
            .ledger
            .approve_pending_reinstatement(
                &ledger.reserved,
                &entries[0],
                &reason("source-change"),
                &reconciliation,
                &Unrecorded,
            )
            .await,
        Err(StatusError::InvalidInput(_))
    ));
    let lift = TransitionRequest {
        entry: entries[0].clone(),
        to: EntryStatus::Valid,
        reason: reason("source-change"),
        provenance: reconciliation,
        source_time: Some(SourceTime::new(now())),
    };
    assert_eq!(
        ledger
            .ledger
            .apply_transition(&ledger.reserved, &lift)
            .await
            .unwrap(),
        TransitionOutcome::Refused(Refusal::RaisePendingReinstatement)
    );
    assert_eq!(
        status_of(&ledger, &entries[0]).await,
        EntryStatus::Suspended
    );
    let causes: Vec<Value> = rows(&inspector().await, &ledger.schema, "transitions")
        .await
        .into_iter()
        .map(|row| row["cause"].clone())
        .collect();
    assert!(!causes.contains(&Value::from(TransitionCause::Reconciliation.as_str())));
    assert!(matches!(
        ledger
            .ledger
            .approve_pending_reinstatement(
                &ledger.reserved,
                &entries[0],
                &reason("source-change"),
                &Provenance::Operator {
                    principals: vec![text("operator-a")],
                    case_reference: text("case-1"),
                },
                &Unrecorded,
            )
            .await
            .unwrap(),
        ApprovalOutcome::Decided {
            outcome: TransitionOutcome::Applied { .. },
            ..
        }
    ));
}

/// Every status record in an audit file.
fn status_records(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit line is JSON"))
        .filter(|line| line["schema"] == STATUS_AUDIT_SCHEMA)
        .map(|line| line["record"].clone())
        .collect()
}

#[allow(
    clippy::disallowed_methods,
    reason = "the test reads the published audit contract to validate records against it; it reads no operator configuration"
)]
fn status_audit_validator() -> jsonschema::JSONSchema {
    let schema: serde_norway::Value = serde_norway::from_slice(include_bytes!(
        "../../../products/evidence/contracts/status-audit-event.schema.yaml"
    ))
    .expect("status audit contract is YAML");
    let schema = serde_json::to_value(schema).expect("status audit contract converts to JSON");
    jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .should_validate_formats(true)
        .compile(&schema)
        .expect("status audit contract compiles")
}

/// A log writer that keeps every line in memory.
#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLogs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Every form a canary could be stored in: as written, lower-cased, and as
/// lower-case hex of its bytes.
fn forms(canary: &str) -> Vec<String> {
    let hex: String = canary.bytes().map(|byte| format!("{byte:02x}")).collect();
    vec![canary.to_owned(), canary.to_lowercase(), hex]
}

#[tokio::test]
async fn operator_changes_are_audited_with_keyed_references_and_store_no_raw_value() {
    let logs = CapturedLogs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // The sentinel proves the capture sees this test's events, so a clean
    // search below means the changes logged no canary.
    tracing::warn!("status operator log capture sentinel");

    let ledger = ledger().await;
    register_mapping(&ledger).await;
    let directory = tempfile::tempdir().unwrap();
    let (audit, audit_path) = audit_log(directory.path()).await;
    let entries: Vec<StatusEntry> = allocate_under(
        &ledger,
        URI_REQUIREMENT,
        &subject(SELECTOR_CANARY),
        http_read(now()),
        CredentialMembers::Unbound { count: 2 },
    )
    .await
    .into_iter()
    .map(|reference| reference.entry().clone())
    .collect();
    let journey = [
        OperatorAction::Suspend,
        OperatorAction::Reinstate,
        OperatorAction::Suspend,
    ];
    for action in journey {
        apply(
            &ledger,
            &audit,
            &change(
                action,
                subject_target_under(URI_REQUIREMENT, SELECTOR_CANARY),
            ),
        )
        .await;
    }
    let lift = hook_request(&entries[0], EntryStatus::Valid, 1);
    ledger
        .ledger
        .raise_pending_reinstatement(&ledger.reserved, &lift, &Unrecorded)
        .await
        .unwrap();
    apply(
        &ledger,
        &audit,
        &change_by(
            OperatorAction::Approve,
            subject_target_under(URI_REQUIREMENT, SELECTOR_CANARY),
            SECOND_OPERATOR,
        ),
    )
    .await;
    apply(
        &ledger,
        &audit,
        &change(
            OperatorAction::Revoke,
            subject_target_under(URI_REQUIREMENT, SELECTOR_CANARY),
        ),
    )
    .await;

    let records = status_records(&audit_path);
    // Two entries through suspend, reinstate, suspend and revoke, and one
    // approval: the second entry has no pending reinstatement.
    assert_eq!(records.len(), 9);
    let validator = status_audit_validator();
    let keyed = |value: &Value| {
        let text = value.as_str().unwrap();
        let digest = text.strip_prefix("hmac-sha256:v1:").unwrap();
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    };
    let mut operators = std::collections::BTreeSet::new();
    for record in &records {
        let errors: Vec<String> = match validator.validate(record) {
            Ok(()) => Vec::new(),
            Err(errors) => errors.map(|error| error.to_string()).collect(),
        };
        assert!(errors.is_empty(), "{record}: {errors:?}");
        assert_eq!(record["cause"], "operator");
        assert_eq!(record["requirement"], URI_REQUIREMENT);
        assert_eq!(record["assuranceProfile"], "local");
        keyed(&record["entryReference"]);
        keyed(&record["operator"]);
        operators.insert(record["operator"].as_str().unwrap().to_owned());
    }
    // One keyed reference per operator, the same across changes.
    assert_eq!(operators.len(), 2);
    let approval = records
        .iter()
        .find(|record| record["event"] == "reinstatement-approval")
        .expect("the approval is recorded");
    assert_eq!(approval["outcome"], "applied");

    let mut canaries = Vec::new();
    for canary in [
        SELECTOR_CANARY,
        OPERATOR_CANARY,
        SECOND_OPERATOR,
        CASE_CANARY,
    ] {
        canaries.extend(forms(canary));
    }
    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let ledger_text: String = dump_schema(&inspector().await, &ledger.schema)
        .await
        .into_iter()
        .map(|row| format!("{}\n{}\n", row.text, row.json))
        .collect();
    let mut stdout = std::io::stdout();
    let log_text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    writeln!(stdout, "captured {} log bytes", log_text.len()).unwrap();
    assert!(log_text.contains("status operator log capture sentinel"));
    for (place, text) in [
        ("audit", &audit_text),
        ("ledger", &ledger_text),
        ("logs", &log_text),
    ] {
        for canary in &canaries {
            assert!(
                !text.contains(canary.as_str()),
                "the {place} holds {canary}"
            );
        }
    }
    // The ledger stores the keyed operator and case references.
    let transitions = rows(&inspector().await, &ledger.schema, "transitions").await;
    for row in &transitions {
        assert!(row["case_reference"]
            .as_str()
            .unwrap()
            .starts_with("hmac-sha256:v1:"));
        for principal in row["operator_principals"].as_array().unwrap() {
            assert!(principal.as_str().unwrap().starts_with("hmac-sha256:v1:"));
        }
    }
}

/// An audit line sink that refuses every write.
struct RefusingSink;

impl std::io::Write for RefusingSink {
    fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("refused"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("refused"))
    }
}

#[tokio::test]
async fn a_change_whose_audit_record_cannot_be_written_does_not_happen() {
    let ledger = ledger().await;
    let directory = tempfile::tempdir().unwrap();
    let (audit, _) = audit_log(directory.path()).await;
    let entries = allocate(&ledger, SELECTOR_CANARY, 1).await;
    // A refusing line sink stands in for a full or failed audit destination.
    let refusing = registry_platform_audit::AuditWriter::from_line_sink(
        Box::new(RefusingSink),
        registry_platform_config::Posture::Production,
    );
    drop(audit);
    let audit = EvidenceAuditLog::with_writer(refusing, AUDIT_KEY.to_vec(), 1).unwrap();
    let error = ledger
        .ledger
        .apply_operator_change(
            &ledger.reserved,
            &audit,
            AssuranceProfile::Local,
            &change(
                OperatorAction::Suspend,
                StatusTarget::Entry(entries[0].clone()),
            ),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, StatusError::RecordRefused));
    assert_eq!(status_of(&ledger, &entries[0]).await, EntryStatus::Valid);
    assert!(rows(&inspector().await, &ledger.schema, "transitions")
        .await
        .is_empty());
}

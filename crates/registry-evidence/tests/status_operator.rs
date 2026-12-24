// SPDX-License-Identifier: Apache-2.0

//! The operator action layer against PostgreSQL: suspend, revoke, reinstate,
//! the pending reinstatements read from observations, the status audit
//! record each change writes, and what the ledger and the audit never hold.
//! Each test runs in its own schema.

mod status_support;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::TimeDelta;
use registry_evidence::audit::{EvidenceAuditLog, STATUS_AUDIT_SCHEMA};
use registry_evidence::config::AssuranceProfile;
use registry_evidence::status::{
    CaseReference, CredentialMembers, EntryStatus, ListPolicy, Observation, OperatorAction,
    OperatorActor, OperatorChange, OperatorReport, PendingItem, Provenance, Refusal, SourceTime,
    StatusEntry, StatusError, StatusTarget, TransitionCause, TransitionOutcome, TransitionRequest,
};
use registry_platform_audit::operator_reason::OperatorReference;
use serde_json::Value;
use status_support::{
    allocate_under, dump_schema, holder_digest_keys, http_read, inspector,
    leave_entries_under_the_first_key, ledger, ledger_with, mapping_version, now, promoted_ledger,
    pseudonym_keys, reason, revision, rows, subject, text, TestLedger,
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
        .register_mapping_version(&ledger.reserved, mapping_version(1), &[])
        .await
        .unwrap();
}

/// Suspend `entry` by a hook reflecting `source_revision`.
async fn hook_suspend(ledger: &TestLedger, entry: &StatusEntry, source_revision: i64) {
    let suspended = ledger
        .ledger
        .apply_transition(
            &ledger.reserved,
            &hook_request(entry, EntryStatus::Suspended, source_revision),
        )
        .await
        .unwrap();
    assert!(matches!(suspended, TransitionOutcome::Applied { .. }));
}

/// Record what hook intake records: the latest mapped status of the
/// subject `selector` names, at `source_revision`, captured at `captured_at`.
async fn observe(
    ledger: &TestLedger,
    selector: &str,
    status: EntryStatus,
    source_revision: i64,
    captured_at: chrono::DateTime<chrono::Utc>,
) {
    ledger
        .ledger
        .record_observation(
            &ledger.reserved,
            URI_REQUIREMENT,
            &subject(selector),
            &Observation {
                status,
                revision: revision(source_revision),
                captured_at,
                mapping_version: mapping_version(1),
            },
        )
        .await
        .unwrap();
}

/// The entries the pending list names.
async fn pending(ledger: &TestLedger) -> Vec<String> {
    ledger
        .ledger
        .pending_report(&ledger.reserved, None)
        .await
        .unwrap()
        .pending
        .into_iter()
        .map(|item| item.entry)
        .collect()
}

fn named(entry: &StatusEntry) -> String {
    format!("{}/{}", entry.list_id(), entry.idx())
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
async fn a_suspended_entry_whose_source_says_valid_is_pending_until_an_operator_reinstates_it() {
    let ledger = ledger().await;
    register_mapping(&ledger).await;
    let directory = tempfile::tempdir().unwrap();
    let (audit, _) = audit_log(directory.path()).await;
    let entries = allocate(&ledger, SELECTOR_CANARY, 2).await;
    let other = allocate(&ledger, OTHER_SELECTOR_CANARY, 1).await;
    hook_suspend(&ledger, &entries[0], 1).await;
    hook_suspend(&ledger, &other[0], 1).await;
    // The source lifts the suspension: the hook path refuses the move and
    // records the observation, which is all the pending list reads.
    assert_eq!(
        ledger
            .ledger
            .apply_transition(
                &ledger.reserved,
                &hook_request(&entries[0], EntryStatus::Valid, 2)
            )
            .await
            .unwrap(),
        TransitionOutcome::Refused(Refusal::RaisePendingReinstatement)
    );
    let observed_at = now();
    observe(&ledger, SELECTOR_CANARY, EntryStatus::Valid, 2, observed_at).await;

    // Only the suspended entry of the subject whose source says VALID.
    let listed = ledger
        .ledger
        .pending_report(&ledger.reserved, None)
        .await
        .unwrap();
    assert_eq!(
        listed.pending,
        [PendingItem {
            entry: named(&entries[0]),
            requirement: URI_REQUIREMENT.to_owned(),
            source_revision: 2,
            observed_at: observed_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        }]
    );
    let serialized = serde_json::to_string(&listed).unwrap();
    assert!(!serialized.contains(SELECTOR_CANARY));
    for (selector, expected) in [
        (SELECTOR_CANARY, vec![named(&entries[0])]),
        (OTHER_SELECTOR_CANARY, Vec::new()),
    ] {
        let filtered: Vec<String> = ledger
            .ledger
            .pending_report(&ledger.reserved, Some(&subject_target(selector)))
            .await
            .unwrap()
            .pending
            .into_iter()
            .map(|item| item.entry)
            .collect();
        assert_eq!(filtered, expected);
    }

    // Reinstating is the approval; the entry is then no longer pending.
    assert_eq!(
        apply(
            &ledger,
            &audit,
            &change(
                OperatorAction::Reinstate,
                StatusTarget::Entry(entries[0].clone())
            ),
        )
        .await,
        report("reinstate", 1, 1, 0)
    );
    assert!(pending(&ledger).await.is_empty());
}

#[tokio::test]
async fn only_a_valid_observation_newer_than_the_suspension_is_pending() {
    let ledger = ledger().await;
    register_mapping(&ledger).await;
    let directory = tempfile::tempdir().unwrap();
    let (audit, _) = audit_log(directory.path()).await;
    let entries = allocate(&ledger, SELECTOR_CANARY, 1).await;
    let entry = &entries[0];

    // A mapped suspension: the source revision decides.
    hook_suspend(&ledger, entry, 3).await;
    observe(&ledger, SELECTOR_CANARY, EntryStatus::Valid, 3, now()).await;
    assert!(
        pending(&ledger).await.is_empty(),
        "the suspension's revision"
    );
    observe(&ledger, SELECTOR_CANARY, EntryStatus::Suspended, 4, now()).await;
    assert!(pending(&ledger).await.is_empty(), "not valid");
    observe(&ledger, SELECTOR_CANARY, EntryStatus::Valid, 5, now()).await;
    assert_eq!(pending(&ledger).await, [named(entry)]);

    // An operator's suspension: the time decides, so an observation the
    // operator suspended over is not pending again.
    apply(
        &ledger,
        &audit,
        &change(
            OperatorAction::Reinstate,
            StatusTarget::Entry(entry.clone()),
        ),
    )
    .await;
    apply(
        &ledger,
        &audit,
        &change(OperatorAction::Suspend, StatusTarget::Entry(entry.clone())),
    )
    .await;
    assert!(pending(&ledger).await.is_empty(), "observed before");
    observe(
        &ledger,
        SELECTOR_CANARY,
        EntryStatus::Valid,
        6,
        now() + TimeDelta::minutes(1),
    )
    .await;
    assert_eq!(pending(&ledger).await, [named(entry)]);

    // A revoked entry is never pending.
    apply(
        &ledger,
        &audit,
        &change(OperatorAction::Revoke, StatusTarget::Entry(entry.clone())),
    )
    .await;
    assert!(pending(&ledger).await.is_empty(), "revoked");
}

/// The key versions the stored allocations were keyed under, by entry.
async fn allocation_key_versions(ledger: &TestLedger) -> BTreeMap<String, i64> {
    rows(&inspector().await, &ledger.schema, "allocations")
        .await
        .into_iter()
        .map(|row| {
            (
                format!("{}/{}", row["list_id"].as_str().unwrap(), row["idx"]),
                row["pseudonym_key_version"].as_i64().unwrap(),
            )
        })
        .collect()
}

/// The same ledger after its pseudonym key was rotated: the promoted key is
/// current and the key every earlier row was written under is retained.
async fn rotated(ledger: TestLedger) -> TestLedger {
    TestLedger {
        ledger: promoted_ledger(&ledger).await,
        ..ledger
    }
}

#[tokio::test]
async fn an_entry_suspended_under_a_retained_key_is_pending_once_its_source_says_valid() {
    let ledger = ledger().await;
    register_mapping(&ledger).await;
    let entries = allocate(&ledger, SELECTOR_CANARY, 2).await;
    let other = allocate(&ledger, OTHER_SELECTOR_CANARY, 1).await;
    let elsewhere = allocate_under(
        &ledger,
        "urn:example:requirement:residence:v1",
        &subject(SELECTOR_CANARY),
        http_read(now()),
        CredentialMembers::Unbound { count: 1 },
    )
    .await;
    observe(&ledger, SELECTOR_CANARY, EntryStatus::Suspended, 2, now()).await;
    hook_suspend(&ledger, &entries[0], 2).await;
    hook_suspend(&ledger, &other[0], 2).await;

    let ledger = rotated(ledger).await;
    assert!(pending(&ledger).await.is_empty(), "nothing said valid yet");
    observe(&ledger, SELECTOR_CANARY, EntryStatus::Valid, 3, now()).await;

    assert_eq!(pending(&ledger).await, [named(&entries[0])]);
    // Only the observed subject's entries of the observed requirement moved
    // to the current key, and none of them changed its status.
    assert_eq!(
        allocation_key_versions(&ledger).await,
        BTreeMap::from([
            (named(&entries[0]), 2),
            (named(&entries[1]), 2),
            (named(&other[0]), 1),
            (named(elsewhere[0].entry()), 1),
        ])
    );
    assert_eq!(
        status_of(&ledger, &entries[0]).await,
        EntryStatus::Suspended
    );
    assert_eq!(status_of(&ledger, &entries[1]).await, EntryStatus::Valid);
    for row in dump_schema(&inspector().await, &ledger.schema).await {
        assert!(!row.text.contains(SELECTOR_CANARY), "{}", row.table);
    }
}

/// An earlier release recorded observations under the current key and left
/// the entries under the retained one. The source repeating itself, as each
/// reconciliation run does, is enough to find them; an entry whose latest
/// observation is itself under the retained key already matches it and stays.
#[tokio::test]
async fn a_repeated_observation_finds_an_entry_a_rotation_left_behind() {
    let ledger = ledger().await;
    register_mapping(&ledger).await;
    let entry = &allocate(&ledger, SELECTOR_CANARY, 1).await[0];
    let settled = &allocate(&ledger, OTHER_SELECTOR_CANARY, 1).await[0];
    hook_suspend(&ledger, entry, 1).await;
    hook_suspend(&ledger, settled, 1).await;
    observe(&ledger, OTHER_SELECTOR_CANARY, EntryStatus::Valid, 2, now()).await;

    let ledger = rotated(ledger).await;
    observe(&ledger, SELECTOR_CANARY, EntryStatus::Valid, 2, now()).await;
    leave_entries_under_the_first_key(&ledger.schema, &subject(SELECTOR_CANARY)).await;
    assert_eq!(pending(&ledger).await, [named(settled)]);

    observe(&ledger, SELECTOR_CANARY, EntryStatus::Valid, 2, now()).await;
    observe(&ledger, OTHER_SELECTOR_CANARY, EntryStatus::Valid, 2, now()).await;

    let mut expected = [entry, settled];
    expected.sort_by_key(|entry| entry.idx());
    assert_eq!(pending(&ledger).await, expected.map(named));
    assert_eq!(
        allocation_key_versions(&ledger).await,
        BTreeMap::from([(named(entry), 2), (named(settled), 1)])
    );
}

/// Every page follows the one before it across lists: nothing repeats and
/// nothing is left out, also after the entry the cursor names has left.
#[tokio::test]
async fn a_pending_page_reads_only_the_entries_after_its_cursor() {
    let ledger = ledger_with(
        ListPolicy::with_entry_count(4, Duration::from_secs(3600)).unwrap(),
        pseudonym_keys(),
        holder_digest_keys(),
        None,
    )
    .await;
    register_mapping(&ledger).await;
    let directory = tempfile::tempdir().unwrap();
    let (audit, _) = audit_log(directory.path()).await;
    let mut lists = BTreeSet::new();
    for person in 0..7 {
        let selector = format!("person-{person}");
        let entry = &allocate(&ledger, &selector, 1).await[0];
        lists.insert(entry.list_id().as_str().to_owned());
        hook_suspend(&ledger, entry, 1).await;
        observe(&ledger, &selector, EntryStatus::Valid, 2, now()).await;
    }
    assert_eq!(lists.len(), 4, "two entries fill a list");
    let all = pending(&ledger).await;
    assert_eq!(all.len(), 7);

    let mut paged = Vec::new();
    let mut after: Option<StatusEntry> = None;
    for expected in [3, 3, 1, 0] {
        let page = ledger
            .ledger
            .pending_page(&ledger.reserved, after.as_ref(), 3)
            .await
            .unwrap()
            .pending;
        assert_eq!(page.len(), expected);
        if let Some(last) = page.last() {
            let StatusTarget::Entry(entry) = StatusTarget::parse_entry(&last.entry).unwrap() else {
                panic!("an entry target");
            };
            let reinstate = change(
                OperatorAction::Reinstate,
                StatusTarget::Entry(entry.clone()),
            );
            assert!(apply(&ledger, &audit, &reinstate).await.succeeded());
            after = Some(entry);
        }
        paged.extend(page.into_iter().map(|item| item.entry));
    }
    assert_eq!(paged, all);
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
async fn reconciliation_reaches_neither_valid_nor_revoked_from_any_state() {
    // A reconciliation run only suspends: it never reinstates and never
    // revokes, from any state, and the operator layer cannot carry its
    // provenance, which is always an operator's.
    let ledger = ledger().await;
    register_mapping(&ledger).await;
    let entries = allocate(&ledger, SELECTOR_CANARY, 3).await;
    hook_suspend(&ledger, &entries[1], 1).await;
    assert!(matches!(
        ledger
            .ledger
            .apply_transition(
                &ledger.reserved,
                &hook_request(&entries[2], EntryStatus::Invalid, 1)
            )
            .await
            .unwrap(),
        TransitionOutcome::Applied { .. }
    ));
    let starts = [
        EntryStatus::Valid,
        EntryStatus::Suspended,
        EntryStatus::Invalid,
    ];
    for (entry, start) in entries.iter().zip(starts) {
        assert_eq!(status_of(&ledger, entry).await, start);
        for to in [EntryStatus::Valid, EntryStatus::Invalid] {
            let request = TransitionRequest {
                entry: entry.clone(),
                to,
                reason: reason("source-change"),
                provenance: Provenance::Reconciliation {
                    mapping_version: mapping_version(1),
                    run_id: Uuid::new_v4(),
                    extract_digest: [0x3c; 32],
                    revision: Some(revision(5)),
                },
                source_time: Some(SourceTime::new(now())),
            };
            let outcome = ledger
                .ledger
                .apply_transition(&ledger.reserved, &request)
                .await
                .unwrap();
            assert!(
                !matches!(outcome, TransitionOutcome::Applied { .. }),
                "reconciliation moved {start:?} to {to:?}: {outcome:?}"
            );
            assert_eq!(status_of(&ledger, entry).await, start);
        }
    }
    let causes: Vec<Value> = rows(&inspector().await, &ledger.schema, "transitions")
        .await
        .into_iter()
        .map(|row| row["cause"].clone())
        .collect();
    assert!(!causes.contains(&Value::from(TransitionCause::Reconciliation.as_str())));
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
    apply(
        &ledger,
        &audit,
        &change_by(
            OperatorAction::Reinstate,
            StatusTarget::Entry(entries[0].clone()),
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
    // reinstatement by a second operator.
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
    assert!(records.iter().all(|record| record["event"] == "transition"));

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

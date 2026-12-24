// SPDX-License-Identifier: Apache-2.0

//! Reconciliation runs against PostgreSQL: a source extract compared with a
//! requirement's live entries, the refusals that change nothing, the guard,
//! the run-level person decisions, and what the ledger, the audit, the report
//! and the logs never hold. Each test runs in its own schema.

mod status_support;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, DurationRound, TimeDelta, Utc};
use registry_evidence::audit::{EvidenceAuditLog, STATUS_AUDIT_SCHEMA, STATUS_RUN_AUDIT_SCHEMA};
use registry_evidence::config::{AssuranceProfile, SourceChangeMapping};
use registry_evidence::status::{
    CaseReference, CredentialMembers, EntryStatus, KeyRing, Observation, OperatorAction,
    OperatorActor, OperatorChange, Provenance, PseudonymKeyRing, StatusEntry, StatusTarget,
    TransitionOutcome, TransitionRequest,
};
use registry_evidence::status_reconciliation::{
    decide_run, parse_digest, reconcile, ReconcileReport, ReconcileRequest, RunDecision, RunOutcome,
};
use registry_evidence::status_source_changes::RequirementMapping;
use registry_platform_audit::operator_reason::OperatorReference;
use serde_json::{json, Value};
use status_support::{
    allocate_issued_at, allocate_under, dump_schema, extract_read, http_read, inspector, key,
    ledger, ledger_on, mapping_version, now, reason, revision, rows, selector_profile, subject,
    text, DumpedRow, TestLedger, PROMOTED_PSEUDONYM_KEY_BYTE, PSEUDONYM_KEY_BYTE,
    SELECTOR_PROFILE_ID,
};
use uuid::Uuid;

const AUDIT_KEY: &[u8] = b"status-reconcile-audit-key-32-bytes-minimum";
const PUBLISHER: &str = "https://registry.example.org";
const HANDLE: &str = "practice-permit";
/// The requirement every test allocates under: a URI, as a bundle writes it
/// and the audit contracts require of `requirement`.
const REQUIREMENT: &str = "urn:example:requirement:practice-permit:v1";
/// A second requirement of the same bundle that maps source changes.
const OTHER_REQUIREMENT: &str = "urn:example:requirement:disability-benefit:v1";
const OPERATOR: &str = "OPS-2207";
const CASE: &str = "CASE-5521";

/// The practice-permit mapping: `personRef` names the subject, `state`
/// carries the status, and at most `percent` of live entries may be
/// suspended by one run.
fn mapping(percent: u32) -> RequirementMapping {
    let mapping: SourceChangeMapping = serde_json::from_value(json!({
        "publisher": PUBLISHER,
        "mappingVersion": 1,
        "recordType": "permit",
        "fields": {"person_ref": "personRef"},
        "statusField": "state",
        "statusValues": {"active": "valid", "paused": "suspended", "withdrawn": "revoked"},
        "maximumChangePercent": percent
    }))
    .expect("mapping parses");
    RequirementMapping::new(
        REQUIREMENT,
        HANDLE,
        SELECTOR_PROFILE_ID,
        selector_profile(),
        mapping,
    )
}

/// A record line's projection.
fn record(person: &str, state: &str) -> Value {
    json!({"personRef": person, "state": state})
}

/// An extract as a source writes it, before it is written to a file.
struct Extract {
    header: Value,
    records: Vec<(i64, Value)>,
    trailer: Option<Value>,
    trailing: Option<String>,
}

impl Extract {
    fn new(records: Vec<(i64, Value)>) -> Self {
        Self::published_at(now(), records)
    }

    fn published_at(published_at: DateTime<Utc>, records: Vec<(i64, Value)>) -> Self {
        let count = records.len();
        Self {
            header: json!({
                "kind": "header",
                "schema": "registry.evidence.status-reconciliation-extract/v1",
                "extractId": format!("extract-{}", Uuid::new_v4()),
                "publisher": PUBLISHER,
                "mapping": HANDLE,
                "publishedAt": published_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            }),
            records,
            trailer: Some(json!({"kind": "trailer", "recordCount": count})),
            trailing: None,
        }
    }

    fn text(&self) -> String {
        let mut lines = vec![self.header.to_string()];
        for (revision, projection) in &self.records {
            lines.push(
                json!({"kind": "record", "revision": revision, "projection": projection})
                    .to_string(),
            );
        }
        if let Some(trailer) = &self.trailer {
            lines.push(trailer.to_string());
        }
        if let Some(trailing) = &self.trailing {
            lines.push(trailing.clone());
        }
        let mut text = lines.join("\n");
        text.push('\n');
        text
    }

    /// Write the extract to a fresh file in `directory`.
    fn write(&self, directory: &Path) -> PathBuf {
        let path = directory.join(format!("extract-{}.jsonl", Uuid::new_v4()));
        std::fs::write(&path, self.text()).expect("extract is written");
        path
    }
}

/// An audit log over a fresh file, and the file's path.
async fn audit_log(directory: &Path) -> (EvidenceAuditLog, PathBuf) {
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

/// One test's ledger, audit log and scratch folder.
struct Harness {
    ledger: TestLedger,
    audit: EvidenceAuditLog,
    audit_path: PathBuf,
    directory: tempfile::TempDir,
}

impl Harness {
    async fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let (audit, audit_path) = audit_log(directory.path()).await;
        Self {
            ledger: ledger().await,
            audit,
            audit_path,
            directory,
        }
    }

    /// Allocate one unbound entry for `person`, read from the source and
    /// issued two hours ago so any extract published since is newer.
    async fn allocate(&self, person: &str) -> StatusEntry {
        self.allocate_at(person, now() - TimeDelta::hours(2)).await
    }

    /// Allocate one unbound entry for `person`, read from the source and
    /// issued at `issued_at`.
    async fn allocate_at(&self, person: &str, issued_at: DateTime<Utc>) -> StatusEntry {
        allocate_issued_at(
            &self.ledger,
            REQUIREMENT,
            &subject(person),
            issued_at,
            http_read(issued_at),
            CredentialMembers::Unbound { count: 1 },
        )
        .await
        .remove(0)
        .entry()
        .clone()
    }

    /// Allocate one unbound entry for `person`, evaluated from an extract
    /// published at `published_at` and issued at `issued_at`.
    async fn allocate_from_extract(
        &self,
        person: &str,
        published_at: DateTime<Utc>,
        issued_at: DateTime<Utc>,
    ) -> StatusEntry {
        allocate_issued_at(
            &self.ledger,
            REQUIREMENT,
            &subject(person),
            issued_at,
            extract_read(published_at, issued_at),
            CredentialMembers::Unbound { count: 1 },
        )
        .await
        .remove(0)
        .entry()
        .clone()
    }

    async fn run(
        &self,
        mapping: &RequirementMapping,
        extract: &Path,
        accept_guard: Option<u64>,
    ) -> ReconcileReport {
        let report = reconcile(
            &self.ledger.ledger,
            &self.ledger.reserved,
            &self.audit,
            AssuranceProfile::Local,
            &ReconcileRequest {
                mapping,
                mapping_version: mapping_version(1),
                mapped_requirements: &[REQUIREMENT],
                extract,
                accept_guard,
            },
        )
        .await
        .expect("the run record is audited");
        assert!(!extract.exists(), "the extract outlived the run");
        assert!(report.extract_removed);
        report
    }

    async fn status_of(&self, entry: &StatusEntry) -> EntryStatus {
        self.ledger
            .ledger
            .entry_status(&self.ledger.reserved, entry)
            .await
            .unwrap()
    }

    /// Every ledger row, to compare before and after a run.
    async fn ledger_rows(&self) -> Vec<(String, Value)> {
        let client = inspector().await;
        let mut rows: Vec<(String, Value)> = dump_schema(&client, &self.ledger.schema)
            .await
            .into_iter()
            .map(|DumpedRow { table, json, .. }| (table, json))
            .collect();
        rows.sort_by_key(|(table, json)| (table.clone(), json.to_string()));
        rows
    }

    /// The transitions rows one run wrote, as (reason, to status, revision).
    async fn run_rows(&self, digest: &str) -> Vec<(String, i64, Option<i64>)> {
        let digest = parse_digest(digest).expect("report digest parses");
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let client = inspector().await;
        let mut rows: Vec<(String, i64, Option<i64>)> =
            rows(&client, &self.ledger.schema, "transitions")
                .await
                .into_iter()
                .filter(|row| row["extract_digest"].as_str() == Some(format!("\\x{hex}").as_str()))
                .map(|row| {
                    assert_eq!(row["cause"], "reconciliation");
                    (
                        row["reason_category"].as_str().unwrap().to_owned(),
                        row["to_status"].as_i64().unwrap(),
                        row["source_revision"].as_i64(),
                    )
                })
                .collect();
        rows.sort();
        rows
    }

    async fn hook_change(&self, entry: &StatusEntry, to: EntryStatus, source_revision: i64) {
        self.ledger
            .ledger
            .register_mapping_version(&self.ledger.reserved, mapping_version(1), &[])
            .await
            .unwrap();
        let outcome = self
            .ledger
            .ledger
            .apply_transition(
                &self.ledger.reserved,
                &TransitionRequest {
                    entry: entry.clone(),
                    to,
                    reason: reason("source-change"),
                    provenance: Provenance::Hook {
                        mapping_version: mapping_version(1),
                        event_id: text(&Uuid::new_v4().to_string()),
                        revision: revision(source_revision),
                        package_revision: text("sha256:package"),
                        source: text(PUBLISHER),
                    },
                    source_time: Some(registry_evidence::status::SourceTime::new(
                        now() - TimeDelta::minutes(30),
                    )),
                },
            )
            .await
            .unwrap();
        assert!(matches!(outcome, TransitionOutcome::Applied { .. }));
    }

    /// Record what hook intake records for `person` at `source_revision`.
    async fn observe(&self, person: &str, status: EntryStatus, source_revision: i64) {
        self.ledger
            .ledger
            .register_mapping_version(&self.ledger.reserved, mapping_version(1), &[])
            .await
            .unwrap();
        self.ledger
            .ledger
            .record_observation(
                &self.ledger.reserved,
                REQUIREMENT,
                &subject(person),
                &Observation {
                    status,
                    revision: revision(source_revision),
                    captured_at: now() - TimeDelta::minutes(30),
                    mapping_version: mapping_version(1),
                },
            )
            .await
            .unwrap();
    }

    async fn pending(&self) -> Vec<String> {
        self.ledger
            .ledger
            .pending_report(&self.ledger.reserved, None)
            .await
            .unwrap()
            .pending
            .into_iter()
            .map(|item| item.entry)
            .collect()
    }

    async fn decide(
        &self,
        digest: &str,
        decision: RunDecision,
    ) -> registry_evidence::status::OperatorReport {
        decide_run(
            &self.ledger.ledger,
            &self.ledger.reserved,
            &self.audit,
            AssuranceProfile::Local,
            &parse_digest(digest).expect("report digest parses"),
            decision,
            &stated(OPERATOR),
            &CaseReference::new(CASE).unwrap(),
            &reason("run-review"),
        )
        .await
        .expect("the run decision runs")
    }

    /// Every audit record under `schema`.
    fn audit_records(&self, schema: &str) -> Vec<Value> {
        std::fs::read_to_string(&self.audit_path)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("audit line is JSON"))
            .filter(|line| line["schema"] == schema)
            .map(|line| line["record"].clone())
            .collect()
    }
}

fn stated(reference: &str) -> OperatorActor {
    OperatorActor::Stated {
        operator_reference: OperatorReference::parse(reference).unwrap(),
    }
}

fn named(entry: &StatusEntry) -> String {
    format!("{}/{}", entry.list_id(), entry.idx())
}

#[tokio::test]
async fn a_complete_extract_suspends_what_the_source_paused_withdrew_or_dropped_and_lifts_nothing()
{
    let test = Harness::new().await;
    let active = test.allocate("person-active").await;
    let paused = test.allocate("person-paused").await;
    let withdrawn = test.allocate("person-withdrawn").await;
    let absent = test.allocate("person-absent").await;
    let held = test.allocate("person-held").await;
    test.hook_change(&held, EntryStatus::Suspended, 1).await;
    let published_at = now();
    let extract = Extract::published_at(
        published_at,
        vec![
            (2, record("person-active", "active")),
            (2, record("person-paused", "paused")),
            (2, record("person-withdrawn", "withdrawn")),
            (2, record("person-held", "active")),
            (2, record("person-unknown", "paused")),
            (2, json!({"personRef": null, "state": "paused"})),
            (2, json!({"state": "paused"})),
            (2, json!({"personRef": "person-other", "state": null})),
            (2, record("person-other", "archived")),
        ],
    )
    .write(test.directory.path());

    let report = test.run(&mapping(100), &extract, None).await;

    assert_eq!(report.outcome, RunOutcome::Applied);
    assert_eq!(report.exit_code(), 0);
    assert_eq!(report.records_read, 9);
    assert_eq!(report.matched, 4);
    assert_eq!(
        report.ignored,
        [
            ("selector-missing", 2),
            ("status-missing", 1),
            ("status-unmapped", 1),
            ("unmatched", 1)
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(report.suspended, 3);
    assert_eq!(report.source_says_revoked, 1);
    assert_eq!(report.valid_for_suspended, 1);
    assert_eq!(report.absent, 1);
    assert_eq!(report.stale_or_equal, 0);
    assert!(report.staleness_clock_advanced);

    assert_eq!(test.status_of(&active).await, EntryStatus::Valid);
    assert_eq!(test.status_of(&paused).await, EntryStatus::Suspended);
    // A withdrawn record suspends: a run never revokes.
    assert_eq!(test.status_of(&withdrawn).await, EntryStatus::Suspended);
    assert_eq!(test.status_of(&absent).await, EntryStatus::Suspended);
    // A valid record lifts nothing; the suspension waits for a person.
    assert_eq!(test.status_of(&held).await, EntryStatus::Suspended);
    assert_eq!(test.pending().await, vec![named(&held)]);

    let digest = report.digest.clone().expect("an applied run has a digest");
    assert_eq!(
        test.run_rows(&digest).await,
        vec![
            ("source-absent".to_owned(), 2, None),
            ("source-change".to_owned(), 2, Some(2)),
            ("source-revoked".to_owned(), 2, Some(2)),
        ]
    );
    let clock = test
        .ledger
        .ledger
        .oldest_source_observation(&test.ledger.reserved)
        .await
        .unwrap()
        .expect("the clock runs");
    assert_eq!(clock.instant().timestamp(), published_at.timestamp());

    let run_records = test.audit_records(STATUS_RUN_AUDIT_SCHEMA);
    assert_eq!(run_records.len(), 1);
    assert_eq!(run_records[0]["outcome"], "applied");
    assert_eq!(run_records[0]["cause"], "reconciliation");
    assert_eq!(run_records[0]["extractDigest"], Value::from(digest));
    assert_eq!(run_records[0]["counts"]["suspended"], 3);
    let transitions: Vec<Value> = test
        .audit_records(STATUS_AUDIT_SCHEMA)
        .into_iter()
        .filter(|record| record["cause"] == "reconciliation")
        .collect();
    assert_eq!(transitions.len(), 3);
    assert!(transitions
        .iter()
        .all(|record| record["outcome"] == "applied" && record["to"] == "suspended"));
}

#[tokio::test]
async fn sec_status_extract_incomplete_refused() {
    let test = Harness::new().await;
    let entry = test.allocate("person-one").await;
    let records = || vec![(2, record("person-one", "paused"))];
    let mut cases: Vec<(&str, Extract)> = Vec::new();
    let mut extract = Extract::new(records());
    extract.trailer = None;
    cases.push(("trailer-missing", extract));
    let mut extract = Extract::new(records());
    extract.trailer = Some(json!({"kind": "trailer", "recordCount": 2}));
    cases.push(("record-count-mismatch", extract));
    let mut extract = Extract::new(records());
    extract.trailing = Some(record("person-two", "paused").to_string());
    cases.push(("data-after-trailer", extract));
    let mut extract = Extract::new(records());
    extract.trailing = Some(String::new());
    cases.push(("data-after-trailer", extract));
    let mut extract = Extract::new(records());
    extract.header["publisher"] = json!("https://elsewhere.example.org");
    cases.push(("publisher-mismatch", extract));
    let mut extract = Extract::new(records());
    extract.header["mapping"] = json!("disability-benefit");
    cases.push(("mapping-mismatch", extract));
    let mut extract = Extract::new(records());
    extract.header["publishedAt"] = json!("2026-01-01T00:00:00+01:00");
    cases.push(("header-invalid", extract));
    cases.push((
        "published-in-future",
        Extract::published_at(now() + TimeDelta::hours(2), records()),
    ));
    cases.push((
        "record-invalid",
        Extract::new(vec![(
            2,
            json!({"personRef": "person-one", "state": "paused", "name": "extra"}),
        )]),
    ));
    cases.push((
        "record-invalid",
        Extract::new(vec![(0, record("person-one", "paused"))]),
    ));
    let mut extract = Extract::new(records());
    extract.records.push((3, json!("not an object")));
    extract.trailer = Some(json!({"kind": "trailer", "recordCount": 2}));
    cases.push(("record-invalid", extract));
    let before = test.ledger_rows().await;
    let directory = test.directory.path();
    let mut malformed = Extract::new(records()).text();
    malformed.insert_str(malformed.find('\n').unwrap() + 1, "{not json\n");
    let malformed_path = directory.join("malformed.jsonl");
    std::fs::write(&malformed_path, malformed).unwrap();
    let mut too_long = Extract::new(records()).text();
    too_long.insert_str(
        too_long.find('\n').unwrap() + 1,
        &format!("{}\n", " ".repeat(70_000)),
    );
    let too_long_path = directory.join("too-long.jsonl");
    std::fs::write(&too_long_path, too_long).unwrap();

    let mut paths: Vec<(&str, PathBuf)> = cases
        .iter()
        .map(|(refusal, extract)| (*refusal, extract.write(directory)))
        .collect();
    paths.push(("malformed-line", malformed_path));
    paths.push(("line-too-long", too_long_path));
    paths.push((
        "extract-unreadable",
        directory.join("never-delivered.jsonl"),
    ));
    for (refusal, path) in paths {
        let delivered = path.exists();
        let report = reconcile(
            &test.ledger.ledger,
            &test.ledger.reserved,
            &test.audit,
            AssuranceProfile::Local,
            &ReconcileRequest {
                mapping: &mapping(100),
                mapping_version: mapping_version(1),
                mapped_requirements: &[REQUIREMENT],
                extract: &path,
                accept_guard: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(report.outcome, RunOutcome::Refused, "{refusal}");
        assert_eq!(report.refusal, Some(refusal));
        assert_eq!(report.exit_code(), 1);
        assert!(!path.exists(), "{refusal}: the extract outlived the run");
        assert_eq!(report.extract_removed, delivered, "{refusal}");
        assert!(!report.staleness_clock_advanced);
        assert_eq!(
            test.ledger_rows().await,
            before,
            "{refusal} changed the ledger"
        );
    }
    assert_eq!(test.status_of(&entry).await, EntryStatus::Valid);
    let refused = test.audit_records(STATUS_RUN_AUDIT_SCHEMA);
    assert_eq!(refused.len(), 14);
    assert!(refused.iter().all(|record| record["outcome"] == "refused"));
}

#[tokio::test]
async fn sec_status_extract_duplicate_entry_refused() {
    let test = Harness::new().await;
    let entry = test.allocate("person-one").await;
    let before = test.ledger_rows().await;
    let extract = Extract::new(vec![
        (2, record("person-one", "active")),
        (3, record("person-one", "paused")),
    ])
    .write(test.directory.path());

    let report = test.run(&mapping(100), &extract, None).await;

    assert_eq!(report.outcome, RunOutcome::Refused);
    assert_eq!(report.refusal, Some("duplicate-entry"));
    assert_eq!(test.ledger_rows().await, before);
    assert_eq!(test.status_of(&entry).await, EntryStatus::Valid);
}

#[tokio::test]
async fn sec_status_extract_stale_revision_ignored() {
    let test = Harness::new().await;
    let entry = test.allocate("person-one").await;
    test.observe("person-one", EntryStatus::Valid, 5).await;

    for stale in [4, 5] {
        let before = test.ledger_rows().await;
        let extract = Extract::new(vec![(stale, record("person-one", "paused"))])
            .write(test.directory.path());
        let report = test.run(&mapping(100), &extract, None).await;
        assert_eq!(report.outcome, RunOutcome::Applied, "revision {stale}");
        assert_eq!(report.stale_or_equal, 1, "revision {stale}");
        assert_eq!(report.suspended, 0, "revision {stale}");
        assert_eq!(test.status_of(&entry).await, EntryStatus::Valid);
        let changed: Vec<_> = test
            .ledger_rows()
            .await
            .into_iter()
            .filter(|row| !before.contains(row))
            .map(|(table, _)| table)
            .collect();
        // Only the staleness clock moves.
        assert!(
            changed.iter().all(|table| table == "staleness_clock"),
            "{changed:?}"
        );
    }

    let extract =
        Extract::new(vec![(6, record("person-one", "paused"))]).write(test.directory.path());
    let report = test.run(&mapping(100), &extract, None).await;
    assert_eq!(report.suspended, 1);
    assert_eq!(test.status_of(&entry).await, EntryStatus::Suspended);
}

#[tokio::test]
async fn an_extract_older_than_an_issuance_does_not_suspend_it_as_absent() {
    let test = Harness::new().await;
    let entry = allocate_under(
        &test.ledger,
        REQUIREMENT,
        &subject("person-new"),
        http_read(now()),
        CredentialMembers::Unbound { count: 1 },
    )
    .await
    .remove(0)
    .entry()
    .clone();
    let extract =
        Extract::published_at(now() - TimeDelta::hours(3), vec![]).write(test.directory.path());

    let report = test.run(&mapping(100), &extract, None).await;

    assert_eq!(report.outcome, RunOutcome::Applied);
    assert_eq!(report.issued_after_extract, 1);
    assert_eq!(report.absent, 0);
    assert_eq!(report.stale_or_equal, 0);
    assert_eq!(report.suspended, 0);
    assert_eq!(test.status_of(&entry).await, EntryStatus::Valid);
}

#[tokio::test]
async fn an_entry_issued_after_the_extract_is_absent_only_from_a_newer_one() {
    let test = Harness::new().await;
    // The extract was published in the hour of the issuance, so the entry's
    // hourly source read does not show that the extract is older.
    let hour = (now() - TimeDelta::hours(2))
        .duration_trunc(TimeDelta::hours(1))
        .unwrap();
    let entry = test
        .allocate_at("person-new", hour + TimeDelta::minutes(30))
        .await;
    let older = Extract::published_at(hour, vec![]).write(test.directory.path());

    let report = test.run(&mapping(100), &older, None).await;

    assert_eq!(test.status_of(&entry).await, EntryStatus::Valid);
    assert_eq!(report.outcome, RunOutcome::Applied);
    assert_eq!(
        serde_json::to_value(&report).unwrap()["issuedAfterExtract"],
        1
    );
    assert_eq!(report.guard.live_entries, 1);
    assert_eq!(report.guard.would_suspend, 0);
    assert_eq!((report.absent, report.suspended), (0, 0));
    let runs = test.audit_records(STATUS_RUN_AUDIT_SCHEMA);
    assert_eq!(runs[0]["counts"]["issuedAfterExtract"], 1);

    let newer = Extract::new(vec![]).write(test.directory.path());
    let report = test.run(&mapping(100), &newer, None).await;

    assert_eq!(report.outcome, RunOutcome::Applied);
    assert_eq!(report.issued_after_extract, 0);
    assert_eq!((report.absent, report.suspended), (1, 1));
    assert_eq!(test.status_of(&entry).await, EntryStatus::Suspended);
    assert_eq!(
        test.run_rows(&report.digest.unwrap()).await,
        vec![("source-absent".to_owned(), 2, None)]
    );
}

#[tokio::test]
async fn an_entry_issued_late_from_older_source_data_is_absent() {
    let test = Harness::new().await;
    // The credential was evaluated from an extract published at 08:00 and
    // issued at 10:45, after a reconciliation extract published at 10:30
    // that no longer holds the person. Its data is older than that extract.
    let eight = (now() - TimeDelta::hours(5))
        .duration_trunc(TimeDelta::hours(1))
        .unwrap();
    let entry = test
        .allocate_from_extract("person-late", eight, eight + TimeDelta::minutes(165))
        .await;
    let extract =
        Extract::published_at(eight + TimeDelta::minutes(150), vec![]).write(test.directory.path());

    let report = test.run(&mapping(100), &extract, None).await;

    assert_eq!(test.status_of(&entry).await, EntryStatus::Suspended);
    assert_eq!(report.issued_after_extract, 0);
    assert_eq!((report.absent, report.suspended), (1, 1));
}

#[tokio::test]
async fn an_issuance_within_the_clock_skew_of_the_extract_is_not_absent() {
    let test = Harness::new().await;
    let published_at = now() - TimeDelta::hours(2);
    let within = test
        .allocate_at("person-within", published_at - TimeDelta::minutes(9))
        .await;
    let before = test
        .allocate_at("person-before", published_at - TimeDelta::minutes(11))
        .await;
    let extract = Extract::published_at(published_at, vec![]).write(test.directory.path());

    let report = test.run(&mapping(100), &extract, None).await;

    assert_eq!(test.status_of(&within).await, EntryStatus::Valid);
    assert_eq!(test.status_of(&before).await, EntryStatus::Suspended);
    assert_eq!(report.issued_after_extract, 1);
    assert_eq!((report.absent, report.suspended), (1, 1));
}

#[tokio::test]
async fn sec_status_extract_absence_never_unrevokes() {
    let test = Harness::new().await;
    let revoked = test.allocate("person-revoked").await;
    test.hook_change(&revoked, EntryStatus::Invalid, 1).await;
    let suspended = test.allocate("person-suspended").await;
    test.hook_change(&suspended, EntryStatus::Suspended, 1)
        .await;
    for records in [
        vec![],
        vec![
            (2, record("person-revoked", "active")),
            (2, record("person-suspended", "active")),
        ],
    ] {
        let extract = Extract::new(records).write(test.directory.path());
        let report = test.run(&mapping(100), &extract, None).await;
        assert_eq!(report.outcome, RunOutcome::Applied);
        assert_eq!(report.suspended, 0);
        assert_eq!(test.status_of(&revoked).await, EntryStatus::Invalid);
        assert_eq!(test.status_of(&suspended).await, EntryStatus::Suspended);
    }
    let client = inspector().await;
    let moved_by_runs = rows(&client, &test.ledger.schema, "transitions")
        .await
        .into_iter()
        .filter(|row| row["cause"] == "reconciliation")
        .count();
    assert_eq!(moved_by_runs, 0);
}

/// The staleness clock of `requirement`, if it runs.
async fn clock_of(test: &Harness, requirement: &str) -> Option<DateTime<Utc>> {
    test.ledger
        .ledger
        .staleness_clock(&test.ledger.reserved, &[requirement])
        .await
        .unwrap()
        .map(|clock| clock.instant())
}

#[tokio::test]
async fn a_run_for_one_requirement_leaves_the_staleness_clock_of_another() {
    let test = Harness::new().await;
    test.allocate("person-one").await;
    let other_observed = now() - TimeDelta::hours(5);
    test.ledger
        .ledger
        .advance_staleness_clock(
            &test.ledger.reserved,
            OTHER_REQUIREMENT,
            other_observed,
            now(),
        )
        .await
        .unwrap();
    let extract =
        Extract::new(vec![(2, record("person-one", "active"))]).write(test.directory.path());

    let report = reconcile(
        &test.ledger.ledger,
        &test.ledger.reserved,
        &test.audit,
        AssuranceProfile::Local,
        &ReconcileRequest {
            mapping: &mapping(100),
            mapping_version: mapping_version(1),
            mapped_requirements: &[REQUIREMENT, OTHER_REQUIREMENT],
            extract: &extract,
            accept_guard: None,
        },
    )
    .await
    .unwrap();

    assert_eq!(report.outcome, RunOutcome::Applied);
    let other = clock_of(&test, OTHER_REQUIREMENT)
        .await
        .expect("the other requirement's clock still runs");
    assert_eq!(other.timestamp(), other_observed.timestamp());
}

#[tokio::test]
async fn a_run_that_fails_after_registering_leaves_its_own_staleness_clock() {
    let test = Harness::new().await;
    test.allocate("person-one").await;
    let observed = now() - TimeDelta::hours(5);
    test.ledger
        .ledger
        .advance_staleness_clock(&test.ledger.reserved, REQUIREMENT, observed, now())
        .await
        .unwrap();
    // Fail the run at its first write after the mapping registration.
    let client = inspector().await;
    client
        .batch_execute(&format!(
            "CREATE FUNCTION {schema}.refuse_observation() RETURNS trigger \
             LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$; \
             CREATE TRIGGER refuse_observation BEFORE INSERT OR UPDATE ON {schema}.observations \
             FOR EACH ROW EXECUTE FUNCTION {schema}.refuse_observation();",
            schema = test.ledger.schema
        ))
        .await
        .unwrap();
    let extract =
        Extract::new(vec![(2, record("person-one", "paused"))]).write(test.directory.path());

    let report = test.run(&mapping(100), &extract, None).await;

    assert_eq!(report.outcome, RunOutcome::Failed);
    assert!(!report.staleness_clock_advanced);
    let clock = clock_of(&test, REQUIREMENT)
        .await
        .expect("the failed run's clock still runs");
    assert_eq!(clock.timestamp(), observed.timestamp());
}

#[tokio::test]
async fn the_guard_stops_a_run_until_an_operator_accepts_its_count() {
    let test = Harness::new().await;
    let mut entries = Vec::new();
    for person in ["person-1", "person-2", "person-3", "person-4"] {
        entries.push(test.allocate(person).await);
    }
    let before = test.ledger_rows().await;
    // Each delivery is a fresh extract of the same source state: its own
    // extract identifier, so its own digest.
    let deliver =
        || Extract::new(vec![(2, record("person-1", "paused"))]).write(test.directory.path());

    let stopped = test.run(&mapping(50), &deliver(), None).await;
    assert_eq!(stopped.outcome, RunOutcome::GuardStopped);
    assert_eq!(stopped.exit_code(), 4);
    assert_eq!(stopped.guard.live_entries, 4);
    assert_eq!(stopped.guard.would_suspend, 4);
    assert_eq!(stopped.rerun_with.as_deref(), Some("--accept-guard 4"));
    assert_eq!(test.ledger_rows().await, before);

    // A run that would suspend more than the accepted count stops as before.
    let under = test.run(&mapping(50), &deliver(), Some(3)).await;
    assert_eq!(under.outcome, RunOutcome::GuardStopped);
    assert_eq!(under.exit_code(), 4);
    assert_eq!(under.guard.accepted, Some(3));
    assert_eq!(test.ledger_rows().await, before);

    let applied = test.run(&mapping(50), &deliver(), Some(4)).await;
    assert_eq!(applied.outcome, RunOutcome::Applied);
    assert_eq!(applied.suspended, 4);
    assert_eq!(applied.rerun_with, None);
    for entry in &entries {
        assert_eq!(test.status_of(entry).await, EntryStatus::Suspended);
    }
    let guards: Vec<(Value, Value)> = test
        .audit_records(STATUS_RUN_AUDIT_SCHEMA)
        .into_iter()
        .map(|record| (record["outcome"].clone(), record["guard"].clone()))
        .collect();
    let guard = |accepted: Option<u64>| {
        let mut guard = json!({"liveEntries": 4, "wouldSuspend": 4, "maximumChangePercent": 50});
        if let Some(accepted) = accepted {
            guard["acceptedBound"] = json!(accepted);
        }
        guard
    };
    assert_eq!(
        guards,
        vec![
            (json!("guard-stopped"), guard(None)),
            (json!("guard-stopped"), guard(Some(3))),
            (json!("applied"), guard(Some(4))),
        ]
    );
}

#[tokio::test]
async fn a_run_under_a_superseded_mapping_version_changes_nothing() {
    let test = Harness::new().await;
    test.allocate("person-one").await;
    // A process on the newer bundle, which maps the same requirement, has
    // registered and started its clock.
    test.ledger
        .ledger
        .register_mapping_version(&test.ledger.reserved, mapping_version(2), &[REQUIREMENT])
        .await
        .unwrap();
    let before = test.ledger_rows().await;
    let extract = Extract::new(vec![]).write(test.directory.path());
    let report = test.run(&mapping(100), &extract, None).await;
    assert_eq!(report.refusal, Some("mapping-superseded"));
    assert_eq!(test.ledger_rows().await, before);
}

#[tokio::test]
async fn run_decisions_act_only_on_entries_the_run_left_suspended() {
    let test = Harness::new().await;
    let revoked_one = test.allocate("person-withdrawn-1").await;
    let revoked_two = test.allocate("person-withdrawn-2").await;
    let absent_one = test.allocate("person-absent-1").await;
    let absent_two = test.allocate("person-absent-2").await;
    let paused = test.allocate("person-paused").await;
    let extract = Extract::new(vec![
        (2, record("person-withdrawn-1", "withdrawn")),
        (2, record("person-withdrawn-2", "withdrawn")),
        (2, record("person-paused", "paused")),
    ])
    .write(test.directory.path());
    let report = test.run(&mapping(100), &extract, None).await;
    assert_eq!(report.suspended, 5);
    let digest = report.digest.unwrap();
    // A person already decided on one of each before the run decisions.
    for entry in [&revoked_two, &absent_two] {
        let change = OperatorChange {
            action: OperatorAction::Reinstate,
            target: StatusTarget::Entry(entry.clone()),
            actor: stated(OPERATOR),
            case_reference: CaseReference::new(CASE).unwrap(),
            reason: reason("checked"),
        };
        test.ledger
            .ledger
            .apply_operator_change(
                &test.ledger.reserved,
                &test.audit,
                AssuranceProfile::Local,
                &change,
            )
            .await
            .unwrap();
    }

    let confirmed = test.decide(&digest, RunDecision::ConfirmRevoked).await;
    assert_eq!((confirmed.matched, confirmed.changed), (1, 1));
    assert_eq!(test.status_of(&revoked_one).await, EntryStatus::Invalid);
    assert_eq!(test.status_of(&revoked_two).await, EntryStatus::Valid);

    let reinstated = test.decide(&digest, RunDecision::ReinstateAbsent).await;
    assert_eq!((reinstated.matched, reinstated.changed), (1, 1));
    assert_eq!(test.status_of(&absent_one).await, EntryStatus::Valid);
    assert_eq!(test.status_of(&absent_two).await, EntryStatus::Valid);
    // A suspension for a paused record is neither decision's to lift.
    assert_eq!(test.status_of(&paused).await, EntryStatus::Suspended);

    // Each decision acts once: the run's state is gone.
    let again = test.decide(&digest, RunDecision::ConfirmRevoked).await;
    assert_eq!(again.matched, 0);
    assert!(!again.succeeded());
    let again = test.decide(&digest, RunDecision::ReinstateAbsent).await;
    assert_eq!(again.matched, 0);

    let operator_records: Vec<Value> = test
        .audit_records(STATUS_AUDIT_SCHEMA)
        .into_iter()
        .filter(|record| record["cause"] == "operator")
        .collect();
    assert_eq!(operator_records.len(), 4);
    assert!(operator_records
        .iter()
        .all(|record| record["operator"].is_string()));
}

#[tokio::test]
async fn a_run_lists_the_entries_a_source_revocation_found_already_suspended() {
    let test = Harness::new().await;
    let held = test.allocate("person-held").await;
    let valid = test.allocate("person-valid").await;
    let paused = test.allocate("person-paused").await;
    for entry in [&held, &paused] {
        test.hook_change(entry, EntryStatus::Suspended, 1).await;
    }
    let extract = Extract::new(vec![
        (2, record("person-held", "withdrawn")),
        (2, record("person-valid", "withdrawn")),
        (2, record("person-paused", "paused")),
    ])
    .write(test.directory.path());

    let report = test.run(&mapping(100), &extract, None).await;

    assert_eq!(report.outcome, RunOutcome::Applied);
    // Only the entry the run itself suspended is counted as suspended.
    assert_eq!((report.suspended, report.source_says_revoked), (1, 1));
    // An entry suspended for a paused record is not listed.
    assert_eq!(
        serde_json::to_value(&report).unwrap()["alreadySuspendedSourceSaysRevoked"],
        json!([named(&held)])
    );
    let digest = report.digest.unwrap();
    assert_eq!(
        test.run_rows(&digest).await,
        vec![("source-revoked".to_owned(), 2, Some(2))]
    );
    // The run's audit record counts the entry and does not name it.
    let runs = test.audit_records(STATUS_RUN_AUDIT_SCHEMA);
    assert_eq!(runs[0]["counts"]["alreadySuspendedSourceSaysRevoked"], 1);

    let confirmed = test.decide(&digest, RunDecision::ConfirmRevoked).await;
    assert_eq!((confirmed.matched, confirmed.changed), (1, 1));
    assert_eq!(test.status_of(&valid).await, EntryStatus::Invalid);
    assert_eq!(test.status_of(&held).await, EntryStatus::Suspended);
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

#[allow(
    clippy::disallowed_methods,
    reason = "the test reads the published audit contracts to validate records against them; it reads no operator configuration"
)]
fn contract_validator(schema: &[u8]) -> jsonschema::JSONSchema {
    let schema: serde_norway::Value = serde_norway::from_slice(schema).expect("contract is YAML");
    let schema = serde_json::to_value(schema).expect("contract converts to JSON");
    jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .should_validate_formats(true)
        .compile(&schema)
        .expect("contract compiles")
}

#[tokio::test]
async fn sec_status_extract_no_values_retained() {
    const KEPT: &str = "Selectorcanary-Nakamura-3381";
    const DROPPED: &str = "Selectorcanary-Haddad-7720";
    const UNMATCHED: &str = "Selectorcanary-Lindqvist-0062";
    const STATE: &str = "Statecanary-onhold";
    let logs = CapturedLogs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    tracing::warn!("status reconciliation log capture sentinel");

    let test = Harness::new().await;
    test.allocate(KEPT).await;
    test.allocate(DROPPED).await;
    let extract = Extract::new(vec![
        (2, record(KEPT, "withdrawn")),
        (2, record(UNMATCHED, "paused")),
        (3, record(KEPT, "paused")),
    ]);
    let refused = test
        .run(&mapping(100), &extract.write(test.directory.path()), None)
        .await;
    assert_eq!(refused.refusal, Some("duplicate-entry"));
    let extract = Extract::new(vec![
        (2, record(KEPT, "withdrawn")),
        (2, record(UNMATCHED, STATE)),
    ]);
    let report = test
        .run(&mapping(100), &extract.write(test.directory.path()), None)
        .await;
    assert_eq!(report.outcome, RunOutcome::Applied);
    assert_eq!(report.suspended, 2);

    let client = inspector().await;
    let ledger_text: String = dump_schema(&client, &test.ledger.schema)
        .await
        .into_iter()
        .map(|row| row.text)
        .collect();
    let audit_text = std::fs::read_to_string(&test.audit_path).unwrap();
    let report_text =
        serde_json::to_string(&refused).unwrap() + &serde_json::to_string(&report).unwrap();
    let log_text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(log_text.contains("status reconciliation log capture sentinel"));
    for (place, text) in [
        ("ledger", &ledger_text),
        ("audit", &audit_text),
        ("report", &report_text),
        ("logs", &log_text),
    ] {
        for canary in [KEPT, DROPPED, UNMATCHED, STATE] {
            for form in forms(canary) {
                assert!(!text.contains(&form), "{place} holds a form of {canary}");
            }
        }
    }

    let runs = contract_validator(include_bytes!(
        "../../../products/evidence/contracts/status-reconciliation-run-audit-event.schema.yaml"
    ));
    for record in test.audit_records(STATUS_RUN_AUDIT_SCHEMA) {
        assert!(runs.is_valid(&record), "{record}");
    }
    let transitions = contract_validator(include_bytes!(
        "../../../products/evidence/contracts/status-audit-event.schema.yaml"
    ));
    for record in test.audit_records(STATUS_AUDIT_SCHEMA) {
        assert!(transitions.is_valid(&record), "{record}");
    }
}

/// A run whose key a rotation superseded reads entries it cannot match to the
/// extract. It fails and suspends none of them as absent.
#[tokio::test]
async fn a_run_on_a_superseded_key_suspends_nothing() {
    let test = Harness::new().await;
    let entry = test.allocate("person-0001").await;
    let promoted = status_support::promoted_ledger(&test.ledger).await;
    promoted
        .register_mapping_version(&test.ledger.reserved, mapping_version(1), &[REQUIREMENT])
        .await
        .unwrap();
    let published = now() - TimeDelta::minutes(5);
    promoted
        .record_observation(
            &test.ledger.reserved,
            REQUIREMENT,
            &subject("person-0001"),
            &Observation {
                status: EntryStatus::Valid,
                revision: revision(1),
                captured_at: published,
                mapping_version: mapping_version(1),
            },
        )
        .await
        .unwrap();
    let before = test.ledger_rows().await;
    let extract = Extract::published_at(published, vec![(1, record("person-0001", "active"))])
        .write(test.directory.path());

    // The guard would stop a run that suspends every entry; accept it.
    let report = test.run(&mapping(5), &extract, Some(1)).await;

    assert_eq!(report.outcome, RunOutcome::Failed);
    assert_eq!(report.suspended, 0);
    assert!(!report.staleness_clock_advanced);
    assert_eq!(test.status_of(&entry).await, EntryStatus::Valid);
    assert_eq!(test.ledger_rows().await, before);
}

/// One entry under key 1 and four under key 2, in a ledger whose process
/// holds key 2 and `retained`.
async fn after_rotation(
    retained: Vec<registry_evidence::status::StatusKey>,
) -> (Harness, StatusEntry, Vec<StatusEntry>) {
    let mut test = Harness::new().await;
    let earlier = test.allocate("person-earlier").await;
    let keys =
        PseudonymKeyRing::new(KeyRing::new(key(2, PROMOTED_PSEUDONYM_KEY_BYTE), retained).unwrap());
    test.ledger.ledger = ledger_on(&test.ledger.schema, keys);
    test.ledger
        .ledger
        .register_pseudonym_key(&test.ledger.reserved)
        .await
        .unwrap();
    let mut later = Vec::new();
    for person in ["person-1", "person-2", "person-3", "person-4"] {
        later.push(test.allocate(person).await);
    }
    (test, earlier, later)
}

/// An extract that pauses `person-1`, and holds `person-earlier` in the state
/// `earlier` or not at all.
fn rotation_extract(test: &Harness, earlier: Option<&str>) -> PathBuf {
    let mut records = vec![
        (2, record("person-1", "paused")),
        (2, record("person-2", "active")),
        (2, record("person-3", "active")),
        (2, record("person-4", "active")),
    ];
    records.extend(earlier.map(|state| (2, record("person-earlier", state))));
    Extract::new(records).write(test.directory.path())
}

fn missing_versions(report: &ReconcileReport) -> Value {
    serde_json::to_value(report).unwrap()["guard"]["missingPseudonymKeyVersions"].clone()
}

/// A run cannot tell whether the source still has the person behind an entry
/// under a key its ring lacks. Below the percentage it stops all the same,
/// until an operator accepts the count, and the accepted entries stop no
/// later run.
#[tokio::test]
async fn sec_status_missing_pseudonym_key_guarded() {
    let (test, earlier, later) = after_rotation(Vec::new()).await;
    let before = test.ledger_rows().await;

    // Two of five entries is within the mapping's 50 percent.
    for accept in [None, Some(1)] {
        let stopped = test
            .run(
                &mapping(50),
                &rotation_extract(&test, Some("active")),
                accept,
            )
            .await;
        assert_eq!(stopped.outcome, RunOutcome::GuardStopped);
        assert_eq!(stopped.exit_code(), 4);
        assert_eq!(stopped.guard.would_suspend, 2);
        assert_eq!(stopped.rerun_with.as_deref(), Some("--accept-guard 2"));
        assert_eq!(missing_versions(&stopped), json!([1]));
        assert_eq!(test.ledger_rows().await, before);
    }

    let accepted = test
        .run(
            &mapping(50),
            &rotation_extract(&test, Some("active")),
            Some(2),
        )
        .await;
    assert_eq!(accepted.outcome, RunOutcome::Applied);
    assert_eq!(accepted.suspended, 2);
    assert_eq!(missing_versions(&accepted), json!([1]));
    assert_eq!(test.status_of(&earlier).await, EntryStatus::Suspended);
    assert_eq!(test.status_of(&later[0]).await, EntryStatus::Suspended);
    assert_eq!(test.status_of(&later[1]).await, EntryStatus::Valid);

    let next = test
        .run(&mapping(50), &rotation_extract(&test, Some("active")), None)
        .await;
    assert_eq!(next.outcome, RunOutcome::Applied);
    assert_eq!(next.suspended, 0);
    assert_eq!(missing_versions(&next), Value::Null);

    let records = test.audit_records(STATUS_RUN_AUDIT_SCHEMA);
    let audited: Vec<Value> = records
        .iter()
        .map(|record| record["guard"]["missingPseudonymKeyVersions"].clone())
        .collect();
    assert_eq!(audited, [json!([1]), json!([1]), json!([1]), Value::Null]);
    let contract = contract_validator(include_bytes!(
        "../../../products/evidence/contracts/status-reconciliation-run-audit-event.schema.yaml"
    ));
    for record in &records {
        assert!(contract.is_valid(record), "{record}");
    }
}

/// With every key in the ring, only the percentage stops a run: it matches the
/// entry under the retained key, and suspends it once its record is gone.
#[tokio::test]
async fn a_ring_with_every_key_is_guarded_by_the_percentage_alone() {
    let retained = || vec![key(1, PSEUDONYM_KEY_BYTE)];
    for (state, suspended, status) in [
        (Some("active"), 1, EntryStatus::Valid),
        (None, 2, EntryStatus::Suspended),
    ] {
        let (test, earlier, _) = after_rotation(retained()).await;
        let report = test
            .run(&mapping(50), &rotation_extract(&test, state), None)
            .await;
        assert_eq!(report.outcome, RunOutcome::Applied);
        assert_eq!(report.suspended, suspended);
        assert_eq!(missing_versions(&report), Value::Null);
        assert_eq!(test.status_of(&earlier).await, status);
    }
}

//! Reconciliation of credential status with a source extract
//! (`status-reconciliation-extract.yaml`).
//!
//! A deployment delivers a JSON Lines extract of every current record a
//! requirement's source-change mapping names. A run streams it once, checking
//! every line and keying each record's selector fields as soon as the line is
//! read, and keeps only the pseudonyms, mapped status and revision of the
//! records that match a live entry. Only when the whole file has been read
//! and found complete, and the run stays within the mapping's guard, does it
//! change anything.
//!
//! A run never revokes and never reinstates. A record mapped to `suspended`
//! or `revoked` suspends the subject's valid entries, the second reported as
//! the source saying revoked for an operator to confirm; a record mapped to
//! `valid` lifts nothing and feeds the pending list; an entry whose subject
//! has no record is absent and suspended, unless both its issuance and its
//! evaluation's source read come after the extract was published, so its
//! data may be newer than the extract. The extract file is removed when the run ends, whatever the outcome, and
//! nothing from it is logged, audited or stored but pseudonyms, statuses,
//! revisions and its digest.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::audit::{
    EvidenceAuditLog, EvidenceStatusRunAuditRecord, StatusAuditCause, StatusRunCounts,
    StatusRunGuard, StatusRunOutcome,
};
use crate::config::AssuranceProfile;
use crate::status::{
    newer_than, CaseReference, EntryStatus, KeyVersion, KeyedEntry, MappingRegistration,
    MappingVersion, Observation, ObservationOutcome, ObservedRevision, OperatorAction,
    OperatorActor, OperatorChange, OperatorReport, Provenance, ReasonCategory, ReservedPool,
    SourceRevision, SourceTime, StatusError, StatusLedger, StatusPseudonym, StatusTarget,
    TransitionOutcome, TransitionRequest,
};
use crate::status_source_changes::{transition_audit_record, RequirementMapping};

/// The schema every extract header names.
pub const EXTRACT_SCHEMA: &str = "registry.evidence.status-reconciliation-extract/v1";
/// The largest extract a run reads.
pub const MAXIMUM_EXTRACT_BYTES: u64 = 2_147_483_648;
/// The most record lines an extract holds.
pub const MAXIMUM_EXTRACT_RECORDS: u64 = 10_000_000;
/// The longest line, terminator included, a run reads.
pub const MAXIMUM_LINE_BYTES: usize = 65_536;

/// The reason category of a suspension for a record mapped to `suspended`.
pub const SOURCE_CHANGE_REASON: &str = "source-change";
/// The reason category of a suspension for a record mapped to `revoked`.
pub const SOURCE_REVOKED_REASON: &str = "source-revoked";
/// The reason category of a suspension for an absent subject.
pub const SOURCE_ABSENT_REASON: &str = "source-absent";

/// Why a run refused its extract, or its own inputs, and changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ExtractRefusal {
    #[error("the extract cannot be read")]
    Unreadable,
    #[error("the extract exceeds the largest size a run reads")]
    TooLarge,
    #[error("a line exceeds the longest line a run reads")]
    LineTooLong,
    #[error("a line is not one JSON object on its own line")]
    MalformedLine,
    #[error("the first line is not a valid extract header")]
    HeaderInvalid,
    #[error("the header names another publisher than the mapping")]
    PublisherMismatch,
    #[error("the header names another requirement")]
    MappingMismatch,
    #[error("the header's publishedAt is later than now")]
    PublishedInFuture,
    #[error("a record line is not a valid record")]
    RecordInvalid,
    #[error("the extract holds more records than a run reads")]
    TooManyRecords,
    #[error("the extract has no trailer")]
    TrailerMissing,
    #[error("the trailer's recordCount differs from the record lines")]
    CountMismatch,
    #[error("the extract continues after its trailer")]
    DataAfterTrailer,
    #[error("two lines match the same ledger entry")]
    DuplicateEntry,
    #[error("a newer source-change mapping version is registered")]
    MappingSuperseded,
}

impl ExtractRefusal {
    /// The closed report and audit spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unreadable => "extract-unreadable",
            Self::TooLarge => "extract-too-large",
            Self::LineTooLong => "line-too-long",
            Self::MalformedLine => "malformed-line",
            Self::HeaderInvalid => "header-invalid",
            Self::PublisherMismatch => "publisher-mismatch",
            Self::MappingMismatch => "mapping-mismatch",
            Self::PublishedInFuture => "published-in-future",
            Self::RecordInvalid => "record-invalid",
            Self::TooManyRecords => "too-many-records",
            Self::TrailerMissing => "trailer-missing",
            Self::CountMismatch => "record-count-mismatch",
            Self::DataAfterTrailer => "data-after-trailer",
            Self::DuplicateEntry => "duplicate-entry",
            Self::MappingSuperseded => "mapping-superseded",
        }
    }
}

/// What the header must say for the requirement a run serves, and the
/// source fields a record's projection may hold.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedExtract<'a> {
    pub publisher: &'a str,
    pub handle: &'a str,
    pub fields: &'a [&'a str],
}

/// The header of an extract that was read to its end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractHeader {
    pub extract_id: String,
    pub published_at: DateTime<Utc>,
}

/// An extract read to its end and found complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractSummary {
    pub header: ExtractHeader,
    pub records: u64,
    pub digest: [u8; 32],
}

/// An extract refused part way, with the identifier its header gave, if
/// the header was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractFailure {
    pub refusal: ExtractRefusal,
    pub extract_id: Option<String>,
}

/// `sha256:` and the lower-case hexadecimal digest.
#[must_use]
pub fn digest_text(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(71);
    text.push_str("sha256:");
    for byte in digest {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Parse the `sha256:<hex>` spelling [`digest_text`] writes.
#[must_use]
pub fn parse_digest(value: &str) -> Option<[u8; 32]> {
    let hex = value.strip_prefix("sha256:")?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut digest = [0_u8; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(digest)
}

fn valid_extract_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn parse_header(
    line: &Map<String, Value>,
    expected: ExpectedExtract<'_>,
) -> Result<ExtractHeader, ExtractFailure> {
    let refuse = |refusal, extract_id: Option<&str>| ExtractFailure {
        refusal,
        extract_id: extract_id.map(str::to_owned),
    };
    let text = |name: &str| line.get(name).and_then(Value::as_str);
    let members_valid =
        line.len() == 6 && text("kind") == Some("header") && text("schema") == Some(EXTRACT_SCHEMA);
    let extract_id = text("extractId").filter(|id| valid_extract_id(id));
    let (Some(extract_id), Some(publisher), Some(mapping), Some(published_at), true) = (
        extract_id,
        text("publisher"),
        text("mapping"),
        text("publishedAt"),
        members_valid,
    ) else {
        return Err(refuse(ExtractRefusal::HeaderInvalid, None));
    };
    let published_at = published_at
        .ends_with('Z')
        .then(|| DateTime::parse_from_rfc3339(published_at).ok())
        .flatten()
        .ok_or_else(|| refuse(ExtractRefusal::HeaderInvalid, Some(extract_id)))?;
    if publisher != expected.publisher {
        return Err(refuse(ExtractRefusal::PublisherMismatch, Some(extract_id)));
    }
    if mapping != expected.handle {
        return Err(refuse(ExtractRefusal::MappingMismatch, Some(extract_id)));
    }
    Ok(ExtractHeader {
        extract_id: extract_id.to_owned(),
        published_at: published_at.with_timezone(&Utc),
    })
}

fn parse_record(line: Map<String, Value>) -> Result<(SourceRevision, Map<String, Value>), ()> {
    if line.len() != 3 || line.get("kind").and_then(Value::as_str) != Some("record") {
        return Err(());
    }
    let revision = line
        .get("revision")
        .and_then(Value::as_i64)
        .and_then(|revision| SourceRevision::new(revision).ok())
        .ok_or(())?;
    let mut line = line;
    match line.remove("projection") {
        Some(Value::Object(projection)) => Ok((revision, projection)),
        _ => Err(()),
    }
}

/// Read and check a whole extract from `reader`, streaming it line by line,
/// and call `on_record` with each record's revision and projection in file
/// order. The SHA-256 digest covers every byte read. Nothing is retained
/// beyond the line being read; `on_record` decides what to keep, and may
/// refuse the extract.
pub fn read_extract<R, F>(
    reader: R,
    expected: ExpectedExtract<'_>,
    mut on_record: F,
) -> Result<ExtractSummary, ExtractFailure>
where
    R: Read,
    F: FnMut(SourceRevision, Map<String, Value>) -> Result<(), ExtractRefusal>,
{
    let mut reader = BufReader::with_capacity(1 << 16, reader);
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut line = Vec::with_capacity(1024);
    let mut header: Option<ExtractHeader> = None;
    let mut records: u64 = 0;
    let mut trailer: Option<u64> = None;
    let fail = |refusal, header: &Option<ExtractHeader>| ExtractFailure {
        refusal,
        extract_id: header.as_ref().map(|header| header.extract_id.clone()),
    };
    loop {
        line.clear();
        let read = (&mut reader)
            .take(MAXIMUM_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .map_err(|_| fail(ExtractRefusal::Unreadable, &header))?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > MAXIMUM_EXTRACT_BYTES {
            return Err(fail(ExtractRefusal::TooLarge, &header));
        }
        if read > MAXIMUM_LINE_BYTES {
            return Err(fail(ExtractRefusal::LineTooLong, &header));
        }
        hasher.update(&line);
        if trailer.is_some() {
            return Err(fail(ExtractRefusal::DataAfterTrailer, &header));
        }
        let content = line.strip_suffix(b"\n").unwrap_or(&line);
        let object = match serde_json::from_slice::<Value>(content) {
            Ok(Value::Object(object)) if !content.is_empty() => object,
            _ => return Err(fail(ExtractRefusal::MalformedLine, &header)),
        };
        if header.is_none() {
            header = Some(parse_header(&object, expected)?);
            continue;
        }
        match object.get("kind").and_then(Value::as_str) {
            Some("record") => {
                records += 1;
                if records > MAXIMUM_EXTRACT_RECORDS {
                    return Err(fail(ExtractRefusal::TooManyRecords, &header));
                }
                let (revision, projection) = parse_record(object)
                    .ok()
                    .filter(|(_, projection)| {
                        projection
                            .keys()
                            .all(|field| expected.fields.contains(&field.as_str()))
                    })
                    .ok_or_else(|| fail(ExtractRefusal::RecordInvalid, &header))?;
                on_record(revision, projection).map_err(|refusal| fail(refusal, &header))?;
            }
            Some("trailer") => {
                let count = object
                    .get("recordCount")
                    .and_then(Value::as_u64)
                    .filter(|count| *count <= MAXIMUM_EXTRACT_RECORDS && object.len() == 2)
                    .ok_or_else(|| fail(ExtractRefusal::MalformedLine, &header))?;
                trailer = Some(count);
            }
            _ => return Err(fail(ExtractRefusal::MalformedLine, &header)),
        }
    }
    let Some(header) = header else {
        return Err(fail(ExtractRefusal::HeaderInvalid, &header));
    };
    match trailer {
        None => Err(ExtractFailure {
            refusal: ExtractRefusal::TrailerMissing,
            extract_id: Some(header.extract_id),
        }),
        Some(count) if count != records => Err(ExtractFailure {
            refusal: ExtractRefusal::CountMismatch,
            extract_id: Some(header.extract_id),
        }),
        Some(_) => Ok(ExtractSummary {
            header,
            records,
            digest: hasher.finalize().into(),
        }),
    }
}

/// What a run is asked to do.
#[derive(Debug)]
pub struct ReconcileRequest<'a> {
    /// The requirement's mapping, from the bundle.
    pub mapping: &'a RequirementMapping,
    /// The mapping version this process presents: the bundle's highest.
    pub mapping_version: MappingVersion,
    /// Every requirement of the bundle that maps source changes, as
    /// `mapped_requirements` gives them. The run's mapping registration
    /// keeps their staleness clocks and stops only the others.
    pub mapped_requirements: &'a [&'a str],
    /// The extract file. It is removed when the run ends.
    pub extract: &'a Path,
    /// The most entries an operator accepted this one run suspending after
    /// a guard stop. It is never read from the bundle or kept.
    pub accept_guard: Option<u64>,
}

/// How a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunOutcome {
    /// The run changed what the extract called for.
    Applied,
    /// The run would have suspended more than the mapping's share of live
    /// entries, or valid entries as absent under a pseudonym key its ring
    /// lacks; it changed nothing.
    GuardStopped,
    /// The extract or the run's inputs were refused; nothing changed.
    Refused,
    /// The ledger or the audit failed part way; changes made before the
    /// failure stand.
    Failed,
}

/// The guard's view of a run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardReport {
    /// The requirement's live entries when the run read the ledger.
    pub live_entries: u64,
    /// The valid entries the run would suspend.
    pub would_suspend: u64,
    pub maximum_change_percent: u32,
    /// The count an operator accepted for this run with `--accept-guard`.
    #[serde(rename = "acceptedBound", skip_serializing_if = "Option::is_none")]
    pub accepted: Option<u64>,
    /// The pseudonym key versions the ring lacks, that valid entries the run
    /// would suspend as absent are under. The run cannot tell whether the
    /// source still has their subjects, so any version here stops it until an
    /// operator accepts the count.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub missing_pseudonym_key_versions: BTreeSet<u32>,
}

/// The report of one run. It holds no value from the extract: entries are
/// named by list identifier and index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconcileReport {
    pub outcome: RunOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<&'static str>,
    /// The requirement's handle.
    pub requirement: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extract_id: Option<String>,
    /// The SHA-256 digest of the whole extract, once it was read to its end.
    /// It names the run for the run commands.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    pub records_read: u64,
    pub matched: u64,
    pub ignored: BTreeMap<&'static str, u64>,
    pub suspended: u64,
    pub source_says_revoked: u64,
    /// The entries, as `<list-id>/<index>`, that were already suspended when
    /// the run applied a revoked record to them. The run wrote no transition
    /// for them, so a run decision does not reach them: an operator revokes
    /// each one by its entry.
    pub already_suspended_source_says_revoked: Vec<String>,
    pub valid_for_suspended: u64,
    pub absent: u64,
    /// The live entries no record matched whose credential was issued after
    /// the extract's `publishedAt`, less the clock-skew allowance. The run
    /// leaves them as they are.
    pub issued_after_extract: u64,
    pub stale_or_equal: u64,
    pub guard: GuardReport,
    /// After a guard stop, the flag to rerun with once a person accepts
    /// the count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rerun_with: Option<String>,
    /// Whether the requirement's staleness clock moved to the extract's
    /// `publishedAt`.
    pub staleness_clock_advanced: bool,
    /// Whether the extract file was removed when the run ended.
    pub extract_removed: bool,
}

impl ReconcileReport {
    fn new(handle: &str, maximum_change_percent: u32) -> Self {
        Self {
            outcome: RunOutcome::Refused,
            refusal: None,
            requirement: handle.to_owned(),
            extract_id: None,
            digest: None,
            run_id: None,
            records_read: 0,
            matched: 0,
            ignored: BTreeMap::new(),
            suspended: 0,
            source_says_revoked: 0,
            already_suspended_source_says_revoked: Vec::new(),
            valid_for_suspended: 0,
            absent: 0,
            issued_after_extract: 0,
            stale_or_equal: 0,
            guard: GuardReport {
                maximum_change_percent,
                ..GuardReport::default()
            },
            rerun_with: None,
            staleness_clock_advanced: false,
            extract_removed: false,
        }
    }

    fn ignore(&mut self, reason: &'static str) {
        *self.ignored.entry(reason).or_default() += 1;
    }

    fn refuse(&mut self, refusal: ExtractRefusal) {
        self.outcome = RunOutcome::Refused;
        self.refusal = Some(refusal.as_str());
    }

    /// The command's exit code: 0 applied, 4 guard stop, 1 otherwise.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self.outcome {
            RunOutcome::Applied => 0,
            RunOutcome::GuardStopped => 4,
            RunOutcome::Refused | RunOutcome::Failed => 1,
        }
    }

    fn audit_record(
        &self,
        assurance_profile: AssuranceProfile,
        requirement_id: &str,
    ) -> EvidenceStatusRunAuditRecord {
        EvidenceStatusRunAuditRecord {
            assurance_profile,
            event_id: format!("urn:ulid:{}", ulid::Ulid::generate()),
            occurred_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            cause: StatusAuditCause::Reconciliation,
            requirement: requirement_id.to_owned(),
            run_id: self.run_id.clone(),
            extract_digest: self.digest.clone(),
            extract_id: self.extract_id.clone(),
            outcome: match self.outcome {
                RunOutcome::Applied => StatusRunOutcome::Applied,
                RunOutcome::GuardStopped => StatusRunOutcome::GuardStopped,
                RunOutcome::Refused => StatusRunOutcome::Refused,
                RunOutcome::Failed => StatusRunOutcome::Failed,
            },
            refusal: self.refusal.map(str::to_owned),
            guard: StatusRunGuard {
                live_entries: self.guard.live_entries,
                would_suspend: self.guard.would_suspend,
                maximum_change_percent: self.guard.maximum_change_percent,
                accepted_bound: self.guard.accepted,
                missing_pseudonym_key_versions: self.guard.missing_pseudonym_key_versions.clone(),
            },
            counts: StatusRunCounts {
                records_read: self.records_read,
                matched: self.matched,
                ignored: self
                    .ignored
                    .iter()
                    .map(|(reason, count)| ((*reason).to_owned(), *count))
                    .collect(),
                suspended: self.suspended,
                source_says_revoked: self.source_says_revoked,
                already_suspended_source_says_revoked: self
                    .already_suspended_source_says_revoked
                    .len() as u64,
                valid_for_suspended: self.valid_for_suspended,
                absent: self.absent,
                issued_after_extract: self.issued_after_extract,
                stale_or_equal: self.stale_or_equal,
            },
        }
    }
}

/// A record that matched live entries: only its pseudonyms, revision and
/// mapped status are kept.
struct MatchedRecord {
    lookups: Vec<StatusPseudonym>,
    revision: SourceRevision,
    status: EntryStatus,
    entries: Vec<usize>,
    latest: Option<ObservedRevision>,
}

impl MatchedRecord {
    /// Whether the record is applied: strictly newer than the latest
    /// observation, or that same observation again, so a run that failed
    /// after recording it completes on a rerun.
    fn applies(&self, mapping_version: MappingVersion) -> bool {
        newer_than(self.revision.get(), mapping_version, self.latest)
            || self.latest
                == Some(ObservedRevision {
                    revision: self.revision.get(),
                    mapping_version: mapping_version.column(),
                    status: self.status,
                })
    }
}

/// Run one reconciliation of `request.mapping`'s requirement with its
/// extract, then remove the extract file and write the run's audit record,
/// whatever the outcome. Returns the report; an `Err` is only an audit
/// failure for the run record, after the report's outcome was reached.
pub async fn reconcile(
    ledger: &StatusLedger,
    pool: &ReservedPool,
    audit: &EvidenceAuditLog,
    assurance_profile: AssuranceProfile,
    request: &ReconcileRequest<'_>,
) -> Result<ReconcileReport, StatusError> {
    let mapping = request.mapping;
    let mut report = ReconcileReport::new(
        &mapping.handle,
        mapping.mapping.maximum_change_percent.get(),
    );
    if let Err(error) = run(ledger, pool, audit, assurance_profile, request, &mut report).await {
        tracing::warn!(error = %error, "a credential status reconciliation run stopped on a ledger or audit failure");
        report.outcome = RunOutcome::Failed;
    }
    report.extract_removed = match std::fs::remove_file(request.extract) {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(error.kind = ?error.kind(), "the reconciliation extract could not be removed");
            false
        }
    };
    audit
        .append_status_run(&report.audit_record(assurance_profile, &mapping.requirement_id))
        .await
        .map_err(|error| {
            tracing::warn!(error = %error, "the reconciliation run record could not be audited");
            StatusError::RecordRefused
        })?;
    Ok(report)
}

async fn run(
    ledger: &StatusLedger,
    pool: &ReservedPool,
    audit: &EvidenceAuditLog,
    assurance_profile: AssuranceProfile,
    request: &ReconcileRequest<'_>,
    report: &mut ReconcileReport,
) -> Result<(), StatusError> {
    let mapping = request.mapping;
    let requirement_id = mapping.requirement_id.as_str();
    let view = ledger.reconciliation_view(pool, requirement_id).await?;
    let entries = view.entries;
    let mut by_pseudonym: HashMap<StatusPseudonym, Vec<usize>> = HashMap::new();
    for (index, entry) in entries.iter().enumerate() {
        by_pseudonym.entry(entry.pseudonym).or_default().push(index);
    }

    // Read and check the whole extract, keeping only matched records.
    let keys = ledger.pseudonym_keys();
    let mut seen = vec![false; entries.len()];
    let mut matched: Vec<MatchedRecord> = Vec::new();
    let mut keying_failed: Option<StatusError> = None;
    let file = match File::open(request.extract) {
        Ok(file) => file,
        Err(_) => {
            report.refuse(ExtractRefusal::Unreadable);
            return Ok(());
        }
    };
    let fields: Vec<&str> = mapping
        .mapping
        .fields
        .iter()
        .map(|(_, source_field)| source_field.as_str())
        .chain([mapping.mapping.status_field.as_str()])
        .collect();
    let expected = ExpectedExtract {
        publisher: mapping.mapping.publisher.as_str(),
        handle: &mapping.handle,
        fields: &fields,
    };
    let read = read_extract(file, expected, |revision, projection| {
        report.records_read += 1;
        let (subject, status) = match mapping.read(&projection, false) {
            Ok(read) => read,
            Err(reason) => {
                report.ignore(reason.as_str());
                return Ok(());
            }
        };
        let lookups = match keys.lookup_pseudonyms(&subject) {
            Ok(lookups) => lookups,
            Err(error) => {
                keying_failed = Some(error.into());
                return Err(ExtractRefusal::RecordInvalid);
            }
        };
        let mut hits: Vec<usize> = Vec::new();
        for lookup in &lookups {
            if let Some(indices) = by_pseudonym.get(lookup) {
                hits.extend(indices);
            }
        }
        if hits.is_empty() {
            report.ignore("unmatched");
            return Ok(());
        }
        for index in &hits {
            if std::mem::replace(&mut seen[*index], true) {
                return Err(ExtractRefusal::DuplicateEntry);
            }
        }
        let latest = lookups
            .iter()
            .filter_map(|lookup| view.observations.get(lookup).copied())
            .max_by_key(|observed| (observed.revision, observed.mapping_version));
        report.matched += 1;
        matched.push(MatchedRecord {
            lookups,
            revision,
            status,
            entries: hits,
            latest,
        });
        Ok(())
    });
    if let Some(error) = keying_failed {
        return Err(error);
    }
    let summary = match read {
        Ok(summary) => summary,
        Err(failure) => {
            report.extract_id = failure.extract_id;
            report.refuse(failure.refusal);
            return Ok(());
        }
    };
    report.extract_id = Some(summary.header.extract_id.clone());
    report.digest = Some(digest_text(&summary.digest));
    let run_instant = Utc::now();
    let skew = TimeDelta::from_std(ledger.clock_skew()).unwrap_or(TimeDelta::MAX);
    let published_at = summary.header.published_at;
    if run_instant
        .checked_add_signed(skew)
        .is_some_and(|latest| published_at > latest)
    {
        report.refuse(ExtractRefusal::PublishedInFuture);
        return Ok(());
    }
    // The guard: valid entries the run would suspend, against live entries.
    let valid = |index: &usize| entries[*index].status == EntryStatus::Valid;
    let mut would_suspend = matched
        .iter()
        .filter(|record| {
            record.status != EntryStatus::Valid && record.applies(request.mapping_version)
        })
        .map(|record| record.entries.iter().filter(|index| valid(index)).count() as u64)
        .sum::<u64>();
    // An entry whose source data is newer than the extract may describe a
    // record the extract could not hold yet, so its absence says nothing. A
    // credential evaluated from older data, even one issued later, is
    // absent. A skew too large to subtract leaves no entry absent.
    let covered_until = published_at.checked_sub_signed(skew);
    let (issued_after, absent): (Vec<usize>, Vec<usize>) = (0..entries.len())
        .filter(|index| !seen[*index])
        .partition(|index| {
            covered_until.is_none_or(|until| entries[*index].source_data_until() > until)
        });
    report.issued_after_extract = issued_after.len() as u64;
    would_suspend += absent.iter().filter(|index| valid(index)).count() as u64;
    let missing_keys: BTreeSet<u32> = absent
        .iter()
        .filter(|index| valid(index))
        .map(|index| entries[*index].pseudonym.key_version())
        .filter(|version| keys.ring().keys().all(|key| key.version() != *version))
        .map(KeyVersion::get)
        .collect();
    let lacks_a_key = !missing_keys.is_empty();
    let live = entries.len() as u64;
    report.guard.live_entries = live;
    report.guard.would_suspend = would_suspend;
    report.guard.accepted = request.accept_guard;
    report.guard.missing_pseudonym_key_versions = missing_keys;
    let allowed = u64::from(report.guard.maximum_change_percent) * live;
    let accepted = request
        .accept_guard
        .is_some_and(|bound| would_suspend <= bound);
    if (would_suspend * 100 > allowed || lacks_a_key) && !accepted {
        report.outcome = RunOutcome::GuardStopped;
        report.rerun_with = Some(format!("--accept-guard {would_suspend}"));
        return Ok(());
    }

    // Apply, under the mapping version every write must name. The
    // registration names every mapped requirement, as startup does, so it
    // stops no clock of theirs: a run that fails part way leaves its own clock
    // where the last complete run set it, and the run moves only its own
    // clock once it has applied.
    let registration = ledger
        .register_mapping_version(pool, request.mapping_version, request.mapped_requirements)
        .await?;
    if matches!(registration, MappingRegistration::Superseded { .. }) {
        report.refuse(ExtractRefusal::MappingSuperseded);
        return Ok(());
    }
    let run_id = Uuid::new_v4();
    report.run_id = Some(format!("urn:uuid:{run_id}"));
    let apply = Apply {
        ledger,
        pool,
        audit,
        assurance_profile,
        requirement_id,
        mapping_version: request.mapping_version,
        run_id,
        digest: summary.digest,
        source_time: SourceTime::new(published_at),
    };
    for record in &matched {
        let observation = Observation {
            status: record.status,
            revision: record.revision,
            captured_at: published_at,
            mapping_version: request.mapping_version,
        };
        let recorded = ledger
            .record_keyed_observation(pool, requirement_id, &record.lookups, &observation)
            .await?;
        if recorded == ObservationOutcome::Stale && !record.applies(request.mapping_version) {
            report.stale_or_equal += 1;
            continue;
        }
        let reason = match record.status {
            EntryStatus::Valid => {
                // A valid record lifts no suspension: the observation feeds
                // the pending list, and only an operator reinstates.
                report.valid_for_suspended += record
                    .entries
                    .iter()
                    .filter(|index| entries[**index].status == EntryStatus::Suspended)
                    .count() as u64;
                continue;
            }
            EntryStatus::Suspended => SOURCE_CHANGE_REASON,
            EntryStatus::Invalid => SOURCE_REVOKED_REASON,
        };
        for index in &record.entries {
            apply
                .suspend(&entries[*index], reason, Some(record.revision), report)
                .await?;
        }
    }
    for index in &absent {
        report.absent += 1;
        apply
            .suspend(&entries[*index], SOURCE_ABSENT_REASON, None, report)
            .await?;
    }
    ledger
        .advance_staleness_clock(pool, requirement_id, published_at, run_instant)
        .await?;
    report.staleness_clock_advanced = true;
    report.outcome = RunOutcome::Applied;
    Ok(())
}

/// `<list-id>/<index>`, the form `--entry` takes.
fn entry_text(entry: &KeyedEntry) -> String {
    format!("{}/{}", entry.entry.list_id(), entry.entry.idx())
}

/// What every transition of one run carries.
struct Apply<'a> {
    ledger: &'a StatusLedger,
    pool: &'a ReservedPool,
    audit: &'a EvidenceAuditLog,
    assurance_profile: AssuranceProfile,
    requirement_id: &'a str,
    mapping_version: MappingVersion,
    run_id: Uuid,
    digest: [u8; 32],
    source_time: SourceTime,
}

impl Apply<'_> {
    /// Suspend one entry through the ledger's one write path, audited with
    /// cause reconciliation.
    async fn suspend(
        &self,
        entry: &KeyedEntry,
        reason: &str,
        revision: Option<SourceRevision>,
        report: &mut ReconcileReport,
    ) -> Result<(), StatusError> {
        let entry_reference = self
            .audit
            .status_entry_reference(entry.entry.list_id().as_str(), entry.entry.idx())
            .map_err(|_| StatusError::RecordRefused)?;
        let request = TransitionRequest {
            entry: entry.entry.clone(),
            to: EntryStatus::Suspended,
            reason: ReasonCategory::new(reason)?,
            provenance: Provenance::Reconciliation {
                mapping_version: self.mapping_version,
                run_id: self.run_id,
                extract_digest: self.digest,
                revision,
            },
            source_time: Some(self.source_time),
        };
        let outcome = self
            .ledger
            .apply_transition_recorded(self.pool, &request, |outcome| {
                let record = transition_audit_record(
                    self.assurance_profile,
                    entry_reference,
                    self.requirement_id,
                    &request,
                    outcome,
                );
                async move {
                    self.audit.append_status(&record).await.map_err(|error| {
                        tracing::warn!(
                            error = %error,
                            "the status audit refused a reconciliation change; nothing was applied"
                        );
                        StatusError::RecordRefused
                    })
                }
            })
            .await?;
        match outcome {
            TransitionOutcome::Applied { .. } => {
                report.suspended += 1;
                if reason == SOURCE_REVOKED_REASON {
                    report.source_says_revoked += 1;
                }
            }
            TransitionOutcome::StaleRevision | TransitionOutcome::StaleSource => {
                report.stale_or_equal += 1;
            }
            TransitionOutcome::Unchanged(EntryStatus::Suspended)
                if reason == SOURCE_REVOKED_REASON =>
            {
                report
                    .already_suspended_source_says_revoked
                    .push(entry_text(entry));
            }
            TransitionOutcome::Unchanged(_) | TransitionOutcome::Refused(_) => {}
        }
        Ok(())
    }
}

/// The person's decision on what one run left for them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunDecision {
    /// Revoke the entries the run suspended because the source says revoked.
    ConfirmRevoked,
    /// Reinstate the entries the run suspended because their subject was
    /// absent.
    ReinstateAbsent,
}

impl RunDecision {
    const fn action(self) -> OperatorAction {
        match self {
            Self::ConfirmRevoked => OperatorAction::Revoke,
            Self::ReinstateAbsent => OperatorAction::Reinstate,
        }
    }

    const fn suspension_reason(self) -> &'static str {
        match self {
            Self::ConfirmRevoked => SOURCE_REVOKED_REASON,
            Self::ReinstateAbsent => SOURCE_ABSENT_REASON,
        }
    }
}

/// Apply a person's decision to every entry the run with `digest` suspended
/// for the decision's reason and that is still in the state the run left
/// it, one operator change per entry. The entries are found from the
/// transitions rows the run wrote, so an entry that was already suspended
/// when the run read revoked is not among them; the run's report lists it.
#[allow(clippy::too_many_arguments)]
pub async fn decide_run(
    ledger: &StatusLedger,
    pool: &ReservedPool,
    audit: &EvidenceAuditLog,
    assurance_profile: AssuranceProfile,
    digest: &[u8; 32],
    decision: RunDecision,
    actor: &OperatorActor,
    case_reference: &CaseReference,
    reason: &ReasonCategory,
) -> Result<OperatorReport, StatusError> {
    let suspension = ReasonCategory::new(decision.suspension_reason())?;
    let entries = ledger.run_suspensions(pool, digest, &suspension).await?;
    let mut total = OperatorReport {
        action: decision.action().as_str(),
        ..OperatorReport::default()
    };
    for entry in entries {
        let change = OperatorChange {
            action: decision.action(),
            target: StatusTarget::Entry(entry),
            actor: actor.clone(),
            case_reference: case_reference.clone(),
            reason: reason.clone(),
        };
        let report = ledger
            .apply_operator_change(pool, audit, assurance_profile, &change)
            .await?;
        total.matched += report.matched;
        total.changed += report.changed;
        total.unchanged += report.unchanged;
        for (refusal, count) in report.refused {
            *total.refused.entry(refusal).or_default() += count;
        }
    }
    Ok(total)
}

//! Operator actions on credential status: suspend, revoke and reinstate,
//! and the list of pending reinstatements an operator may approve by
//! reinstating.
//!
//! This is the one operator write path. The `evidence credential-status`
//! subcommands use it, and the authenticated HTTP routes use it under an
//! idempotency key ([`StatusLedger::apply_operator_request`]); both name
//! their actor through [`OperatorActor`]. Every change is the ledger
//! step a hook takes, a transition with operator provenance, and each writes
//! its status audit record before it commits.
//!
//! The operator reference and the case reference are keyed under the audit
//! pseudonymization key before they reach the ledger or the audit, so
//! neither stores the raw value. A subject target is keyed with the
//! pseudonym ring the moment the ledger looks it up, and its selector
//! values are never written, logged or audited.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use async_trait::async_trait;
use chrono::SecondsFormat;
use registry_platform_audit::operator_reason::OperatorReference;
use serde::Serialize;

use super::apply::{begin, ChangeOutcome, ChangeRecorder, StatusChange};
use super::database::CredentialStatus;
use super::error::StatusError;
use super::ledger::{StatusEntry, StatusLedger, StatusListId};
use super::pending::PendingReinstatement;
use super::pools::ReservedPool;
use super::provenance::{
    Provenance, ProvenanceText, ReasonCategory, TransitionOutcome, TransitionRequest,
};
use super::pseudonym::StatusSubject;
use super::transition::{EntryStatus, Refusal, TransitionCause};
use crate::audit::{
    EvidenceAuditLog, EvidenceStatusAuditRecord, StatusAuditCause, StatusAuditOutcome,
    StatusAuditStatus, STATUS_CASE_REFERENCE_DOMAIN, STATUS_OPERATOR_REFERENCE_DOMAIN,
    STATUS_REFERENCE_SCOPE,
};
use crate::config::{AssuranceProfile, EvidenceConfig, SelectorField};
use crate::model::SelectorValue;

/// The refusal of a malformed `--operator-reference`, worded as Base
/// Registry Engine words it; the grammar is the shared platform one.
pub const OPERATOR_REFERENCE_GRAMMAR_MESSAGE: &str = "--operator-reference must be 1 to 64 ASCII characters (letters, digits, and . _ : / # -), starting with an ASCII letter or digit. Pass an identifier such as OPS-1042 and keep free text in the change or ticket record";

/// Longest accepted case reference, in bytes.
const MAXIMUM_CASE_REFERENCE_BYTES: usize = 256;

/// Who asks for an operator change.
#[derive(Clone)]
pub enum OperatorActor {
    /// An operator reference stated on the command line, in the shared
    /// operator reference grammar.
    Stated {
        operator_reference: OperatorReference,
    },
    /// The verified subject of an authenticated route caller.
    Authenticated { subject: String },
}

impl OperatorActor {
    /// The raw value the keyed operator reference is derived from. Each
    /// kind is tagged so a stated reference and a route subject that happen
    /// to be equal never share a keyed reference.
    fn keyed_input(&self) -> String {
        match self {
            Self::Stated { operator_reference } => {
                format!("stated:{}", operator_reference.as_str())
            }
            Self::Authenticated { subject } => format!("authenticated:{subject}"),
        }
    }
}

impl fmt::Debug for OperatorActor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Stated { .. } => "OperatorActor::Stated([REDACTED])",
            Self::Authenticated { .. } => "OperatorActor::Authenticated([REDACTED])",
        })
    }
}

/// The reference of the case an operator change belongs to: 1 to 256 bytes
/// with no control characters. It is keyed before it is stored, and `Debug`
/// shows its length only.
#[derive(Clone, PartialEq, Eq)]
pub struct CaseReference(String);

impl CaseReference {
    pub fn new(value: &str) -> Result<Self, StatusError> {
        let valid = (1..=MAXIMUM_CASE_REFERENCE_BYTES).contains(&value.len())
            && !value.chars().any(char::is_control);
        if valid {
            Ok(Self(value.to_owned()))
        } else {
            Err(StatusError::InvalidInput(
                "a case reference must be 1 to 256 bytes with no control characters",
            ))
        }
    }
}

impl fmt::Debug for CaseReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "CaseReference({} bytes)", self.0.len())
    }
}

/// What an operator action acts on.
#[derive(Clone, Debug)]
pub enum StatusTarget {
    /// One entry, as a credential's status reference names it.
    Entry(StatusEntry),
    /// Every unexpired entry issued for one requirement to one subject. A
    /// requirement whose subject role accepts several lookups may give
    /// several keyed subjects; their entries are joined.
    Subject {
        requirement_id: String,
        subjects: Vec<StatusSubject>,
    },
}

impl StatusTarget {
    /// Parse `<list-id>/<index>`, the list identifier at the end of a
    /// credential's status list URI and its `idx`.
    pub fn parse_entry(value: &str) -> Result<Self, StatusError> {
        let refused = StatusError::InvalidInput(
            "an entry is <list-id>/<index>: the list identifier from the status list URI and the \
             credential's idx",
        );
        let (list_id, idx) = value.split_once('/').ok_or(refused)?;
        let list_id = StatusListId::parse(list_id).map_err(|_| {
            StatusError::InvalidInput("the entry's list identifier is not a status list identifier")
        })?;
        let canonical = !idx.is_empty()
            && idx.bytes().all(|byte| byte.is_ascii_digit())
            && (idx == "0" || !idx.starts_with('0'));
        let idx = idx
            .parse::<u32>()
            .ok()
            .filter(|idx| canonical && i32::try_from(*idx).is_ok())
            .ok_or(StatusError::InvalidInput(
                "the entry's index is not a non-negative decimal integer",
            ))?;
        Ok(Self::Entry(StatusEntry::new(list_id, idx)))
    }

    /// The subject target of `selectors` (each `name=value`) for the
    /// requirement whose handle is `handle`, which must declare
    /// `credentialStatus`. Each lookup of the requirement's subject roles
    /// whose fields are exactly the named ones gives one subject. No error
    /// repeats a value.
    pub fn subject(
        config: &EvidenceConfig,
        handle: &str,
        selectors: &[String],
    ) -> Result<Self, StatusError> {
        let requirement = config
            .requirements
            .iter()
            .find(|requirement| requirement.handle == handle)
            .ok_or(StatusError::InvalidInput("no requirement has this handle"))?;
        if requirement.credential_status.is_none() {
            return Err(StatusError::InvalidInput(
                "the requirement does not declare credentialStatus",
            ));
        }
        let mut supplied = BTreeMap::new();
        for selector in selectors {
            let (name, value) = selector
                .split_once('=')
                .ok_or(StatusError::InvalidInput("a selector is name=value"))?;
            if name.is_empty() || supplied.insert(name, value).is_some() {
                return Err(StatusError::InvalidInput(
                    "each selector names one field, once",
                ));
            }
        }
        let mut subjects = Vec::new();
        let profiles = requirement
            .subject_roles
            .iter()
            .flat_map(|role| role.selector_profiles.iter());
        for profile_id in profiles {
            let Some(profile) = config.selector_profiles.get(profile_id) else {
                continue;
            };
            let names: BTreeSet<&str> = profile.fields.iter().map(|(name, _)| name).collect();
            if names != supplied.keys().copied().collect() {
                continue;
            }
            let mut values = BTreeMap::new();
            for (name, field) in profile.fields.iter() {
                let text = supplied[name];
                let value = match field {
                    SelectorField::Integer { .. } => SelectorValue::Integer(
                        text.parse()
                            .map_err(|_| StatusError::from(super::PseudonymError::Selector))?,
                    ),
                    SelectorField::Boolean {} => SelectorValue::Boolean(match text {
                        "true" => true,
                        "false" => false,
                        _ => return Err(super::PseudonymError::Selector.into()),
                    }),
                    _ => SelectorValue::String(text.to_owned()),
                };
                values.insert(name.to_owned(), value);
            }
            subjects.push(StatusSubject::from_named_values(
                profile_id, profile, &values,
            )?);
        }
        if subjects.is_empty() {
            return Err(StatusError::InvalidInput(
                "the selectors are not the fields of a lookup of the requirement's subject roles",
            ));
        }
        Ok(Self::Subject {
            requirement_id: requirement.id.clone(),
            subjects,
        })
    }

    /// The entries the target names now.
    async fn entries(
        &self,
        ledger: &StatusLedger,
        pool: &ReservedPool,
    ) -> Result<Vec<StatusEntry>, StatusError> {
        match self {
            Self::Entry(entry) => Ok(vec![entry.clone()]),
            Self::Subject {
                requirement_id,
                subjects,
            } => {
                let mut entries = BTreeSet::new();
                for subject in subjects {
                    entries.extend(ledger.live_entries(pool, requirement_id, subject).await?);
                }
                Ok(entries.into_iter().collect())
            }
        }
    }
}

/// The operator actions that change status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorAction {
    Suspend,
    Revoke,
    /// Move a SUSPENDED entry back to VALID. It is also how an operator
    /// approves a pending reinstatement.
    Reinstate,
}

impl OperatorAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Suspend => "suspend",
            Self::Revoke => "revoke",
            Self::Reinstate => "reinstate",
        }
    }
}

/// One operator change request.
#[derive(Clone, Debug)]
pub struct OperatorChange {
    pub action: OperatorAction,
    pub target: StatusTarget,
    pub actor: OperatorActor,
    pub case_reference: CaseReference,
    pub reason: ReasonCategory,
}

/// What an operator change did, with no selector value, list identifier or
/// index in it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperatorReport {
    pub action: &'static str,
    /// Entries the target named.
    pub matched: usize,
    pub changed: usize,
    pub unchanged: usize,
    /// Refused entries, counted by closed reason.
    pub refused: BTreeMap<&'static str, usize>,
}

impl OperatorReport {
    /// Whether every named entry now holds the requested status, and the
    /// target named at least one.
    #[must_use]
    pub fn succeeded(&self) -> bool {
        self.matched > 0 && self.refused.is_empty()
    }

    fn refuse(&mut self, reason: &'static str) {
        *self.refused.entry(reason).or_default() += 1;
    }

    /// Count one entry's outcome. An unknown entry is a refusal; any other
    /// error stops the change.
    fn count(
        &mut self,
        outcome: Result<TransitionOutcome, StatusError>,
    ) -> Result<(), StatusError> {
        match outcome {
            Ok(TransitionOutcome::Applied { .. }) => self.changed += 1,
            Ok(TransitionOutcome::Unchanged(_)) => self.unchanged += 1,
            Ok(TransitionOutcome::Refused(Refusal::Terminal)) => self.refuse("revoked"),
            Ok(TransitionOutcome::Refused(Refusal::RaisePendingReinstatement)) => {
                self.refuse("pending-reinstatement");
            }
            Ok(TransitionOutcome::Refused(Refusal::RevocationByReconciliation)) => {
                self.refuse("not-revocable");
            }
            Ok(TransitionOutcome::StaleRevision | TransitionOutcome::StaleSource) => {
                self.refuse("stale");
            }
            Err(StatusError::UnknownEntry) => self.refuse("unknown-entry"),
            Err(error) => return Err(error),
        }
        Ok(())
    }
}

/// The idempotency key of one operator route request, as keyed references
/// only: the key scoped to the caller and the action, and the request.
#[derive(Clone, Copy, Debug)]
pub struct OperatorRequestKey<'a> {
    pub key_reference: &'a str,
    pub request_reference: &'a str,
}

/// What an operator route request under an idempotency key answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorRequestAnswer {
    /// The operator report as JSON: this request's, or the first one under
    /// the key. `changed` is whether this request moved an entry.
    Report { report: String, changed: bool },
    /// The key already names another request.
    KeyReused,
}

/// What every entry of one operator change shares: its keyed provenance,
/// its audit recorder and the status it asks for.
struct OperatorStep<'a> {
    provenance: Provenance,
    recorder: OperatorRecorder<'a>,
    to: EntryStatus,
}

impl<'a> OperatorStep<'a> {
    fn new(
        audit: &'a EvidenceAuditLog,
        assurance_profile: AssuranceProfile,
        change: &OperatorChange,
    ) -> Result<Self, OperatorError> {
        let operator = keyed(
            audit,
            STATUS_OPERATOR_REFERENCE_DOMAIN,
            &change.actor.keyed_input(),
        )?;
        let case_reference = keyed(
            audit,
            STATUS_CASE_REFERENCE_DOMAIN,
            &change.case_reference.0,
        )?;
        let provenance = Provenance::Operator {
            principals: vec![ProvenanceText::new(&operator)?],
            case_reference: ProvenanceText::new(&case_reference)?,
        };
        let to = match change.action {
            OperatorAction::Suspend => EntryStatus::Suspended,
            OperatorAction::Revoke => EntryStatus::Invalid,
            OperatorAction::Reinstate => EntryStatus::Valid,
        };
        Ok(Self {
            provenance,
            recorder: OperatorRecorder {
                audit,
                assurance_profile,
                operator,
            },
            to,
        })
    }

    fn request(&self, entry: StatusEntry, change: &OperatorChange) -> TransitionRequest {
        TransitionRequest {
            entry,
            to: self.to,
            reason: change.reason.clone(),
            provenance: self.provenance.clone(),
            source_time: None,
        }
    }
}

/// The pending reinstatements an operator may approve by reinstating.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingReport {
    pub pending: Vec<PendingItem>,
}

/// One pending reinstatement: the entry to pass to `reinstate`, and the
/// observed source change behind it, with no selector value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingItem {
    pub entry: String,
    pub requirement: String,
    pub source_revision: i64,
    pub observed_at: String,
}

/// Why an operator change could not run at all.
pub type OperatorError = StatusError;

impl CredentialStatus {
    /// [`StatusLedger::apply_operator_change`] on this deployment's ledger.
    /// A change that moved an entry asks the list publisher to republish.
    pub async fn apply_operator_change(
        &self,
        audit: &EvidenceAuditLog,
        assurance_profile: AssuranceProfile,
        change: &OperatorChange,
    ) -> Result<OperatorReport, OperatorError> {
        let report = self
            .ledger()
            .apply_operator_change(self.reserved(), audit, assurance_profile, change)
            .await?;
        if report.changed > 0 {
            self.publisher().notify_changed();
        }
        Ok(report)
    }

    /// [`StatusLedger::apply_operator_request`] on this deployment's
    /// ledger. A request that moved an entry asks the list publisher to
    /// republish.
    pub async fn apply_operator_request(
        &self,
        audit: &EvidenceAuditLog,
        assurance_profile: AssuranceProfile,
        change: &OperatorChange,
        key: &OperatorRequestKey<'_>,
    ) -> Result<OperatorRequestAnswer, OperatorError> {
        let answer = self
            .ledger()
            .apply_operator_request(self.reserved(), audit, assurance_profile, change, key)
            .await?;
        if matches!(answer, OperatorRequestAnswer::Report { changed: true, .. }) {
            self.publisher().notify_changed();
        }
        Ok(answer)
    }

    /// [`StatusLedger::pending_report`] on this deployment's ledger.
    pub async fn pending_report(
        &self,
        target: Option<&StatusTarget>,
    ) -> Result<PendingReport, OperatorError> {
        self.ledger().pending_report(self.reserved(), target).await
    }

    /// [`StatusLedger::pending_page`] on this deployment's ledger.
    pub(crate) async fn pending_page(
        &self,
        after: Option<&StatusEntry>,
        limit: u32,
    ) -> Result<PendingReport, StatusError> {
        self.ledger()
            .pending_page(self.reserved(), after, limit)
            .await
    }
}

impl StatusLedger {
    /// Apply one operator change to every entry its target names. Each
    /// entry is its own ledger transaction with its own audit record, so a
    /// dependency failure part way leaves the entries before it changed and
    /// is returned as the error.
    pub async fn apply_operator_change(
        &self,
        pool: &ReservedPool,
        audit: &EvidenceAuditLog,
        assurance_profile: AssuranceProfile,
        change: &OperatorChange,
    ) -> Result<OperatorReport, OperatorError> {
        let step = OperatorStep::new(audit, assurance_profile, change)?;
        let entries = change.target.entries(self, pool).await?;
        let mut report = OperatorReport {
            action: change.action.as_str(),
            matched: entries.len(),
            ..OperatorReport::default()
        };
        for entry in entries {
            let outcome = self
                .apply_change(pool, &step.request(entry, change), &step.recorder)
                .await;
            report.count(outcome)?;
        }
        Ok(report)
    }

    /// Apply one operator change to the one entry it names, under an
    /// idempotency key, in a single ledger transaction: claim the key, make
    /// the change, write its audit record and store the report, then commit.
    /// A concurrent request under the same key waits for that transaction,
    /// so it sees the stored report or, after a rollback, claims the key
    /// itself. A refused, stale or unknown entry, or any failure, rolls back
    /// the claim with the change, so a repeat runs again.
    pub async fn apply_operator_request(
        &self,
        pool: &ReservedPool,
        audit: &EvidenceAuditLog,
        assurance_profile: AssuranceProfile,
        change: &OperatorChange,
        key: &OperatorRequestKey<'_>,
    ) -> Result<OperatorRequestAnswer, OperatorError> {
        let StatusTarget::Entry(entry) = &change.target else {
            return Err(StatusError::InvalidInput(
                "an operator request names one entry",
            ));
        };
        let step = OperatorStep::new(audit, assurance_profile, change)?;
        let request = step.request(entry.clone(), change);
        request.validate()?;
        let mut client = pool.client().await?;
        let transaction = begin(&mut client).await?;
        let claimed = transaction
            .execute(
                &self.statements.claim_operator_request,
                &[&key.key_reference, &key.request_reference],
            )
            .await
            .map_err(|error| StatusError::database(&error))?;
        if claimed == 0 {
            let row = transaction
                .query_one(
                    &self.statements.read_operator_request,
                    &[&key.key_reference],
                )
                .await
                .map_err(|error| StatusError::database(&error))?;
            transaction
                .rollback()
                .await
                .map_err(|error| StatusError::database(&error))?;
            let recorded: String = row.get(0);
            if recorded != key.request_reference {
                return Ok(OperatorRequestAnswer::KeyReused);
            }
            // Only the claiming transaction ever sees a claim without its
            // report.
            let report: Option<String> = row.get(1);
            return report
                .map(|report| OperatorRequestAnswer::Report {
                    report,
                    changed: false,
                })
                .ok_or(StatusError::InvalidInput(
                    "the idempotency key holds no report",
                ));
        }
        let outcome = match self.decide_transition(&transaction, &request).await {
            Ok(decided) => {
                step.recorder.record(&decided.change(&request)).await?;
                Ok(decided.outcome)
            }
            Err(error) => Err(error),
        };
        let keep = matches!(
            outcome,
            Ok(TransitionOutcome::Applied { .. } | TransitionOutcome::Unchanged(_))
        );
        let mut report = OperatorReport {
            action: change.action.as_str(),
            matched: 1,
            ..OperatorReport::default()
        };
        report.count(outcome)?;
        let changed = report.changed > 0;
        let report = serde_json::to_string(&report)
            .map_err(|_| StatusError::InvalidInput("the operator report is not JSON"))?;
        if keep {
            transaction
                .execute(
                    &self.statements.complete_operator_request,
                    &[&key.key_reference, &report],
                )
                .await
                .map_err(|error| StatusError::database(&error))?;
            transaction
                .commit()
                .await
                .map_err(|error| StatusError::database(&error))?;
        } else {
            transaction
                .rollback()
                .await
                .map_err(|error| StatusError::database(&error))?;
        }
        Ok(OperatorRequestAnswer::Report { report, changed })
    }

    /// The pending reinstatements, of the target's entries only when a
    /// target is given.
    pub async fn pending_report(
        &self,
        pool: &ReservedPool,
        target: Option<&StatusTarget>,
    ) -> Result<PendingReport, OperatorError> {
        let filter = match target {
            Some(target) => Some(
                target
                    .entries(self, pool)
                    .await?
                    .into_iter()
                    .collect::<BTreeSet<_>>(),
            ),
            None => None,
        };
        let pending = self
            .pending_reinstatements(pool, None, None)
            .await?
            .into_iter()
            .filter(|pending| {
                filter
                    .as_ref()
                    .is_none_or(|entries| entries.contains(&pending.entry))
            })
            .map(pending_item)
            .collect();
        Ok(PendingReport { pending })
    }

    /// At most `limit` pending reinstatements after the entry `after`, or
    /// from the first, by list and index.
    pub async fn pending_page(
        &self,
        pool: &ReservedPool,
        after: Option<&StatusEntry>,
        limit: u32,
    ) -> Result<PendingReport, StatusError> {
        let pending = self
            .pending_reinstatements(pool, after, Some(limit))
            .await?
            .into_iter()
            .map(pending_item)
            .collect();
        Ok(PendingReport { pending })
    }
}

fn pending_item(pending: PendingReinstatement) -> PendingItem {
    PendingItem {
        entry: format!("{}/{}", pending.entry.list_id(), pending.entry.idx()),
        requirement: pending.requirement_id,
        source_revision: pending.source_revision.get(),
        observed_at: pending
            .observed_at
            .to_rfc3339_opts(SecondsFormat::Secs, true),
    }
}

/// A value keyed under the audit pseudonymization key, as
/// `hmac-sha256:v<version>:<hex>`.
fn keyed(audit: &EvidenceAuditLog, domain: &str, value: &str) -> Result<String, StatusError> {
    audit
        .pseudonym(domain, STATUS_REFERENCE_SCOPE, value.as_bytes())
        .map_err(|_| StatusError::RecordRefused)
}

/// Writes the status audit record of each operator change before it
/// commits.
struct OperatorRecorder<'a> {
    audit: &'a EvidenceAuditLog,
    assurance_profile: AssuranceProfile,
    /// The keyed operator reference.
    operator: String,
}

#[async_trait]
impl ChangeRecorder for OperatorRecorder<'_> {
    async fn record(&self, change: &StatusChange<'_>) -> Result<(), StatusError> {
        let event = status_audit_event(self.audit, self.assurance_profile, change, &self.operator)?;
        self.audit
            .append_status(&event)
            .await
            .map_err(|_| StatusError::RecordRefused)
    }
}

/// The audit record of one decided change. `operator` is the keyed
/// reference of the operator who made or approved it.
pub(crate) fn status_audit_event(
    audit: &EvidenceAuditLog,
    assurance_profile: AssuranceProfile,
    change: &StatusChange<'_>,
    operator: &str,
) -> Result<EvidenceStatusAuditRecord, StatusError> {
    let entry_reference = audit
        .status_entry_reference(change.entry.list_id().as_str(), change.entry.idx())
        .map_err(|_| StatusError::RecordRefused)?;
    let status = |status: EntryStatus| match status {
        EntryStatus::Valid => StatusAuditStatus::Valid,
        EntryStatus::Suspended => StatusAuditStatus::Suspended,
        EntryStatus::Invalid => StatusAuditStatus::Revoked,
    };
    let to = match change.outcome {
        ChangeOutcome::Unchanged => change.current,
        _ => change.requested,
    };
    let names_operator = change.cause == TransitionCause::Operator;
    let mut record = EvidenceStatusAuditRecord::transition(
        assurance_profile,
        entry_reference,
        match change.cause {
            TransitionCause::Hook => StatusAuditCause::Hook,
            TransitionCause::Operator => StatusAuditCause::Operator,
            TransitionCause::Reconciliation => StatusAuditCause::Reconciliation,
        },
        match change.outcome {
            ChangeOutcome::Applied => StatusAuditOutcome::Applied,
            ChangeOutcome::Unchanged => StatusAuditOutcome::Unchanged,
            ChangeOutcome::Stale => StatusAuditOutcome::Stale,
            ChangeOutcome::RefusedTerminal => StatusAuditOutcome::RefusedTerminal,
            ChangeOutcome::RefusedReinstatement | ChangeOutcome::RefusedRevocation => {
                StatusAuditOutcome::RefusedUnauthorized
            }
        },
    );
    record.requirement = Some(change.requirement_id.to_owned());
    record.from = Some(status(change.current));
    record.to = Some(status(to));
    record.reason_category = Some(change.reason.as_str().to_owned());
    record.operator = names_operator.then(|| operator.to_owned());
    record.source_revision = change.source_revision.map(|revision| revision.get());
    record.mapping_version = change.mapping_version.map(|version| version.get());
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::{CaseReference, OperatorActor, StatusTarget};
    use registry_platform_audit::operator_reason::OperatorReference;

    #[test]
    fn an_entry_target_is_a_list_identifier_and_a_decimal_index() {
        let list = "AAAAAAAAAAAAAAAAAAAAAA";
        let StatusTarget::Entry(entry) = StatusTarget::parse_entry(&format!("{list}/0")).unwrap()
        else {
            panic!("an entry target");
        };
        assert_eq!(entry.list_id().as_str(), list);
        assert_eq!(entry.idx(), 0);
        assert!(StatusTarget::parse_entry(&format!("{list}/2147483647")).is_ok());
        for refused in [
            String::new(),
            list.to_owned(),
            format!("{list}/"),
            format!("{list}/-1"),
            format!("{list}/01"),
            format!("{list}/+1"),
            format!("{list}/1 "),
            format!("{list}/2147483648"),
            "short/1".to_owned(),
            format!("{list}/1/2"),
        ] {
            assert!(StatusTarget::parse_entry(&refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_case_reference_is_bounded_and_never_formats() {
        assert!(CaseReference::new("").is_err());
        assert!(CaseReference::new(&"c".repeat(256)).is_ok());
        assert!(CaseReference::new(&"c".repeat(257)).is_err());
        assert!(CaseReference::new("case\n1").is_err());
        assert_eq!(
            format!("{:?}", CaseReference::new("CASE-SECRET").unwrap()),
            "CaseReference(11 bytes)"
        );
    }

    #[test]
    fn an_actor_never_formats_its_value_and_kinds_key_apart() {
        let stated = OperatorActor::Stated {
            operator_reference: OperatorReference::parse("OPS-1042").unwrap(),
        };
        let authenticated = OperatorActor::Authenticated {
            subject: "OPS-1042".to_owned(),
        };
        assert!(!format!("{stated:?}").contains("OPS-1042"));
        assert!(!format!("{authenticated:?}").contains("OPS-1042"));
        assert_ne!(stated.keyed_input(), authenticated.keyed_input());
    }
}

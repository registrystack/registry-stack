//! Signed source changes reaching credential status.
//!
//! A publisher the runtime file lists under `credentialStatus.hookSources`
//! posts Standard Webhooks deliveries of record changes. The intake verifies
//! each delivery under that publisher's keys, accepts record subjects only,
//! and finds the requirements whose `credentialStatus.sourceChanges` names
//! the publisher and the record type. For each, it names the subject from the
//! record's projected values, maps the record's status value, records the
//! observation, and only then applies hook transitions to the subject's live
//! entries, so an allocation that commits later inherits the observation.
//!
//! Automation may pause access and only a person makes it permanent: a value
//! the mapping names `revoked` relays a decision recorded at the source, a
//! tombstone only suspends, a value mapped to `valid` reinstates nothing, and
//! a value the mapping does not name changes nothing. Nothing here logs,
//! audits or stores a selector value, a record identifier or a source value.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use registry_platform_authcommon::FailedCheck;
use registry_platform_crypto::delivery_signature::DeliveryKeys;
use registry_platform_hooks::receiver::{
    verify_hook_delivery, DeliveryFreshness, HookDelivery, HookDeliveryFailureClass,
};
use registry_platform_hooks::{EventSubject, HookEnvelope};
use registry_platform_yaml::ExternalId;
use serde_json::{Map, Value};

use crate::audit::{
    EvidenceAuditLog, EvidenceStatusAuditRecord, StatusAuditCause, StatusAuditOutcome,
    StatusAuditStatus,
};
use crate::config::{
    AssuranceProfile, EvidenceConfig, MappedStatus, SelectorProfile, SourceChangeMapping,
};
use crate::status::{
    CredentialStatus, EntryStatus, MappingVersion, Observation, ObservationOutcome, Provenance,
    ProvenanceText, ReasonCategory, Refusal, SourceRevision, SourceTime, StatusError,
    StatusSubject, TransitionCause, TransitionOutcome, TransitionRequest,
};

/// The reason category of a mapped status change.
const SOURCE_CHANGE_REASON: &str = "source-change";
/// The reason category of a tombstone's suspension.
const SOURCE_TOMBSTONE_REASON: &str = "source-tombstone";

/// Why an authenticated delivery changed nothing. Each is counted, and the
/// delivery is still acknowledged, so the publisher does not retry it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IgnoredChange {
    /// No requirement maps the publisher's record type.
    RecordType,
    /// The record change is not a creation, a patch or a tombstone.
    Trigger,
    /// A selector field is missing or null.
    SelectorMissing,
    /// A selector field does not fit the lookup.
    SelectorInvalid,
    /// The status field is missing or null.
    StatusMissing,
    /// The status value is one the mapping does not name.
    StatusUnmapped,
    /// The record revision is not newer than the one already observed.
    Stale,
}

impl IgnoredChange {
    /// Every reason, in declaration order.
    pub const ALL: [Self; 7] = [
        Self::RecordType,
        Self::Trigger,
        Self::SelectorMissing,
        Self::SelectorInvalid,
        Self::StatusMissing,
        Self::StatusUnmapped,
        Self::Stale,
    ];

    /// The closed metric label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RecordType => "record-type",
            Self::Trigger => "trigger",
            Self::SelectorMissing => "selector-missing",
            Self::SelectorInvalid => "selector-invalid",
            Self::StatusMissing => "status-missing",
            Self::StatusUnmapped => "status-unmapped",
            Self::Stale => "stale",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::RecordType => 0,
            Self::Trigger => 1,
            Self::SelectorMissing => 2,
            Self::SelectorInvalid => 3,
            Self::StatusMissing => 4,
            Self::StatusUnmapped => 5,
            Self::Stale => 6,
        }
    }
}

/// How the intake answers one delivery.
#[derive(Debug, PartialEq, Eq)]
pub enum IntakeAnswer {
    /// Applied, unchanged or ignored: the publisher must not retry.
    Accepted,
    /// The delivery failed verification under every configured publisher.
    Unauthenticated(FailedCheck),
    /// The delivery verified but its content is not a record change this
    /// intake reads. The category is a closed public word.
    Malformed(&'static str),
    /// The ledger or the audit could not take the change; the publisher
    /// retries.
    Unavailable,
}

/// One publisher's keys.
struct HookSource {
    publisher: ExternalId,
    keys: DeliveryKeys,
}

/// One requirement's mapping, with the lookup it names subjects under. Hook
/// intake and the reconciliation run read source values through it alike.
#[derive(Debug)]
pub struct RequirementMapping {
    pub requirement_id: String,
    pub handle: String,
    selector_profile_id: String,
    selector_profile: SelectorProfile,
    pub mapping: SourceChangeMapping,
}

impl RequirementMapping {
    /// A requirement's mapping under the one lookup its subject role names.
    #[must_use]
    pub fn new(
        requirement_id: &str,
        handle: &str,
        selector_profile_id: &str,
        selector_profile: SelectorProfile,
        mapping: SourceChangeMapping,
    ) -> Self {
        Self {
            requirement_id: requirement_id.to_owned(),
            handle: handle.to_owned(),
            selector_profile_id: selector_profile_id.to_owned(),
            selector_profile,
            mapping,
        }
    }

    /// The mapping of the requirement with `handle`, if it maps source
    /// changes.
    #[must_use]
    pub fn for_handle(bundle: &EvidenceConfig, handle: &str) -> Option<Self> {
        Self::all(bundle)
            .into_iter()
            .find(|mapping| mapping.handle == handle)
    }

    /// Every requirement of `bundle` that maps source changes.
    #[must_use]
    pub fn all(bundle: &EvidenceConfig) -> Vec<Self> {
        bundle
            .requirements
            .iter()
            .filter_map(|requirement| {
                let mapping = requirement
                    .credential_status
                    .as_ref()?
                    .source_changes
                    .as_ref()?;
                // Bundle validation proved one subject role with one lookup.
                let selector_profile_id = requirement
                    .subject_roles
                    .first()?
                    .selector_profiles
                    .first()?;
                Some(Self {
                    requirement_id: requirement.id.clone(),
                    handle: requirement.handle.clone(),
                    selector_profile_id: selector_profile_id.clone(),
                    selector_profile: bundle.selector_profiles.get(selector_profile_id)?.clone(),
                    mapping: mapping.clone(),
                })
            })
            .collect()
    }

    /// The subject a record's source values name, and the status they map
    /// to, or why they change nothing. `tombstone` suspends whatever the
    /// record's last status said.
    pub fn read(
        &self,
        values: &Map<String, Value>,
        tombstone: bool,
    ) -> Result<(StatusSubject, EntryStatus), IgnoredChange> {
        let mut projection = Map::new();
        for (field, source_field) in self.mapping.fields.iter() {
            match values.get(source_field.as_str()) {
                None | Some(Value::Null) => return Err(IgnoredChange::SelectorMissing),
                Some(value) => {
                    projection.insert(field.to_owned(), value.clone());
                }
            }
        }
        let subject = StatusSubject::from_json_projection(
            &self.selector_profile_id,
            &self.selector_profile,
            &projection,
        )
        .map_err(|_| IgnoredChange::SelectorInvalid)?;
        if tombstone {
            return Ok((subject, EntryStatus::Suspended));
        }
        let mapped = match values.get(self.mapping.status_field.as_str()) {
            None | Some(Value::Null) => return Err(IgnoredChange::StatusMissing),
            Some(Value::String(value)) => self.mapping.status_values.get(value),
            Some(_) => None,
        };
        let status = match mapped.ok_or(IgnoredChange::StatusUnmapped)? {
            MappedStatus::Valid => EntryStatus::Valid,
            MappedStatus::Suspended => EntryStatus::Suspended,
            MappedStatus::Revoked => EntryStatus::Invalid,
        };
        Ok((subject, status))
    }
}

/// The identifiers of the requirements of `bundle` that map source changes:
/// the staleness clock blocks their mapping registration starts.
#[must_use]
pub fn mapped_requirements(bundle: &EvidenceConfig) -> Vec<&str> {
    bundle
        .requirements
        .iter()
        .filter(|requirement| {
            requirement
                .credential_status
                .as_ref()
                .is_some_and(|status| status.source_changes.is_some())
        })
        .map(|requirement| requirement.id.as_str())
        .collect()
}

/// The mapping version a process on `bundle` presents: the highest
/// `mappingVersion` the bundle declares, so raising any mapping above every
/// other one supersedes processes still running the earlier bundle. `None`
/// when no requirement maps source changes.
#[must_use]
pub fn bundle_mapping_version(bundle: &EvidenceConfig) -> Option<MappingVersion> {
    RequirementMapping::all(bundle)
        .iter()
        .map(|mapping| mapping.mapping.mapping_version.get())
        .max()
        .and_then(|version| MappingVersion::new(version).ok())
}

/// The source-change intake of one process.
pub struct SourceChangeIntake {
    sources: Vec<HookSource>,
    mappings: Vec<RequirementMapping>,
    mapping_version: Option<MappingVersion>,
    assurance_profile: AssuranceProfile,
    ignored: [AtomicU64; IgnoredChange::ALL.len()],
}

impl std::fmt::Debug for SourceChangeIntake {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SourceChangeIntake")
            .field("sources", &self.sources.len())
            .field("mappings", &self.mappings.len())
            .field("mapping_version", &self.mapping_version)
            .finish_non_exhaustive()
    }
}

/// The record change a verified delivery carries.
struct RecordChange<'a> {
    record_type: &'a str,
    trigger: &'a str,
    package_revision: ProvenanceText,
    values: &'a Map<String, Value>,
}

impl SourceChangeIntake {
    /// The intake for `bundle`'s mappings under the resolved hook keys, at
    /// the bundle's mapping version.
    #[must_use]
    pub fn new(bundle: &EvidenceConfig, hook_keys: Vec<(ExternalId, DeliveryKeys)>) -> Self {
        let mappings = RequirementMapping::all(bundle);
        let mapping_version = bundle_mapping_version(bundle);
        Self {
            sources: hook_keys
                .into_iter()
                .map(|(publisher, keys)| HookSource { publisher, keys })
                .collect(),
            mappings,
            mapping_version,
            assurance_profile: bundle.assurance_profile,
            ignored: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// The mapping version this process presents, when any requirement
    /// maps source changes.
    #[must_use]
    pub const fn mapping_version(&self) -> Option<MappingVersion> {
        self.mapping_version
    }

    /// How many authenticated deliveries changed nothing for `reason`.
    #[must_use]
    pub fn ignored(&self, reason: IgnoredChange) -> u64 {
        self.ignored[reason.index()].load(Ordering::Relaxed)
    }

    fn ignore(&self, reason: IgnoredChange) {
        self.ignored[reason.index()].fetch_add(1, Ordering::Relaxed);
    }

    /// Verify one delivery, given every header occurrence and the exact
    /// body, then apply what it says to the ledger.
    pub async fn receive(
        &self,
        headers: &[(&str, &[u8])],
        body: &[u8],
        now: SystemTime,
        status: &CredentialStatus,
        audit: &EvidenceAuditLog,
    ) -> IntakeAnswer {
        let envelope = match self.verify(headers, body, now) {
            Ok(envelope) => envelope,
            Err(answer) => return answer,
        };
        // Only a record has a status a credential can follow. Any other
        // subject, a Proposal or a kind added later, is refused by name.
        let EventSubject::Record {
            record_revision, ..
        } = &envelope.subject
        else {
            return IntakeAnswer::Malformed("source-change-subject");
        };
        let Some(change) = record_change(&envelope.data, *record_revision) else {
            return IntakeAnswer::Malformed("source-change-data");
        };
        let Ok(revision) = SourceRevision::new(*record_revision) else {
            return IntakeAnswer::Malformed("source-change-data");
        };
        let Ok(event_id) = ProvenanceText::new(&envelope.id) else {
            return IntakeAnswer::Malformed("source-change-data");
        };
        let Ok(captured_at) = i64::try_from(envelope.time.unix_timestamp_nanos())
            .map(chrono::DateTime::from_timestamp_nanos)
        else {
            return IntakeAnswer::Malformed("source-change-data");
        };
        let mappings = self
            .mappings
            .iter()
            .filter(|mapping| {
                mapping.mapping.publisher.as_str() == envelope.source
                    && mapping.mapping.record_type.as_str() == change.record_type
            })
            .collect::<Vec<_>>();
        if mappings.is_empty() {
            self.ignore(IgnoredChange::RecordType);
            return IntakeAnswer::Accepted;
        }
        let tombstone = match change.trigger {
            "created" | "patched" => false,
            "tombstoned" => true,
            _ => {
                self.ignore(IgnoredChange::Trigger);
                return IntakeAnswer::Accepted;
            }
        };
        let (Some(mapping_version), Ok(source)) =
            (self.mapping_version, ProvenanceText::new(&envelope.source))
        else {
            return IntakeAnswer::Malformed("source-change-data");
        };
        let delivery = Delivery {
            event_id,
            revision,
            package_revision: change.package_revision.clone(),
            source,
            captured_at,
            mapping_version,
        };
        let mut changed = false;
        for mapping in mappings {
            let Some((subject, target)) = self.read_mapping(mapping, change.values, tombstone)
            else {
                continue;
            };
            match self
                .apply(
                    status, audit, mapping, &subject, target, tombstone, &delivery,
                )
                .await
            {
                Ok(applied) => changed |= applied,
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        "a source change could not reach the status ledger; the publisher retries"
                    );
                    if changed {
                        status.publisher().notify_changed();
                    }
                    return IntakeAnswer::Unavailable;
                }
            }
        }
        if changed {
            status.publisher().notify_changed();
        }
        IntakeAnswer::Accepted
    }

    /// Verify the delivery under each publisher's keys in turn. A delivery a
    /// publisher's keys sign must name that publisher as its source.
    fn verify(
        &self,
        headers: &[(&str, &[u8])],
        body: &[u8],
        now: SystemTime,
    ) -> Result<HookEnvelope, IntakeAnswer> {
        for source in &self.sources {
            let verified = verify_hook_delivery(
                HookDelivery {
                    headers: headers.iter().copied(),
                    body,
                    keys: &source.keys,
                },
                DeliveryFreshness::default_at(now),
            );
            match verified {
                Ok(verified) if verified.envelope.source == source.publisher.as_str() => {
                    return Ok(verified.envelope);
                }
                Ok(_) => {
                    return Err(IntakeAnswer::Unauthenticated(FailedCheck::DeliveryBinding));
                }
                Err(error) => match error.failure_class() {
                    HookDeliveryFailureClass::Signature => {}
                    HookDeliveryFailureClass::Freshness => {
                        return Err(IntakeAnswer::Unauthenticated(
                            FailedCheck::DeliveryFreshness,
                        ));
                    }
                    HookDeliveryFailureClass::Binding => {
                        return Err(IntakeAnswer::Unauthenticated(FailedCheck::DeliveryBinding));
                    }
                    HookDeliveryFailureClass::InvalidEnvelope
                    | HookDeliveryFailureClass::BodyTooLarge => {
                        return Err(IntakeAnswer::Malformed("source-change-envelope"));
                    }
                },
            }
        }
        Err(IntakeAnswer::Unauthenticated(
            FailedCheck::DeliverySignature,
        ))
    }

    /// The subject a record names under `mapping`, and the status it maps
    /// to; `None`, counted, when the record changes nothing here.
    fn read_mapping(
        &self,
        mapping: &RequirementMapping,
        values: &Map<String, Value>,
        tombstone: bool,
    ) -> Option<(StatusSubject, EntryStatus)> {
        mapping
            .read(values, tombstone)
            .map_err(|reason| self.ignore(reason))
            .ok()
    }

    /// Record the observation, then apply the status to every live entry of
    /// the subject. Returns whether any entry moved.
    #[allow(clippy::too_many_arguments)]
    async fn apply(
        &self,
        status: &CredentialStatus,
        audit: &EvidenceAuditLog,
        mapping: &RequirementMapping,
        subject: &StatusSubject,
        target: EntryStatus,
        tombstone: bool,
        delivery: &Delivery,
    ) -> Result<bool, StatusError> {
        let ledger = status.ledger();
        let pool = status.reserved();
        let observation = Observation {
            status: target,
            revision: delivery.revision,
            captured_at: delivery.captured_at,
            mapping_version: delivery.mapping_version,
        };
        let recorded = ledger
            .record_observation(pool, &mapping.requirement_id, subject, &observation)
            .await?;
        if recorded == ObservationOutcome::Stale {
            // The same observation again is a redelivery, or a retry after a
            // failure that left some entries unchanged: apply it again. Any
            // other older or equal revision changes nothing.
            let latest = ledger
                .latest_observation(pool, &mapping.requirement_id, subject)
                .await?;
            if latest.is_none_or(|latest| {
                (latest.revision, latest.mapping_version, latest.status)
                    != (observation.revision, observation.mapping_version, target)
            }) {
                self.ignore(IgnoredChange::Stale);
                return Ok(false);
            }
        }
        // A status mapped to valid lifts no suspension: only an operator
        // reinstates. The observation above keeps later allocations from
        // inheriting an older suspension.
        if target == EntryStatus::Valid {
            return Ok(false);
        }
        let reason = ReasonCategory::new(if tombstone {
            SOURCE_TOMBSTONE_REASON
        } else {
            SOURCE_CHANGE_REASON
        })?;
        let mut changed = false;
        for entry in ledger
            .live_entries(pool, &mapping.requirement_id, subject)
            .await?
        {
            let entry_reference = audit
                .status_entry_reference(entry.list_id().as_str(), entry.idx())
                .map_err(|_| StatusError::RecordRefused)?;
            let request = TransitionRequest {
                entry,
                to: target,
                reason: reason.clone(),
                provenance: Provenance::Hook {
                    mapping_version: delivery.mapping_version,
                    event_id: delivery.event_id.clone(),
                    revision: delivery.revision,
                    package_revision: delivery.package_revision.clone(),
                    source: delivery.source.clone(),
                },
                source_time: Some(SourceTime::new(delivery.captured_at)),
            };
            let outcome = ledger
                .apply_transition_recorded(pool, &request, |outcome| {
                    let record = transition_audit_record(
                        self.assurance_profile,
                        entry_reference,
                        &mapping.requirement_id,
                        &request,
                        outcome,
                    );
                    async move {
                        audit.append_status(&record).await.map_err(|error| {
                            tracing::warn!(
                                error = %error,
                                "the status audit refused a source change; nothing was applied"
                            );
                            StatusError::RecordRefused
                        })
                    }
                })
                .await?;
            changed |= matches!(outcome, TransitionOutcome::Applied { .. });
        }
        Ok(changed)
    }
}

/// What every transition of one delivery carries.
struct Delivery {
    event_id: ProvenanceText,
    revision: SourceRevision,
    package_revision: ProvenanceText,
    source: ProvenanceText,
    captured_at: chrono::DateTime<chrono::Utc>,
    mapping_version: MappingVersion,
}

/// The status audit record of one hook or reconciliation transition, under
/// the cause its provenance names.
pub(crate) fn transition_audit_record(
    assurance_profile: AssuranceProfile,
    entry_reference: String,
    requirement_id: &str,
    request: &TransitionRequest,
    outcome: TransitionOutcome,
) -> EvidenceStatusAuditRecord {
    let (audit_outcome, from) = match outcome {
        TransitionOutcome::Applied { from, .. } => (StatusAuditOutcome::Applied, Some(from)),
        TransitionOutcome::Unchanged(_) => (StatusAuditOutcome::Unchanged, None),
        TransitionOutcome::StaleRevision | TransitionOutcome::StaleSource => {
            (StatusAuditOutcome::Stale, None)
        }
        TransitionOutcome::Refused(Refusal::Terminal) => {
            (StatusAuditOutcome::RefusedTerminal, None)
        }
        TransitionOutcome::Refused(Refusal::RaisePendingReinstatement) => {
            (StatusAuditOutcome::RefusedReinstatement, None)
        }
        TransitionOutcome::Refused(Refusal::RevocationByReconciliation) => {
            (StatusAuditOutcome::RefusedUnauthorized, None)
        }
    };
    let cause = match request.provenance.cause() {
        TransitionCause::Hook => StatusAuditCause::Hook,
        TransitionCause::Operator => StatusAuditCause::Operator,
        TransitionCause::Reconciliation => StatusAuditCause::Reconciliation,
    };
    let mut record = EvidenceStatusAuditRecord::transition(
        assurance_profile,
        entry_reference,
        cause,
        audit_outcome,
    );
    record.requirement = Some(requirement_id.to_owned());
    record.from = from.map(audit_status);
    record.to = Some(audit_status(request.to));
    record.reason_category = Some(request.reason.as_str().to_owned());
    record.source_revision = request.provenance.revision().map(SourceRevision::get);
    record.mapping_version = request
        .provenance
        .mapping_version()
        .map(MappingVersion::get);
    record
}

const fn audit_status(status: EntryStatus) -> StatusAuditStatus {
    match status {
        EntryStatus::Valid => StatusAuditStatus::Valid,
        EntryStatus::Suspended => StatusAuditStatus::Suspended,
        EntryStatus::Invalid => StatusAuditStatus::Revoked,
    }
}

/// The record change in a hook's `data`, or `None` when it is not one: the
/// record type, the trigger, the package revision, the projected values, and
/// a revision equal to the subject's.
fn record_change(data: &Value, subject_revision: i64) -> Option<RecordChange<'_>> {
    let data = data.as_object()?;
    if data.get("revision")?.as_i64()? != subject_revision {
        return None;
    }
    Some(RecordChange {
        record_type: data.get("recordType")?.as_str()?,
        trigger: data.get("trigger")?.as_str()?,
        package_revision: ProvenanceText::new(data.get("packageRevision")?.as_str()?).ok()?,
        values: data.get("values")?.as_object()?,
    })
}

#[cfg(test)]
mod tests {
    use super::IgnoredChange;

    #[test]
    fn every_ignored_reason_has_its_own_slot_and_kebab_case_label() {
        for (position, reason) in IgnoredChange::ALL.into_iter().enumerate() {
            assert_eq!(reason.index(), position);
            let label = reason.as_str();
            assert!(label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-'));
        }
    }
}

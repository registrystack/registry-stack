//! What a reconciliation run reads from the ledger, and the entries a run
//! left in place for an operator's run-level decision.
//!
//! A run compares a source extract with one requirement's live entries. It
//! reads those entries and the requirement's observations by pseudonym only,
//! so the run never holds a selector value beyond the line it is keying.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};

use super::apply::entry_status_column;
use super::error::StatusError;
use super::issuance::validate_requirement_id;
use super::keys::{KeyVersion, PseudonymKeyRing};
use super::ledger::{StatusEntry, StatusLedger, StatusListId};
use super::pools::ReservedPool;
use super::provenance::{MappingVersion, ReasonCategory};
use super::pseudonym::StatusPseudonym;
use super::transition::EntryStatus;

/// One live entry of a requirement, with the pseudonym it was allocated
/// under, the instant its credential was issued and the hour its evaluation
/// read the source.
#[derive(Clone, Debug)]
pub struct KeyedEntry {
    pub entry: StatusEntry,
    pub pseudonym: StatusPseudonym,
    pub status: EntryStatus,
    pub issued_at: DateTime<Utc>,
    pub source_read_hour: DateTime<Utc>,
}

impl KeyedEntry {
    /// The latest instant the source data behind the credential can
    /// describe: its evaluation read the source within the stored hour, and
    /// no later than the issuance. An extract-backed evaluation reads the
    /// extract's `publishedAt`, which can be much older than the issuance.
    #[must_use]
    pub fn source_data_until(&self) -> DateTime<Utc> {
        self.source_read_hour
            .checked_add_signed(TimeDelta::hours(1))
            .map_or(self.issued_at, |end| end.min(self.issued_at))
    }
}

/// The latest observation of one subject: its revision, the mapping version
/// it was mapped under, and the status it mapped to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedRevision {
    pub revision: i64,
    pub mapping_version: i32,
    pub status: EntryStatus,
}

/// A requirement's live entries and observations, read for one
/// reconciliation run.
#[derive(Debug, Default)]
pub struct ReconciliationView {
    /// Every live entry: neither revoked nor past its validity.
    pub entries: Vec<KeyedEntry>,
    /// The latest observed revision per stored pseudonym.
    pub observations: HashMap<StatusPseudonym, ObservedRevision>,
}

fn failed(error: &tokio_postgres::Error) -> StatusError {
    StatusError::database(error)
}

fn pseudonym_column(digest: &[u8], version: i32) -> Result<StatusPseudonym, StatusError> {
    let digest = <[u8; 32]>::try_from(digest)
        .map_err(|_| StatusError::InvalidInput("stored pseudonym is not 32 bytes"))?;
    let version = u32::try_from(version)
        .ok()
        .and_then(|version| KeyVersion::new(version).ok())
        .ok_or(StatusError::InvalidInput(
            "stored key version is not a version",
        ))?;
    Ok(StatusPseudonym::from_parts(version, digest))
}

impl StatusLedger {
    /// The pseudonym keys this ledger writes and looks subjects up under.
    #[must_use]
    pub const fn pseudonym_keys(&self) -> &PseudonymKeyRing {
        &self.pseudonym_keys
    }

    /// The allowance for clock differences between this process and a
    /// source.
    #[must_use]
    pub const fn clock_skew(&self) -> Duration {
        self.clock_skew
    }

    /// The live entries and the observations of `requirement_id`. Refused
    /// once a higher pseudonym key version is registered: an entry under a key
    /// this process does not hold would read as a subject the source no longer
    /// has.
    pub async fn reconciliation_view(
        &self,
        pool: &ReservedPool,
        requirement_id: &str,
    ) -> Result<ReconciliationView, StatusError> {
        validate_requirement_id(requirement_id)?;
        let client = pool.client().await?;
        let mut view = ReconciliationView::default();
        for row in client
            .query(
                &self.statements.requirement_live_entries,
                &[&requirement_id],
            )
            .await
            .map_err(|error| failed(&error))?
        {
            let idx = u32::try_from(row.get::<_, i32>(1))
                .map_err(|_| StatusError::InvalidInput("stored index is negative"))?;
            view.entries.push(KeyedEntry {
                entry: StatusEntry::new(StatusListId::parse(row.get(0))?, idx),
                pseudonym: pseudonym_column(row.get(2), row.get(3))?,
                status: entry_status_column(row.get(4))?,
                issued_at: row.get(5),
                source_read_hour: row.get(6),
            });
        }
        for row in client
            .query(
                &self.statements.requirement_observations,
                &[&requirement_id],
            )
            .await
            .map_err(|error| failed(&error))?
        {
            view.observations.insert(
                pseudonym_column(row.get(0), row.get(1))?,
                ObservedRevision {
                    revision: row.get(2),
                    mapping_version: row.get(3),
                    status: entry_status_column(row.get(4))?,
                },
            );
        }
        let highest = client
            .query_opt(&self.statements.highest_pseudonym_key, &[])
            .await
            .map_err(|error| failed(&error))?
            .map(|row| row.get(0));
        self.require_current_pseudonym_key(highest)?;
        Ok(view)
    }

    /// The entries one run suspended for `reason` that are still in the
    /// state the run left them: suspended, with no later transition. They
    /// are found by the run's extract digest on the transitions rows the run
    /// wrote, so nothing else is stored for them.
    pub async fn run_suspensions(
        &self,
        pool: &ReservedPool,
        extract_digest: &[u8; 32],
        reason: &ReasonCategory,
    ) -> Result<Vec<StatusEntry>, StatusError> {
        let client = pool.client().await?;
        client
            .query(
                &self.statements.run_suspensions,
                &[&extract_digest.as_slice(), &reason.as_str()],
            )
            .await
            .map_err(|error| failed(&error))?
            .iter()
            .map(|row| {
                let idx = u32::try_from(row.get::<_, i32>(1))
                    .map_err(|_| StatusError::InvalidInput("stored index is negative"))?;
                Ok(StatusEntry::new(StatusListId::parse(row.get(0))?, idx))
            })
            .collect()
    }
}

/// Whether an input at `revision` under `mapping_version` is strictly newer
/// than the latest observation, as recording an observation decides it.
#[must_use]
pub fn newer_than(
    revision: i64,
    mapping_version: MappingVersion,
    latest: Option<ObservedRevision>,
) -> bool {
    latest.is_none_or(|latest| {
        (revision, mapping_version.column()) > (latest.revision, latest.mapping_version)
    })
}

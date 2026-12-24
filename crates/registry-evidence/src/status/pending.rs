//! Pending reinstatements: suspended entries whose source now says VALID.
//!
//! The transition table refuses a hook or reconciliation that moves a
//! SUSPENDED entry to VALID, so a source that lifts a suspension changes
//! nothing on its own. The ledger already keeps each subject's latest
//! observed mapped status; a pending reinstatement is a suspended live entry
//! whose observation maps to VALID and is newer than its suspension. Nothing
//! is stored for it: the list is read from the allocations, observations and
//! transitions, and an operator's reinstatement is the one approval.

use chrono::{DateTime, Utc};

use super::error::StatusError;
use super::ledger::{StatusEntry, StatusLedger, StatusListId};
use super::pools::ReservedPool;
use super::provenance::SourceRevision;

/// One suspended entry its source would reinstate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingReinstatement {
    pub entry: StatusEntry,
    /// The requirement the entry was issued for.
    pub requirement_id: String,
    /// The observed source revision that maps to VALID.
    pub source_revision: SourceRevision,
    /// The source's capture time of that change.
    pub observed_at: DateTime<Utc>,
}

impl StatusLedger {
    /// The suspended live entries whose subject's latest observation maps to
    /// VALID and is newer than the suspension, by list and index: those after
    /// `after`, or from the first, and at most `limit`, or all of them.
    pub async fn pending_reinstatements(
        &self,
        pool: &ReservedPool,
        after: Option<&StatusEntry>,
        limit: Option<u32>,
    ) -> Result<Vec<PendingReinstatement>, StatusError> {
        // The empty list identifier sorts before every stored one.
        let (list_id, idx) = match after {
            Some(entry) => (entry.list_id().as_str(), entry.idx_column()?),
            None => ("", 0),
        };
        let client = pool.client().await?;
        client
            .query(
                &self.statements.pending_reinstatements,
                &[&list_id, &idx, &limit.map(i64::from)],
            )
            .await
            .map_err(|error| StatusError::database(&error))?
            .iter()
            .map(|row| {
                let idx = u32::try_from(row.get::<_, i32>(1))
                    .map_err(|_| StatusError::InvalidInput("stored index is negative"))?;
                Ok(PendingReinstatement {
                    entry: StatusEntry::new(StatusListId::parse(row.get(0))?, idx),
                    requirement_id: row.get(2),
                    source_revision: SourceRevision::new(row.get(3))?,
                    observed_at: row.get(4),
                })
            })
            .collect()
    }
}

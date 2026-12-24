//! The observation store and the staleness clock.
//!
//! The observation store keeps the latest observed mapped status per
//! requirement and selector pseudonym, so an allocation committed after a
//! hook it never saw inherits what the hook observed (concept 5.3 item 4).
//! Source revisions are per record, so two requirements that share a
//! selector profile keep separate observations. Recording an observation and
//! committing an allocation for the same subject serialize on
//! transaction-scoped advisory locks, one for the subject's pseudonym under
//! each key in the ring: an allocation either commits first, and is then
//! visible to whoever applies the observation to live allocations, or reads
//! the observation before it commits. Hook intake therefore records the
//! observation before it looks up live allocations. Two processes meet on a
//! lock only through a pseudonym key both hold. A ring retains lower versions
//! only, so a process cannot hold a newer key before it is promoted, and a
//! rotation stops every process first. The key version registry
//! (`key_versions`) refuses a process that still runs on the earlier key.
//!
//! The staleness clock holds the last successful source observation time per
//! reconciliation extract, the one place an exact extract `publishedAt` may
//! persist. The status list publisher reads the oldest of the extracts it
//! serves, so one extract's fresh runs never hide another's failing ones.

use std::fmt;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use tokio_postgres::IsolationLevel;

use super::apply::{begin, entry_status_column, status_column};
use super::error::StatusError;
use super::issuance::validate_requirement_id;
use super::ledger::{version_column, StatusEntry, StatusLedger, StatusListId};
use super::pools::ReservedPool;
use super::provenance::{MappingVersion, SourceRevision};
use super::pseudonym::{StatusPseudonym, StatusSubject};
use super::retention::purge_bounds;
use super::transition::EntryStatus;

/// Advisory lock class that serializes observations and allocation commits
/// for one subject. The second keys are taken from the subject's pseudonym
/// under every key in the ring; two subjects that share one only wait for
/// each other.
pub(crate) const PSEUDONYM_LOCK_CLASS: i32 = 0x6576_7031;

/// Take the exclusive pseudonym locks ($1 the class, $2 the keys) in the
/// order given, in one statement.
pub(crate) const LOCK_PSEUDONYMS: &str = "SELECT pg_advisory_xact_lock($1, key) \
     FROM unnest($2::integer[]) WITH ORDINALITY AS keys(key, position) ORDER BY position";

/// Take the shared pseudonym locks ($1 the class, $2 the keys) in the order
/// given, in one statement.
pub(crate) const SHARE_PSEUDONYMS: &str = "SELECT pg_advisory_xact_lock_shared($1, key) \
     FROM unnest($2::integer[]) WITH ORDINALITY AS keys(key, position) ORDER BY position";

/// The second advisory lock key for a pseudonym.
pub(crate) fn pseudonym_lock_key(pseudonym: &StatusPseudonym) -> i32 {
    let bytes = pseudonym.as_bytes();
    i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// The lock keys for a subject's pseudonyms under every ring key, ascending
/// and without repeats. Every process takes all of them in this order, so
/// processes whose rings share a key meet on a common lock and never wait
/// on each other in opposite orders.
pub(crate) fn pseudonym_lock_keys(pseudonyms: &[StatusPseudonym]) -> Vec<i32> {
    let mut keys: Vec<i32> = pseudonyms.iter().map(pseudonym_lock_key).collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}

/// One observed mapped status for a subject.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    /// The status the mapping gives the observed source state.
    pub status: EntryStatus,
    /// The source record revision the observation reflects.
    pub revision: SourceRevision,
    /// The source's capture time of the change, for a hook the CloudEvent
    /// `time`.
    pub captured_at: DateTime<Utc>,
    /// The mapping version the status was mapped under.
    pub mapping_version: MappingVersion,
}

/// What recording an observation did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservationOutcome {
    /// The observation is now the latest for its subject.
    Recorded,
    /// The store already holds a newer revision, or this revision under this
    /// mapping version or a newer one, so nothing changed.
    Stale,
}

/// The last successful source observation time. It is extract metadata:
/// `Debug` never shows it, and readiness reports only whether it is within
/// the staleness bound.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SourceObservationTime(DateTime<Utc>);

impl SourceObservationTime {
    pub(crate) const fn new(instant: DateTime<Utc>) -> Self {
        Self(instant)
    }

    #[must_use]
    pub const fn instant(&self) -> DateTime<Utc> {
        self.0
    }
}

impl fmt::Debug for SourceObservationTime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SourceObservationTime([REDACTED])")
    }
}

fn failed(error: &tokio_postgres::Error) -> StatusError {
    StatusError::database(error)
}

/// The longest mapping block identifier the staleness clock stores.
const MAXIMUM_MAPPING_BLOCK_BYTES: usize = 256;

/// Refuse a mapping block identifier the staleness clock cannot store.
pub(crate) fn validate_mapping_block(mapping_block: &str) -> Result<(), StatusError> {
    if mapping_block.is_empty() || mapping_block.len() > MAXIMUM_MAPPING_BLOCK_BYTES {
        return Err(StatusError::InvalidInput(
            "the mapping block identifier must be 1 to 256 bytes",
        ));
    }
    Ok(())
}

impl StatusLedger {
    /// Record an observation of `subject`'s record for `requirement_id` if its
    /// source revision is newer than every one the store holds for that
    /// requirement and subject under any retained pseudonym key, or if it
    /// remaps the latest revision under a higher mapping version. The mapping
    /// version must be the highest registered one, and so must this process's
    /// current pseudonym key version.
    ///
    /// A subject's live entries can only be matched to its observations by
    /// pseudonym, and only here are its pseudonyms under every ring key at
    /// hand. So the entries a retained key wrote move to the current key when
    /// the latest observation is under it, whether this call recorded that
    /// observation or found it stored.
    pub async fn record_observation(
        &self,
        pool: &ReservedPool,
        requirement_id: &str,
        subject: &StatusSubject,
        observation: &Observation,
    ) -> Result<ObservationOutcome, StatusError> {
        let lookups = self.pseudonym_keys.lookup_pseudonyms(subject)?;
        self.record_keyed_observation(pool, requirement_id, &lookups, observation)
            .await
    }

    /// [`Self::record_observation`] for a subject already keyed: `lookups`
    /// holds its pseudonym under every ring key, the current key first, as
    /// [`super::PseudonymKeyRing::lookup_pseudonyms`] returns them. A
    /// reconciliation run keeps only these, never the subject's values.
    pub(crate) async fn record_keyed_observation(
        &self,
        pool: &ReservedPool,
        requirement_id: &str,
        lookups: &[StatusPseudonym],
        observation: &Observation,
    ) -> Result<ObservationOutcome, StatusError> {
        validate_requirement_id(requirement_id)?;
        let pseudonym = *lookups.first().ok_or(StatusError::InvalidInput(
            "a keyed subject has its pseudonym under the current key",
        ))?;
        let key_version = version_column(pseudonym.key_version())?;
        let lock_keys = pseudonym_lock_keys(lookups);
        let lookups: Vec<&[u8]> = lookups
            .iter()
            .map(|pseudonym| pseudonym.as_bytes().as_slice())
            .collect();
        let retained = &lookups[1..];
        let mut client = pool.client().await?;
        let transaction = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .await
            .map_err(|error| failed(&error))?;
        self.require_current_mapping(&transaction, observation.mapping_version)
            .await?;
        let highest = transaction
            .query_opt(&self.statements.share_highest_pseudonym_key, &[])
            .await
            .map_err(|error| failed(&error))?
            .map(|row| row.get(0));
        self.require_current_pseudonym_key(highest)?;
        transaction
            .execute(LOCK_PSEUDONYMS, &[&PSEUDONYM_LOCK_CLASS, &lock_keys])
            .await
            .map_err(|error| failed(&error))?;
        let latest: Option<((i64, i32), i32)> = transaction
            .query_opt(
                &self.statements.latest_observation_provenance,
                &[&requirement_id, &lookups],
            )
            .await
            .map_err(|error| failed(&error))?
            .map(|row| ((row.get(0), row.get(1)), row.get(2)));
        let incoming = (
            observation.revision.get(),
            observation.mapping_version.column(),
        );
        let stored = latest.filter(|(latest, _)| *latest >= incoming);
        if stored.is_none() {
            transaction
                .execute(
                    &self.statements.upsert_observation,
                    &[
                        &requirement_id,
                        &pseudonym.as_bytes().as_slice(),
                        &key_version,
                        &status_column(observation.status),
                        &observation.revision.get(),
                        &observation.captured_at,
                        &observation.mapping_version.column(),
                    ],
                )
                .await
                .map_err(|error| failed(&error))?;
        }
        let latest_is_current = stored.is_none_or(|(_, version)| version == key_version);
        if latest_is_current && !retained.is_empty() {
            transaction
                .execute(
                    &self.statements.rekey_live_entries,
                    &[
                        &requirement_id,
                        &pseudonym.as_bytes().as_slice(),
                        &key_version,
                        &retained,
                    ],
                )
                .await
                .map_err(|error| failed(&error))?;
        }
        transaction.commit().await.map_err(|error| failed(&error))?;
        Ok(if stored.is_some() {
            ObservationOutcome::Stale
        } else {
            ObservationOutcome::Recorded
        })
    }

    /// The latest observation of `subject`'s record for `requirement_id`
    /// under any retained pseudonym key, if the store holds one.
    pub async fn latest_observation(
        &self,
        pool: &ReservedPool,
        requirement_id: &str,
        subject: &StatusSubject,
    ) -> Result<Option<Observation>, StatusError> {
        validate_requirement_id(requirement_id)?;
        let lookups = self.pseudonym_keys.lookup_pseudonyms(subject)?;
        let lookups: Vec<&[u8]> = lookups
            .iter()
            .map(|pseudonym| pseudonym.as_bytes().as_slice())
            .collect();
        let client = pool.client().await?;
        let Some(row) = client
            .query_opt(
                &self.statements.latest_observation,
                &[&requirement_id, &lookups],
            )
            .await
            .map_err(|error| failed(&error))?
        else {
            return Ok(None);
        };
        Ok(Some(Observation {
            status: entry_status_column(row.get(0))?,
            revision: SourceRevision::new(row.get(1))?,
            captured_at: row.get(2),
            mapping_version: MappingVersion::from_column(row.get(3))?,
        }))
    }

    /// The live entries allocated for `subject` under `requirement_id`, under
    /// any retained pseudonym key: neither revoked nor past their validity.
    /// Hook intake reads them after it records its observation, so an
    /// allocation that commits later inherits the observation instead. Refused
    /// once a higher pseudonym key version is registered, so an entry under a
    /// key this process does not hold never reads as no entry.
    pub async fn live_entries(
        &self,
        pool: &ReservedPool,
        requirement_id: &str,
        subject: &StatusSubject,
    ) -> Result<Vec<StatusEntry>, StatusError> {
        validate_requirement_id(requirement_id)?;
        let lookups = self.pseudonym_keys.lookup_pseudonyms(subject)?;
        let lookups: Vec<&[u8]> = lookups
            .iter()
            .map(|pseudonym| pseudonym.as_bytes().as_slice())
            .collect();
        let client = pool.client().await?;
        let entries = client
            .query(&self.statements.live_entries, &[&requirement_id, &lookups])
            .await
            .map_err(|error| failed(&error))?;
        let highest = client
            .query_opt(&self.statements.highest_pseudonym_key, &[])
            .await
            .map_err(|error| failed(&error))?
            .map(|row| row.get(0));
        self.require_current_pseudonym_key(highest)?;
        entries
            .iter()
            .map(|row| {
                let list_id = StatusListId::parse(row.get(0))?;
                let idx = u32::try_from(row.get::<_, i32>(1))
                    .map_err(|_| StatusError::InvalidInput("stored index is negative"))?;
                Ok(StatusEntry::new(list_id, idx))
            })
            .collect()
    }

    /// Delete observations captured longer ago than `retention`, which the
    /// deployment checks against its floor at startup. A pass walks the
    /// observations once in primary key order, `batch` past the retention a
    /// transaction, and locks only the rows it deletes. An observation whose
    /// subject has a live entry stays: its source revision is how a late or
    /// repeated delivery is recognised as old. After a pseudonym key rotation
    /// an entry still under an older key cannot be matched to observations
    /// under the current one, so every observation of a requirement stays
    /// while it has a live entry under another key version. Returns how many
    /// were deleted.
    ///
    /// The live key versions are read once, when the pass starts. A pair
    /// that appears later belongs to an entry an observation moved to the
    /// current key, which its earlier pair and its own pseudonym protect, or
    /// to an allocation under the current key committed after that read. An
    /// allocation's evaluation read the source at most the largest extract
    /// age and the signing deadline before it committed, and its stored read
    /// hour is at most an hour earlier still; the retention floor covers both
    /// and the clock skew. Every observation the pass
    /// deletes was captured more than the retention before the pass started,
    /// so a late delivery older than one of them is older than the entry's
    /// read hour less the skew, and is refused as stale by its source time
    /// without the observation.
    pub async fn purge_observations(
        &self,
        pool: &ReservedPool,
        retention: Duration,
        batch: u32,
    ) -> Result<u64, StatusError> {
        let (retention, batch) = purge_bounds(retention, batch)?;
        let (requirements, key_versions): (Vec<String>, Vec<i32>) = pool
            .client()
            .await?
            .query(&self.statements.live_key_versions, &[])
            .await
            .map_err(|error| StatusError::database(&error))?
            .iter()
            .map(|row| (row.get::<_, String>(0), row.get::<_, i32>(1)))
            .unzip();
        // Every requirement identifier is at least one byte long, so the
        // empty key sorts before every observation.
        let mut cursor: (String, Vec<u8>) = (String::new(), Vec::new());
        let mut purged = 0;
        loop {
            let mut client = pool.client().await?;
            let transaction = begin(&mut client).await?;
            let row = transaction
                .query_one(
                    &self.statements.purge_observations,
                    &[
                        &retention,
                        &batch,
                        &requirements,
                        &key_versions,
                        &cursor.0,
                        &cursor.1,
                    ],
                )
                .await
                .map_err(|error| StatusError::database(&error))?;
            transaction
                .commit()
                .await
                .map_err(|error| StatusError::database(&error))?;
            let scanned: i64 = row.get(0);
            purged += row.get::<_, i64>(1).unsigned_abs();
            if scanned < batch {
                return Ok(purged);
            }
            cursor = (row.get(2), row.get(3));
        }
    }

    /// Set the staleness clock of the reconciliation extract that serves
    /// `mapping_block` after a complete run: to the extract's `publishedAt`,
    /// or to the run instant if that is earlier. An extract dated later than
    /// the run instant plus the clock-skew allowance is refused and leaves
    /// the clock where it was. Only a complete run calls this, so the clock
    /// is always the block's last complete run's observation, even when it is
    /// older than the one it replaces.
    pub async fn advance_staleness_clock(
        &self,
        pool: &ReservedPool,
        mapping_block: &str,
        published_at: DateTime<Utc>,
        run_instant: DateTime<Utc>,
    ) -> Result<(), StatusError> {
        validate_mapping_block(mapping_block)?;
        let latest_accepted = TimeDelta::from_std(self.clock_skew)
            .ok()
            .and_then(|skew| run_instant.checked_add_signed(skew));
        if latest_accepted.is_some_and(|latest| published_at > latest) {
            return Err(StatusError::InvalidInput(
                "the extract is dated later than the run instant plus the clock-skew allowance",
            ));
        }
        let observed = published_at.min(run_instant);
        let mut client = pool.client().await?;
        let transaction = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .await
            .map_err(|error| failed(&error))?;
        transaction
            .execute(
                &self.statements.set_staleness_clock,
                &[&mapping_block, &observed],
            )
            .await
            .map_err(|error| failed(&error))?;
        transaction.commit().await.map_err(|error| failed(&error))
    }

    /// The oldest last successful source observation among the
    /// reconciliation extracts serving `mapping_blocks`, the ones a status
    /// list publisher serves. `None` until a complete run has set the clock
    /// of every one of them.
    pub async fn staleness_clock(
        &self,
        pool: &ReservedPool,
        mapping_blocks: &[&str],
    ) -> Result<Option<SourceObservationTime>, StatusError> {
        if mapping_blocks.is_empty() {
            return Err(StatusError::InvalidInput(
                "the staleness clock reads at least one mapping block",
            ));
        }
        for mapping_block in mapping_blocks {
            validate_mapping_block(mapping_block)?;
        }
        let mut blocks = mapping_blocks.to_vec();
        blocks.sort_unstable();
        blocks.dedup();
        let client = pool.client().await?;
        let row = client
            .query_one(&self.statements.staleness_clock, &[&blocks])
            .await
            .map_err(|error| failed(&error))?;
        let observed: i64 = row.get(0);
        let oldest: Option<DateTime<Utc>> = row.get(1);
        if usize::try_from(observed).ok() != Some(blocks.len()) {
            return Ok(None);
        }
        Ok(oldest.map(SourceObservationTime))
    }
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};

    use super::{pseudonym_lock_key, pseudonym_lock_keys, SourceObservationTime};
    use crate::status::{KeyVersion, StatusPseudonym};

    fn pseudonym(version: u32, prefix: [u8; 4]) -> StatusPseudonym {
        let mut digest = [0_u8; 32];
        digest[..4].copy_from_slice(&prefix);
        StatusPseudonym::from_parts(KeyVersion::new(version).unwrap(), digest)
    }

    #[test]
    fn the_lock_key_is_the_first_four_pseudonym_bytes() {
        assert_eq!(
            pseudonym_lock_key(&pseudonym(1, [0x80, 0x00, 0x00, 0x01])),
            i32::MIN + 1
        );
    }

    #[test]
    fn the_lock_keys_of_a_ring_are_ascending_and_distinct() {
        let keys = pseudonym_lock_keys(&[
            pseudonym(3, [0x00, 0x00, 0x00, 0x07]),
            pseudonym(2, [0x80, 0x00, 0x00, 0x01]),
            pseudonym(1, [0x00, 0x00, 0x00, 0x07]),
        ]);
        assert_eq!(keys, vec![i32::MIN + 1, 7]);
    }

    #[test]
    fn the_observation_time_never_formats() {
        let observed =
            SourceObservationTime(Utc.with_ymd_and_hms(2026, 10, 19, 3, 17, 29).unwrap());
        assert_eq!(format!("{observed:?}"), "SourceObservationTime([REDACTED])");
    }
}

//! What the status list publisher reads from the ledger, and the encoding of
//! one list.
//!
//! A read returns values only: list identifiers, entry indexes and their
//! statuses, entry counts, and the oldest source observation time. No
//! pseudonym, digest, requirement or provenance column leaves these reads.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use miniz_oxide::deflate::compress_to_vec_zlib;
use tokio_postgres::IsolationLevel;

use super::apply::entry_status_column;
use super::error::StatusError;
use super::ledger::{StatusLedger, StatusListId, STATUS_LIST_BITS};
use super::observations::SourceObservationTime;
use super::pools::ReservedPool;
use super::transition::EntryStatus;

/// DEFLATE level the profile emits: the highest available
/// (status-list-profile.yaml, list compression).
const COMPRESSION_LEVEL: u8 = 10;

/// Entries one byte of a two-bit list holds.
const ENTRIES_PER_BYTE: u32 = 4;

/// One list as one statement read it: its size and every allocated entry
/// with its status. Indexes are signed credential claims, so `Debug` shows
/// counts only.
#[derive(Clone, PartialEq, Eq)]
pub struct ListSnapshot {
    entry_count: u32,
    entries: Vec<(u32, EntryStatus)>,
}

impl ListSnapshot {
    #[cfg(test)]
    pub(crate) fn from_entries(entry_count: u32, entries: Vec<(u32, EntryStatus)>) -> Self {
        Self {
            entry_count,
            entries,
        }
    }

    #[must_use]
    pub const fn entry_count(&self) -> u32 {
        self.entry_count
    }

    /// The allocated entries, as `(index, status)`.
    #[must_use]
    pub fn entries(&self) -> &[(u32, EntryStatus)] {
        &self.entries
    }

    /// The compressed `lst` of this list.
    pub fn encode(&self) -> Result<String, StatusError> {
        encode_status_list(self.entry_count, &self.entries)
    }
}

impl std::fmt::Debug for ListSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ListSnapshot")
            .field("entry_count", &self.entry_count)
            .field("allocated", &self.entries.len())
            .finish()
    }
}

/// The `lst` of a two-bit list of `entry_count` entries: the packed byte
/// array, entry `i` in bits `2 * (i mod 4)` of byte `i div 4`, compressed as
/// zlib-wrapped DEFLATE and encoded as unpadded base64url
/// (draft-ietf-oauth-status-list-22 section 4.1). An index with no entry is
/// 0, VALID. An index outside the list is refused.
pub fn encode_status_list(
    entry_count: u32,
    entries: &[(u32, EntryStatus)],
) -> Result<String, StatusError> {
    encode_codes(
        entry_count,
        entries
            .iter()
            .map(|(index, status)| (*index, status.code())),
    )
}

/// [`encode_status_list`] over raw two-bit values.
fn encode_codes(
    entry_count: u32,
    entries: impl IntoIterator<Item = (u32, u8)>,
) -> Result<String, StatusError> {
    let bytes = usize::try_from(entry_count.div_ceil(ENTRIES_PER_BYTE))
        .map_err(|_| StatusError::InvalidInput("the status list size is not addressable"))?;
    let mut packed = vec![0_u8; bytes];
    for (index, code) in entries {
        if index >= entry_count {
            return Err(StatusError::InvalidInput(
                "a status list entry lies outside its list",
            ));
        }
        if code > 0b11 {
            return Err(StatusError::InvalidInput(
                "a status list value does not fit in two bits",
            ));
        }
        let byte = usize::try_from(index / ENTRIES_PER_BYTE)
            .map_err(|_| StatusError::InvalidInput("the status list size is not addressable"))?;
        let shift = (index % ENTRIES_PER_BYTE) * 2;
        packed[byte] = (packed[byte] & !(0b11 << shift)) | (code << shift);
    }
    Ok(URL_SAFE_NO_PAD.encode(compress_to_vec_zlib(&packed, COMPRESSION_LEVEL)))
}

fn failed(error: &tokio_postgres::Error) -> StatusError {
    StatusError::database(error)
}

fn snapshot_from_rows(rows: &[tokio_postgres::Row]) -> Result<Option<ListSnapshot>, StatusError> {
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let entry_count = u32::try_from(first.get::<_, i32>(0))
        .map_err(|_| StatusError::InvalidInput("stored entry count is not a size"))?;
    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        let (Some(index), Some(status)) =
            (row.get::<_, Option<i32>>(1), row.get::<_, Option<i16>>(2))
        else {
            continue;
        };
        let index = u32::try_from(index)
            .map_err(|_| StatusError::InvalidInput("stored index is not an index"))?;
        entries.push((index, entry_status_column(status)?));
    }
    Ok(Some(ListSnapshot {
        entry_count,
        entries,
    }))
}

impl StatusLedger {
    /// Every status list identifier, in identifier order.
    pub async fn status_list_ids(
        &self,
        pool: &ReservedPool,
    ) -> Result<Vec<StatusListId>, StatusError> {
        let mut client = pool.client().await?;
        let transaction = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .read_only(true)
            .start()
            .await
            .map_err(|error| failed(&error))?;
        let rows = transaction
            .query(&self.statements.list_ids, &[])
            .await
            .map_err(|error| failed(&error))?;
        transaction.commit().await.map_err(|error| failed(&error))?;
        rows.iter()
            .map(|row| StatusListId::parse(row.get(0)))
            .collect()
    }

    /// One list's size and entries, read in one statement so the snapshot is
    /// one committed state of the list. `None` for a list the ledger does not
    /// hold.
    pub async fn status_list_snapshot(
        &self,
        pool: &ReservedPool,
        list_id: &StatusListId,
    ) -> Result<Option<ListSnapshot>, StatusError> {
        let mut client = pool.client().await?;
        let transaction = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .read_only(true)
            .start()
            .await
            .map_err(|error| failed(&error))?;
        let rows = transaction
            .query(&self.statements.list_entries, &[&list_id.as_str()])
            .await
            .map_err(|error| failed(&error))?;
        transaction.commit().await.map_err(|error| failed(&error))?;
        snapshot_from_rows(&rows)
    }

    /// The oldest last successful source observation the staleness clock
    /// holds, across every mapping block it holds. A requirement that maps
    /// source changes starts its clock when its mapping version is
    /// registered; `None` while the clock is empty, so a deployment whose
    /// requirements map no source changes has no staleness cap.
    pub async fn oldest_source_observation(
        &self,
        pool: &ReservedPool,
    ) -> Result<Option<SourceObservationTime>, StatusError> {
        let mut client = pool.client().await?;
        let transaction = client
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .read_only(true)
            .start()
            .await
            .map_err(|error| failed(&error))?;
        let row = transaction
            .query_one(&self.statements.oldest_staleness_clock, &[])
            .await
            .map_err(|error| failed(&error))?;
        transaction.commit().await.map_err(|error| failed(&error))?;
        let oldest: Option<DateTime<Utc>> = row.get(0);
        Ok(oldest.map(SourceObservationTime::new))
    }

    /// Read the staleness clock and list identifiers in one `REPEATABLE READ`
    /// read-only transaction so listing and readiness share one committed
    /// PostgreSQL snapshot.
    pub(crate) async fn publication_listing(
        &self,
        pool: &ReservedPool,
    ) -> Result<(Vec<StatusListId>, Option<SourceObservationTime>), StatusError> {
        let mut client = pool.client().await?;
        let transaction = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(|error| failed(&error))?;
        let oldest: Option<DateTime<Utc>> = transaction
            .query_one(&self.statements.oldest_staleness_clock, &[])
            .await
            .map_err(|error| failed(&error))?
            .get(0);
        let rows = transaction
            .query(&self.statements.list_ids, &[])
            .await
            .map_err(|error| failed(&error))?;
        transaction.commit().await.map_err(|error| failed(&error))?;
        let list_ids = rows
            .iter()
            .map(|row| StatusListId::parse(row.get(0)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((list_ids, oldest.map(SourceObservationTime::new)))
    }

    /// Read the staleness clock and one list's entries in one `REPEATABLE READ`
    /// read-only transaction so pre-suspension bits can never be capped with a
    /// later reconciliation observation.
    pub(crate) async fn publication_snapshot(
        &self,
        pool: &ReservedPool,
        list_id: &StatusListId,
    ) -> Result<Option<(ListSnapshot, Option<SourceObservationTime>)>, StatusError> {
        let mut client = pool.client().await?;
        let transaction = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(|error| failed(&error))?;
        let oldest: Option<DateTime<Utc>> = transaction
            .query_one(&self.statements.oldest_staleness_clock, &[])
            .await
            .map_err(|error| failed(&error))?
            .get(0);
        let rows = transaction
            .query(&self.statements.list_entries, &[&list_id.as_str()])
            .await
            .map_err(|error| failed(&error))?;
        transaction.commit().await.map_err(|error| failed(&error))?;
        let Some(snapshot) = snapshot_from_rows(&rows)? else {
            return Ok(None);
        };
        Ok(Some((snapshot, oldest.map(SourceObservationTime::new))))
    }
}

/// The stored bits column agrees with the profile's two bits.
const _: () = assert!(STATUS_LIST_BITS == 2);

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use registry_evidence_verifier::status_list::{decode, PROFILE_MAX_INFLATED_BYTES};
    use serde::Deserialize;

    use super::{encode_codes, encode_status_list, ListSnapshot};
    use crate::status::{EntryStatus, STATUS_LIST_ENTRY_COUNT};

    fn decoded(lst: &str) -> Vec<u8> {
        let compressed = URL_SAFE_NO_PAD.decode(lst).expect("lst is base64url");
        decode(2, &compressed, PROFILE_MAX_INFLATED_BYTES)
            .expect("the verifier decodes the list")
            .to_values()
    }

    #[test]
    fn an_empty_list_is_all_valid() {
        let values = decoded(&encode_status_list(16, &[]).unwrap());
        assert_eq!(values, vec![0; 16]);
    }

    #[test]
    fn entries_round_trip_through_the_verifier_decoder() {
        let entries = [
            (0, EntryStatus::Invalid),
            (1, EntryStatus::Suspended),
            (2, EntryStatus::Valid),
            (5, EntryStatus::Suspended),
            (STATUS_LIST_ENTRY_COUNT - 1, EntryStatus::Invalid),
        ];
        let lst = encode_status_list(STATUS_LIST_ENTRY_COUNT, &entries).unwrap();
        let values = decoded(&lst);
        assert_eq!(values.len(), STATUS_LIST_ENTRY_COUNT as usize);
        for (index, value) in values.iter().enumerate() {
            let expected = entries
                .iter()
                .find(|(entry, _)| *entry as usize == index)
                .map_or(0, |(_, status)| status.code());
            assert_eq!(*value, expected, "entry {index}");
        }
    }

    #[test]
    fn entry_zero_is_in_the_least_significant_bits_of_byte_zero() {
        let lst = encode_status_list(8, &[(0, EntryStatus::Invalid), (3, EntryStatus::Suspended)])
            .unwrap();
        let compressed = URL_SAFE_NO_PAD.decode(lst).unwrap();
        let list = decode(2, &compressed, PROFILE_MAX_INFLATED_BYTES).unwrap();
        assert_eq!(list.as_bytes(), &[0b1000_0001, 0]);
    }

    #[test]
    fn an_entry_outside_the_list_is_refused() {
        assert!(encode_status_list(8, &[(8, EntryStatus::Invalid)]).is_err());
        assert!(encode_codes(8, [(1, 4)]).is_err());
    }

    #[derive(Deserialize)]
    struct Vector {
        bits: u8,
        size: u32,
        entries: Vec<(u32, u8)>,
        lst: String,
    }

    /// The draft's Appendix C.2 two-bit vector: the list this encoder
    /// produces decodes to the same entries as the draft's `lst`.
    #[test]
    fn the_appendix_c_two_bit_vector_encodes_to_the_same_list() {
        let vector: Vector = serde_json::from_str(include_str!(
            "../../../registry-evidence-verifier/tests/status_list/appendix-c2-2bit.json"
        ))
        .unwrap();
        assert_eq!(vector.bits, 2);
        let ours = encode_codes(vector.size, vector.entries.iter().copied()).unwrap();
        let expected = decoded(&vector.lst);
        assert_eq!(decoded(&ours), expected);
        for (index, value) in &vector.entries {
            assert_eq!(expected[*index as usize], *value);
        }
    }

    #[test]
    fn a_snapshot_never_formats_its_indexes() {
        let snapshot = ListSnapshot {
            entry_count: 8,
            entries: vec![(7, EntryStatus::Suspended)],
        };
        assert_eq!(
            format!("{snapshot:?}"),
            "ListSnapshot { entry_count: 8, allocated: 1 }"
        );
    }
}

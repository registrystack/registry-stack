//! The status ledger: list policy, list identifiers, entry references, and
//! the ledger handle every store operation goes through.

use std::fmt;
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand_core::{OsRng, RngCore};
use url::Url;

use super::error::StatusError;
use super::keys::{HolderDigestKeyRing, KeyVersion, PseudonymKeyRing};
use super::pools::ReservedPool;
use super::schema::{self, SchemaName};

/// Entries per status list in production: 2^20 entries of 2 bits.
pub const STATUS_LIST_ENTRY_COUNT: u32 = 1 << 20;

/// Bits per status list entry.
pub const STATUS_LIST_BITS: i16 = 2;

/// Random bytes in a list identifier; 16 bytes give 22 base64url characters.
const LIST_ID_BYTES: usize = 16;
const LIST_ID_CHARS: usize = 22;

/// When an open list stops taking allocations: at half its entries, so a
/// uniform random draw over its unallocated indices succeeds at least half
/// the time, or at its configured age.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListPolicy {
    entry_count: u32,
    maximum_age: Duration,
}

impl ListPolicy {
    /// Production lists of [`STATUS_LIST_ENTRY_COUNT`] entries that close at
    /// `maximum_age`.
    pub fn new(maximum_age: Duration) -> Result<Self, StatusError> {
        Self::checked(STATUS_LIST_ENTRY_COUNT, maximum_age)
    }

    /// Lists of `entry_count` entries, for tests that fill a list.
    #[cfg(any(test, feature = "postgres-test"))]
    pub fn with_entry_count(entry_count: u32, maximum_age: Duration) -> Result<Self, StatusError> {
        if !(2..=STATUS_LIST_ENTRY_COUNT).contains(&entry_count) {
            return Err(StatusError::Configuration(
                "a status list holds between 2 and 2^20 entries",
            ));
        }
        Self::checked(entry_count, maximum_age)
    }

    fn checked(entry_count: u32, maximum_age: Duration) -> Result<Self, StatusError> {
        if maximum_age.is_zero() || i64::try_from(maximum_age.as_millis()).is_err() {
            return Err(StatusError::Configuration(
                "the status list maximum age must be positive and representable in milliseconds",
            ));
        }
        Ok(Self {
            entry_count,
            maximum_age,
        })
    }

    #[must_use]
    pub const fn entry_count(&self) -> u32 {
        self.entry_count
    }

    #[must_use]
    pub const fn maximum_age(&self) -> Duration {
        self.maximum_age
    }

    /// The most entries one list ever takes.
    pub(crate) const fn allocation_limit(&self) -> u32 {
        self.entry_count / 2
    }
}

/// A random status list identifier: 16 bytes from the operating system's
/// CSPRNG in unpadded base64url. List identifiers may appear in logs.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StatusListId(String);

impl StatusListId {
    pub(crate) fn generate() -> Result<Self, StatusError> {
        let mut bytes = [0_u8; LIST_ID_BYTES];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| StatusError::Randomness)?;
        Ok(Self(URL_SAFE_NO_PAD.encode(bytes)))
    }

    /// Parse an identifier read from a route or the ledger.
    pub fn parse(value: &str) -> Result<Self, StatusError> {
        let decodes = URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == LIST_ID_BYTES);
        if value.len() == LIST_ID_CHARS && decodes {
            Ok(Self(value.to_owned()))
        } else {
            Err(StatusError::InvalidInput("not a status list identifier"))
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StatusListId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Debug for StatusListId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("StatusListId")
            .field(&self.0)
            .finish()
    }
}

/// One entry of one list. The index is a signed credential claim; it stays
/// out of logs and diagnostics, which carry list identifiers and counts only.
/// One report names entries: a reconciliation run lists, as
/// `<list-id>/<index>`, the entries a person must revoke one by one, because
/// no run decision reaches them. That report reaches the job's log.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StatusEntry {
    list_id: StatusListId,
    idx: u32,
}

impl StatusEntry {
    #[must_use]
    pub const fn new(list_id: StatusListId, idx: u32) -> Self {
        Self { list_id, idx }
    }

    #[must_use]
    pub const fn list_id(&self) -> &StatusListId {
        &self.list_id
    }

    #[must_use]
    pub const fn idx(&self) -> u32 {
        self.idx
    }

    /// The index as stored.
    pub(crate) fn idx_column(&self) -> Result<i32, StatusError> {
        i32::try_from(self.idx).map_err(|_| StatusError::UnknownEntry)
    }
}

impl fmt::Debug for StatusEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StatusEntry")
            .field("list_id", &self.list_id)
            .field("idx", &"[REDACTED]")
            .finish()
    }
}

/// The `status_list` claim of one credential: its entry and the list URI.
#[derive(Clone, PartialEq, Eq)]
pub struct StatusReference {
    entry: StatusEntry,
    uri: String,
}

impl StatusReference {
    #[must_use]
    pub const fn entry(&self) -> &StatusEntry {
        &self.entry
    }

    #[must_use]
    pub const fn list_id(&self) -> &StatusListId {
        &self.entry.list_id
    }

    #[must_use]
    pub const fn idx(&self) -> u32 {
        self.entry.idx
    }

    /// `https://<public origin>/status/v1/lists/<list-id>`.
    #[must_use]
    pub fn uri(&self) -> &str {
        &self.uri
    }
}

impl fmt::Debug for StatusReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StatusReference")
            .field("entry", &self.entry)
            .field("uri", &self.uri)
            .finish()
    }
}

/// What a ledger is built from. Key separation from the audit
/// pseudonymization key and the subject-binding secret is checked by the
/// caller at startup with [`super::validate_key_separation`], since this
/// ledger never holds those keys.
pub struct LedgerConfig {
    pub schema: SchemaName,
    /// The `https` origin status lists are published under, with no path,
    /// query, fragment or credentials.
    pub public_origin: String,
    pub list_policy: ListPolicy,
    pub pseudonym_keys: PseudonymKeyRing,
    pub holder_digest_keys: HolderDigestKeyRing,
    pub clock_skew: Duration,
}

/// The credential status ledger in one PostgreSQL schema.
pub struct StatusLedger {
    pub(crate) schema: SchemaName,
    public_origin: String,
    pub(crate) list_policy: ListPolicy,
    pub(crate) pseudonym_keys: PseudonymKeyRing,
    pub(crate) holder_digest_keys: HolderDigestKeyRing,
    pub(crate) clock_skew: Duration,
    pub(crate) statements: Statements,
}

impl StatusLedger {
    pub fn new(config: LedgerConfig) -> Result<Self, StatusError> {
        let public_origin = public_origin(&config.public_origin)?;
        let statements = Statements::new(&config.schema);
        Ok(Self {
            schema: config.schema,
            public_origin,
            list_policy: config.list_policy,
            pseudonym_keys: config.pseudonym_keys,
            holder_digest_keys: config.holder_digest_keys,
            clock_skew: config.clock_skew,
            statements,
        })
    }

    /// Create the schema if needed and apply the migrations it lacks, over
    /// the `migration` login. When the `runtime` pool logs in as another
    /// role, that role is granted what the runtime reads and writes.
    pub async fn migrate(
        &self,
        migration: &ReservedPool,
        runtime: &ReservedPool,
    ) -> Result<(), StatusError> {
        let runtime_role: String = runtime
            .client()
            .await?
            .query_one("SELECT current_user::text", &[])
            .await
            .map_err(|error| StatusError::database(&error))?
            .get(0);
        schema::migrate(&self.schema, migration, &runtime_role).await
    }

    /// The publication URI of a list.
    #[must_use]
    pub fn list_uri(&self, list_id: &StatusListId) -> String {
        format!("{}/status/v1/lists/{list_id}", self.public_origin)
    }

    pub(crate) fn reference(&self, entry: StatusEntry) -> StatusReference {
        let uri = self.list_uri(&entry.list_id);
        StatusReference { entry, uri }
    }
}

impl fmt::Debug for StatusLedger {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StatusLedger")
            .field("schema", &self.schema)
            .field("public_origin", &self.public_origin)
            .field("list_policy", &self.list_policy)
            .field("clock_skew", &self.clock_skew)
            .finish_non_exhaustive()
    }
}

fn public_origin(value: &str) -> Result<String, StatusError> {
    let refused = StatusError::Configuration(
        "the status public origin must be an https origin with no path, query, fragment or credentials",
    );
    let url = Url::parse(value)
        .map_err(|_| StatusError::Configuration("the status public origin is not a URL"))?;
    let bare_origin = url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none();
    if bare_origin {
        Ok(url.origin().ascii_serialization())
    } else {
        Err(refused)
    }
}

/// A key version as stored. Key versions are at most `i32::MAX`.
pub(crate) fn version_column(version: KeyVersion) -> Result<i32, StatusError> {
    i32::try_from(version.get()).map_err(|_| StatusError::InvalidInput("key version out of range"))
}

/// Every statement the ledger runs, with the schema quoted in once.
pub(crate) struct Statements {
    pub(crate) reserve: String,
    pub(crate) close_open_list: String,
    pub(crate) open_list: String,
    pub(crate) insert_allocation: String,
    pub(crate) inherit: String,
    pub(crate) entry_status: String,
    pub(crate) lock_entry: String,
    pub(crate) record_entry_revision: String,
    pub(crate) change_entry_status: String,
    pub(crate) insert_transition: String,
    pub(crate) highest_mapping_version: String,
    pub(crate) share_highest_mapping_version: String,
    pub(crate) register_mapping_version: String,
    pub(crate) highest_pseudonym_key: String,
    pub(crate) share_highest_pseudonym_key: String,
    pub(crate) register_pseudonym_key: String,
    pub(crate) latest_observation_provenance: String,
    pub(crate) latest_observation: String,
    pub(crate) upsert_observation: String,
    pub(crate) rekey_live_entries: String,
    pub(crate) live_key_versions: String,
    pub(crate) purge_observations: String,
    pub(crate) purge_operator_requests: String,
    pub(crate) set_staleness_clock: String,
    pub(crate) start_staleness_clocks: String,
    pub(crate) stop_staleness_clocks: String,
    pub(crate) staleness_clock: String,
    pub(crate) list_ids: String,
    pub(crate) list_entries: String,
    pub(crate) oldest_staleness_clock: String,
    pub(crate) live_entries: String,
    pub(crate) pending_reinstatements: String,
    pub(crate) claim_operator_request: String,
    pub(crate) read_operator_request: String,
    pub(crate) complete_operator_request: String,
    pub(crate) requirement_live_entries: String,
    pub(crate) requirement_observations: String,
    pub(crate) run_suspensions: String,
}

impl Statements {
    fn new(schema: &SchemaName) -> Self {
        let s = schema.quoted();
        Self {
            reserve: format!(
                "UPDATE {s}.lists SET allocated_count = allocated_count + $1 \
                 WHERE closed_at IS NULL \
                   AND allocated_count + $1 <= entry_count / 2 \
                   AND created_at > statement_timestamp() \
                       - ($2::bigint::double precision * interval '1 millisecond') \
                 RETURNING list_id, entry_count"
            ),
            close_open_list: format!(
                "UPDATE {s}.lists SET closed_at = statement_timestamp() \
                 WHERE closed_at IS NULL RETURNING list_id"
            ),
            open_list: format!(
                "INSERT INTO {s}.lists \
                 (list_id, entry_count, bits, created_at, closed_at, allocated_count) \
                 VALUES ($1, $2, $3, statement_timestamp(), NULL, $4)"
            ),
            // The transaction-scoped advisory lock on (list, index) makes a
            // draw that collides with another open issuance skip to a fresh
            // index instead of waiting on, or deadlocking with, that
            // transaction. It uses the single-key lock space, apart from the
            // two-key migration and rotation locks.
            insert_allocation: format!(
                "INSERT INTO {s}.allocations \
                 (list_id, idx, holder_key_digest, holder_digest_key_version, requirement_id, \
                  selector_pseudonym, pseudonym_key_version, issued_at, not_after, status, \
                  last_applied_source_revision, mapping_version, source_read_hour) \
                 SELECT $1::text, $2::integer, $3::bytea, $4::integer, $5::text, $6::bytea, \
                        $7::integer, $8::timestamptz, $9::timestamptz, $10::smallint, \
                        $11::bigint, $12::integer, $13::timestamptz \
                 WHERE pg_try_advisory_xact_lock((hashtext($1::text)::bigint << 32) | $2::bigint) \
                 ON CONFLICT ON CONSTRAINT allocations_pkey DO NOTHING \
                 RETURNING idx"
            ),
            inherit: format!(
                "UPDATE {s}.allocations \
                 SET status = $3, last_applied_source_revision = $4, mapping_version = $5 \
                 WHERE list_id = $1 AND idx = ANY($2::integer[])"
            ),
            entry_status: format!(
                "SELECT status FROM {s}.allocations WHERE list_id = $1 AND idx = $2"
            ),
            lock_entry: format!(
                "SELECT status, last_applied_source_revision, source_read_hour, requirement_id \
                 FROM {s}.allocations WHERE list_id = $1 AND idx = $2 FOR UPDATE"
            ),
            record_entry_revision: format!(
                "UPDATE {s}.allocations \
                 SET last_applied_source_revision = $3, mapping_version = $4 \
                 WHERE list_id = $1 AND idx = $2"
            ),
            // Conditional on the status the transition table was applied to,
            // so a writer that read a stale status changes nothing.
            change_entry_status: format!(
                "UPDATE {s}.allocations \
                 SET status = $3, \
                     last_applied_source_revision = \
                         COALESCE($5::bigint, last_applied_source_revision), \
                     mapping_version = COALESCE($6::integer, mapping_version) \
                 WHERE list_id = $1 AND idx = $2 AND status = $4"
            ),
            insert_transition: format!(
                "INSERT INTO {s}.transitions \
                 (transition_id, list_id, idx, from_status, to_status, cause, mapping_version, \
                  reason_category, event_id, source_revision, package_revision, event_source, \
                  operator_principals, case_reference, run_id, extract_digest, occurred_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
                         statement_timestamp())"
            ),
            highest_mapping_version: format!(
                "SELECT highest FROM {s}.mapping_versions WHERE singleton"
            ),
            // Held until the transition commits, so a registration of a
            // higher version waits for it and every later transition sees
            // the new version.
            share_highest_mapping_version: format!(
                "SELECT highest FROM {s}.mapping_versions WHERE singleton FOR SHARE"
            ),
            register_mapping_version: format!(
                "INSERT INTO {s}.mapping_versions AS registered (singleton, highest) \
                 VALUES (true, $1) \
                 ON CONFLICT (singleton) DO UPDATE \
                 SET highest = GREATEST(registered.highest, EXCLUDED.highest) \
                 RETURNING highest"
            ),
            highest_pseudonym_key: format!(
                "SELECT highest FROM {s}.pseudonym_key_versions WHERE singleton"
            ),
            // Held until the observation or the issuance commits, so a
            // registration of a higher version waits for it and every later
            // transaction sees the new version.
            share_highest_pseudonym_key: format!(
                "SELECT highest FROM {s}.pseudonym_key_versions WHERE singleton FOR SHARE"
            ),
            register_pseudonym_key: format!(
                "INSERT INTO {s}.pseudonym_key_versions AS registered (singleton, highest) \
                 VALUES (true, $1) \
                 ON CONFLICT (singleton) DO UPDATE \
                 SET highest = GREATEST(registered.highest, EXCLUDED.highest) \
                 RETURNING highest"
            ),
            latest_observation_provenance: format!(
                "SELECT source_revision, mapping_version, pseudonym_key_version \
                 FROM {s}.observations \
                 WHERE requirement_id = $1 AND selector_pseudonym = ANY($2::bytea[]) \
                 ORDER BY source_revision DESC, mapping_version DESC LIMIT 1"
            ),
            latest_observation: format!(
                "SELECT status, source_revision, captured_at, mapping_version \
                 FROM {s}.observations \
                 WHERE requirement_id = $1 AND selector_pseudonym = ANY($2::bytea[]) \
                 ORDER BY source_revision DESC, mapping_version DESC, captured_at DESC LIMIT 1"
            ),
            upsert_observation: format!(
                "INSERT INTO {s}.observations \
                 (requirement_id, selector_pseudonym, pseudonym_key_version, status, \
                  source_revision, captured_at, mapping_version) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (requirement_id, selector_pseudonym) DO UPDATE \
                 SET pseudonym_key_version = EXCLUDED.pseudonym_key_version, \
                     status = EXCLUDED.status, \
                     source_revision = EXCLUDED.source_revision, \
                     captured_at = EXCLUDED.captured_at, \
                     mapping_version = EXCLUDED.mapping_version"
            ),
            // Move one subject's live entries of one requirement from the
            // pseudonyms under retained keys ($4) to the one under the
            // current key ($2, $3). Nothing about an entry's status changes.
            rekey_live_entries: format!(
                "UPDATE {s}.allocations \
                 SET selector_pseudonym = $2, pseudonym_key_version = $3 \
                 WHERE requirement_id = $1 AND selector_pseudonym = ANY($4::bytea[]) \
                   AND status <> 1 AND not_after > statement_timestamp()"
            ),
            // The (requirement, key version) pairs of live entries, read
            // once at the start of a purge pass.
            live_key_versions: format!(
                "SELECT DISTINCT requirement_id, pseudonym_key_version FROM {s}.allocations \
                 WHERE status <> 1 AND not_after > statement_timestamp()"
            ),
            // One window of a purge pass: the next $2 observations past the
            // retention ($1 milliseconds) after the cursor ($5, $6), in
            // primary key order, read without a lock. Only the window's rows
            // that no live entry needs are locked, and locking re-reads the
            // capture time, so an observation a hook has just replaced is
            // never deleted; a row another transaction holds waits for the
            // next pass. $3 and $4 are the live (requirement, key version)
            // pairs. The live checks run on the window alone, so a batch
            // costs one probe a row whatever the table holds. Answers the
            // window's size, the rows deleted and the window's last key, the
            // next cursor.
            purge_observations: format!(
                "WITH cutoff AS MATERIALIZED ( \
                     SELECT statement_timestamp() \
                            - ($1::bigint::double precision * interval '1 millisecond') AS at), \
                 scanned AS MATERIALIZED ( \
                     SELECT o.requirement_id, o.selector_pseudonym, o.pseudonym_key_version \
                     FROM {s}.observations o \
                     WHERE (o.requirement_id, o.selector_pseudonym) > ($5::text, $6::bytea) \
                       AND o.captured_at < (SELECT at FROM cutoff) \
                     ORDER BY o.requirement_id, o.selector_pseudonym \
                     LIMIT $2::bigint), \
                 unneeded AS MATERIALIZED ( \
                     SELECT w.requirement_id, w.selector_pseudonym FROM scanned w \
                     WHERE NOT EXISTS ( \
                           SELECT 1 FROM {s}.allocations a \
                           WHERE a.requirement_id = w.requirement_id \
                             AND a.selector_pseudonym = w.selector_pseudonym \
                             AND a.pseudonym_key_version = w.pseudonym_key_version \
                             AND a.status <> 1 AND a.not_after > statement_timestamp()) \
                       AND NOT EXISTS ( \
                           SELECT 1 FROM unnest($3::text[], $4::integer[]) AS k(requirement_id, key_version) \
                           WHERE k.requirement_id = w.requirement_id \
                             AND k.key_version <> w.pseudonym_key_version)), \
                 expired AS ( \
                     SELECT o.requirement_id, o.selector_pseudonym FROM unneeded u \
                     JOIN {s}.observations o ON o.requirement_id = u.requirement_id \
                                            AND o.selector_pseudonym = u.selector_pseudonym \
                     WHERE o.captured_at < (SELECT at FROM cutoff) \
                     FOR UPDATE OF o SKIP LOCKED), \
                 deleted AS ( \
                     DELETE FROM {s}.observations o USING expired \
                     WHERE o.requirement_id = expired.requirement_id \
                       AND o.selector_pseudonym = expired.selector_pseudonym \
                     RETURNING 1), \
                 last AS ( \
                     SELECT requirement_id, selector_pseudonym FROM scanned \
                     ORDER BY requirement_id DESC, selector_pseudonym DESC LIMIT 1) \
                 SELECT (SELECT count(*) FROM scanned), (SELECT count(*) FROM deleted), \
                        (SELECT requirement_id FROM last), (SELECT selector_pseudonym FROM last)"
            ),
            purge_operator_requests: format!(
                "WITH expired AS ( \
                     SELECT key_reference FROM {s}.operator_requests \
                     WHERE created_at < statement_timestamp() \
                           - ($1::bigint::double precision * interval '1 millisecond') \
                     LIMIT $2::bigint FOR UPDATE SKIP LOCKED) \
                 DELETE FROM {s}.operator_requests r USING expired \
                 WHERE r.key_reference = expired.key_reference"
            ),
            set_staleness_clock: format!(
                "INSERT INTO {s}.staleness_clock (mapping_block, last_observed_at) \
                 VALUES ($1, $2) \
                 ON CONFLICT (mapping_block) DO UPDATE \
                 SET last_observed_at = EXCLUDED.last_observed_at"
            ),
            // A clock already running keeps its time.
            start_staleness_clocks: format!(
                "INSERT INTO {s}.staleness_clock (mapping_block, last_observed_at) \
                 SELECT block, statement_timestamp() FROM unnest($1::text[]) AS blocks(block) \
                 ON CONFLICT (mapping_block) DO NOTHING"
            ),
            // A mapping that no longer declares source changes keeps no cap.
            stop_staleness_clocks: format!(
                "DELETE FROM {s}.staleness_clock WHERE mapping_block <> ALL($1::text[])"
            ),
            staleness_clock: format!(
                "SELECT count(*), min(last_observed_at) FROM {s}.staleness_clock \
                 WHERE mapping_block = ANY($1::text[])"
            ),
            list_ids: format!("SELECT list_id FROM {s}.lists ORDER BY list_id"),
            // One statement, so the entry count and every entry come from
            // one committed state. A list with no allocation yields one row
            // with a null index.
            list_entries: format!(
                "SELECT lists.entry_count, allocations.idx, allocations.status \
                 FROM {s}.lists AS lists \
                 LEFT JOIN {s}.allocations AS allocations \
                   ON allocations.list_id = lists.list_id \
                 WHERE lists.list_id = $1"
            ),
            oldest_staleness_clock: format!(
                "SELECT min(last_observed_at) FROM {s}.staleness_clock"
            ),
            // Revoked entries are final and expired ones are no longer
            // relied on, so neither is live.
            live_entries: format!(
                "SELECT list_id, idx FROM {s}.allocations \
                 WHERE requirement_id = $1 AND selector_pseudonym = ANY($2::bytea[]) \
                   AND status <> 1 AND not_after > statement_timestamp() \
                 ORDER BY list_id, idx"
            ),
            requirement_live_entries: format!(
                "SELECT list_id, idx, selector_pseudonym, pseudonym_key_version, status, issued_at, \
                        source_read_hour \
                 FROM {s}.allocations \
                 WHERE requirement_id = $1 AND status <> 1 \
                   AND not_after > statement_timestamp() \
                 ORDER BY list_id, idx"
            ),
            requirement_observations: format!(
                "SELECT selector_pseudonym, pseudonym_key_version, source_revision, \
                        mapping_version, status \
                 FROM {s}.observations WHERE requirement_id = $1"
            ),
            // A run's suspension still stands when the entry is suspended and
            // no transition followed the run's own row.
            run_suspensions: format!(
                "SELECT t.list_id, t.idx FROM {s}.transitions t \
                 JOIN {s}.allocations a ON a.list_id = t.list_id AND a.idx = t.idx \
                 WHERE t.cause = 'reconciliation' AND t.extract_digest = $1 \
                   AND t.reason_category = $2 AND t.to_status = 2 AND a.status = 2 \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM {s}.transitions later \
                       WHERE later.list_id = t.list_id AND later.idx = t.idx \
                         AND (later.occurred_at, later.transition_id) \
                             > (t.occurred_at, t.transition_id)) \
                 ORDER BY t.list_id, t.idx"
            ),
            // A suspended live entry whose subject's latest observation maps
            // to VALID and is newer than the suspension: than the source
            // revision a mapped suspension applied, or than the time of an
            // operator's suspension. An entry suspended by inheritance has
            // no suspension row; its applied revision decides. No observed
            // revision the entry already reflects is newer. The join is on
            // equal pseudonyms: recording an observation keys the subject's
            // live entries as the observation is keyed. Reads the entries
            // after ($1, $2) in primary key order, $3 of them at most, or
            // all of them when $3 is null.
            pending_reinstatements: format!(
                "SELECT a.list_id, a.idx, a.requirement_id, o.source_revision, o.captured_at \
                 FROM {s}.allocations a \
                 JOIN {s}.observations o \
                   ON o.requirement_id = a.requirement_id \
                  AND o.selector_pseudonym = a.selector_pseudonym \
                 LEFT JOIN LATERAL ( \
                     SELECT t.source_revision, t.occurred_at FROM {s}.transitions t \
                     WHERE t.list_id = a.list_id AND t.idx = a.idx AND t.to_status = 2 \
                     ORDER BY t.occurred_at DESC, t.transition_id DESC LIMIT 1 \
                 ) suspension ON true \
                 WHERE (a.list_id, a.idx) > ($1::text, $2::integer) \
                   AND a.status = 2 AND a.not_after > statement_timestamp() \
                   AND o.status = 0 \
                   AND o.source_revision > COALESCE(a.last_applied_source_revision, 0) \
                   AND (suspension.occurred_at IS NULL \
                        OR suspension.source_revision IS NOT NULL \
                        OR o.captured_at > suspension.occurred_at) \
                 ORDER BY a.list_id, a.idx LIMIT $3::bigint"
            ),
            claim_operator_request: format!(
                "INSERT INTO {s}.operator_requests \
                 (key_reference, request_reference, answer, created_at) \
                 VALUES ($1, $2, NULL, statement_timestamp()) \
                 ON CONFLICT (key_reference) DO NOTHING"
            ),
            read_operator_request: format!(
                "SELECT request_reference, answer FROM {s}.operator_requests \
                 WHERE key_reference = $1"
            ),
            complete_operator_request: format!(
                "UPDATE {s}.operator_requests SET answer = $2 \
                 WHERE key_reference = $1 AND answer IS NULL"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{public_origin, ListPolicy, StatusListId, STATUS_LIST_ENTRY_COUNT};

    #[test]
    fn the_public_origin_is_a_bare_https_origin() {
        assert_eq!(
            public_origin("https://Status.Example.test").unwrap(),
            "https://status.example.test"
        );
        assert_eq!(
            public_origin("https://status.example.test:8443/").unwrap(),
            "https://status.example.test:8443"
        );
        for refused in [
            "http://status.example.test",
            "https://status.example.test/status",
            "https://status.example.test/?q=1",
            "https://status.example.test/#top",
            "https://user:secret@status.example.test",
            "status.example.test",
        ] {
            assert!(public_origin(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn list_identifiers_are_fresh_random_base64url() {
        let first = StatusListId::generate().unwrap();
        let second = StatusListId::generate().unwrap();
        assert_ne!(first, second);
        assert_eq!(first.as_str().len(), 22);
        assert_eq!(StatusListId::parse(first.as_str()).unwrap(), first);
        for refused in [
            "",
            "short",
            "AAAAAAAAAAAAAAAAAAAAA=",
            "AAAAAAAAAAAAAAAAAAAAA+",
        ] {
            assert!(StatusListId::parse(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn list_policy_closes_at_half_and_refuses_unusable_values() {
        let policy = ListPolicy::new(Duration::from_secs(3600)).unwrap();
        assert_eq!(policy.entry_count(), STATUS_LIST_ENTRY_COUNT);
        assert_eq!(policy.allocation_limit(), STATUS_LIST_ENTRY_COUNT / 2);
        assert!(ListPolicy::new(Duration::ZERO).is_err());
        assert!(ListPolicy::new(Duration::MAX).is_err());
        assert!(ListPolicy::with_entry_count(1, Duration::from_secs(1)).is_err());
        assert!(
            ListPolicy::with_entry_count(STATUS_LIST_ENTRY_COUNT + 1, Duration::from_secs(1))
                .is_err()
        );
        assert_eq!(
            ListPolicy::with_entry_count(8, Duration::from_secs(1))
                .unwrap()
                .allocation_limit(),
            4
        );
    }
}

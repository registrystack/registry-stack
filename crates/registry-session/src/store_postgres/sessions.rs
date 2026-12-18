// SPDX-License-Identifier: Apache-2.0

//! Sessions in the PostgreSQL backend.
//!
//! A `sessions` row is keyed by the SHA-256 of the session cookie, its
//! `session_key`. Its `deadline` is the absolute end of the session and its
//! `last_seen` the last touch, both on the database's clock. The seal holds
//! the same deadline, written once at admission: a read that opens the seal
//! takes the session as over at the earlier of the two, and the column alone
//! serves the index and the sweep.
//!
//! `last_seen` is written at most once a minute, so it can be up to 60
//! seconds older than the last use. A session is over when its deadline has
//! passed, or when `last_seen` is older than the idle lifetime plus those 60
//! seconds: a session in use never ends early, and an unused one ends up to
//! 60 seconds late.
//!
//! A cookie read finds one session by its `session_key` in one indexed
//! autocommit statement with explicit parameter types and no prepare, using
//! `statement_timestamp()`. It writes `last_seen` only when `touch` is set, the
//! session is live, and `last_seen` is at least 60 seconds old, keeping all
//! predicates on the updated row so a concurrent touch or expiry never writes
//! a second time or regresses `last_seen`. It answers from that first snapshot
//! alone: a live row that does not open is absent and kept. Only when that
//! snapshot finds the session over does it recheck and end that row in a
//! separate `DELETE ... RETURNING` inside an explicit transaction that commits
//! after reading and opening the row, so a failed commit still hands back the
//! session's tokens.
//!
//! A removal takes its row once, whether or not the session is over, and the
//! commit comes after the row is read and opened. A removal whose commit
//! fails still hands back what it read, so the session's tokens are never
//! dropped.
//!
//! A sweep deletes one bounded batch of sessions that are over, skipping rows
//! another transaction holds, so each such session's tokens are handed to
//! exactly one sweep. It keeps the same order of read, open, then commit,
//! hands back each session's key with its payload so its passes can be
//! ended, and counts the rows that do not open without keeping anything of
//! them.

use std::time::{Duration, SystemTime};

use time::OffsetDateTime;
use tokio::time::Instant;
use tokio_postgres::types::Type;
use tokio_postgres::{Client, GenericClient, Row};

use super::{absolute_time, by, end_statements_by, opened_row, review, ReadTime};
use crate::store_payload::SessionPayload;
use crate::store_seal::{seal, SealingKeys, Table};

pub(super) mod admission;
mod choice;
mod renewal;

#[cfg(all(test, feature = "postgres-test"))]
pub(crate) use admission::SessionInsertError;
pub(crate) use admission::{insert_session, NewSession, SessionInsert};
pub(crate) use choice::{clear_acting_for, set_acting_for, ClearActingFor, SetActingFor};
#[cfg(all(test, feature = "postgres-test"))]
pub(crate) use renewal::ApplyRenewedError;
pub(crate) use renewal::{apply_renewed, ApplyRenewed, RenewedGrant};

/// How much older than the last use `last_seen` can be, and the minimum gap
/// between writes to `last_seen`.
const TOUCH_ALLOWANCE: Duration = Duration::from_secs(60);

/// The database could not be asked. Carries no value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SessionsUnavailable;

/// Answers which of `keys` name no live session on the database's clock: no
/// row, a deadline that has passed, or a `last_seen` older than
/// `idle_lifetime` plus the touch allowance. Keys not asked about are never
/// named. One statement, which touches and removes nothing.
pub(crate) async fn ended_among(
    client: &impl GenericClient,
    keys: &[[u8; 32]],
    idle_lifetime: Duration,
) -> Result<Vec<[u8; 32]>, SessionsUnavailable> {
    let idle_micros = idle_micros(idle_lifetime).ok_or(SessionsUnavailable)?;
    let keys: Vec<&[u8]> = keys.iter().map(<[u8; 32]>::as_slice).collect();
    let rows = client
        .query(
            "SELECT asked.session_key \
             FROM unnest($1::bytea[]) AS asked (session_key) \
             LEFT JOIN sessions ON sessions.session_key = asked.session_key \
             WHERE sessions.session_key IS NULL \
                OR sessions.deadline <= statement_timestamp() \
                OR sessions.last_seen + $2::bigint * interval '1 microsecond' \
                   <= statement_timestamp()",
            &[&keys, &idle_micros],
        )
        .await
        .map_err(|_| SessionsUnavailable)?;
    rows.iter()
        .map(|row| {
            row.try_get::<_, &[u8]>(0)
                .ok()
                .and_then(|key| <[u8; 32]>::try_from(key).ok())
                .ok_or(SessionsUnavailable)
        })
        .collect()
}

/// How many sessions the table holds, over or not, readable or not. One
/// statement, which reads no session's contents and touches and removes
/// nothing.
pub(crate) async fn session_count(
    client: &impl GenericClient,
) -> Result<usize, SessionsUnavailable> {
    let row = client
        .query_one("SELECT count(*) FROM sessions", &[])
        .await
        .map_err(|_| SessionsUnavailable)?;
    row.try_get::<_, i64>(0)
        .ok()
        .and_then(|count| usize::try_from(count).ok())
        .ok_or(SessionsUnavailable)
}

/// Records that the issuer could not be reached for the renewal of the
/// session `key`: one more failure in `renew_failures`, and in
/// `renew_retry_at` no renewal before 5 seconds after the database's
/// `statement_timestamp()`, doubling with each further failure to at most 60,
/// as the in-memory backend waits. One statement, which writes those two
/// columns of that row and nothing else, so two replicas noting at once count
/// two failures. A key with no row changes nothing.
pub(crate) async fn note_unavailable(
    client: &impl GenericClient,
    key: &[u8; 32],
) -> Result<(), SessionsUnavailable> {
    client
        .execute(
            "UPDATE sessions \
             SET renew_failures = renew_failures + 1, \
                 renew_retry_at = statement_timestamp() + least( \
                     interval '5 seconds' * (1 << least(renew_failures, 4)), \
                     interval '60 seconds') \
             WHERE session_key = $1",
            &[&key.as_slice()],
        )
        .await
        // No row updated is a session that already ended: nothing to note.
        .map(|_updated| ())
        .map_err(|_| SessionsUnavailable)
}

/// What a removal found under its session key. The row is gone in every case.
#[derive(Debug)]
pub(crate) enum SessionRemoval {
    /// No row: never stored, or already removed.
    Missing,
    /// The session removed. Its refresh tokens are still to be revoked.
    Removed(Box<SessionPayload>),
    /// A row that did not open or decode: malformed, sealed under a key that
    /// is not configured, or changed. Nothing of it is returned.
    Unreadable,
}

/// The removal did not commit, or its result is unknown. Carries the payload
/// it had already read, so the session's refresh tokens can still be revoked.
#[derive(Debug)]
pub(crate) struct SessionRemovalError {
    pub(crate) payload: Option<SessionPayload>,
}

/// Removes the session `key`. One `DELETE ... RETURNING` in an explicit
/// transaction, read and opened before the commit: a connection lost before
/// the commit leaves the row for the next attempt.
pub(crate) async fn remove_session(
    client: &mut Client,
    keys: &SealingKeys,
    key: &[u8; 32],
) -> Result<SessionRemoval, SessionRemovalError> {
    let unavailable = |payload| SessionRemovalError { payload };
    let transaction = client.transaction().await.map_err(|_| unavailable(None))?;
    let row = transaction
        .query_opt(
            "DELETE FROM sessions WHERE session_key = $1 \
             RETURNING key_version, nonce, sealed",
            &[&key.as_slice()],
        )
        .await
        .map_err(|_| unavailable(None))?;
    let removed = match row {
        None => SessionRemoval::Missing,
        Some(row) => match opened_payload(keys, key, &row, 0) {
            Some(payload) => SessionRemoval::Removed(Box::new(payload)),
            None => SessionRemoval::Unreadable,
        },
    };
    match transaction.commit().await {
        Ok(()) => Ok(removed),
        Err(_) => Err(unavailable(match removed {
            SessionRemoval::Removed(payload) => Some(*payload),
            SessionRemoval::Missing | SessionRemoval::Unreadable => None,
        })),
    }
}

/// One session a sweep or a lazy end took, with the key its passes are found
/// by.
pub(crate) struct SweptSession {
    pub(crate) key: [u8; 32],
    /// The session removed. Its refresh tokens are still to be revoked.
    pub(crate) payload: SessionPayload,
}

impl std::fmt::Debug for SweptSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SweptSession")
            .field("payload", &self.payload)
            .finish_non_exhaustive()
    }
}

/// What one sweep or lazy end took. Every row it names is gone.
#[derive(Debug)]
pub(crate) struct SessionSweep {
    /// The sessions read, whose refresh tokens are still to be revoked.
    pub(crate) sessions: Vec<SweptSession>,
    /// How many rows that were over did not open or decode. Nothing else of
    /// them is kept.
    pub(crate) unreadable: usize,
}

/// The sweep or read did not commit, or its result is unknown. Carries the
/// sessions it had already ended and read, so their refresh tokens can still
/// be revoked.
#[derive(Debug)]
pub(crate) struct SessionSweepError {
    pub(crate) sessions: Vec<SweptSession>,
}

/// One live session as read from `sessions`. Its payload holds the session's
/// refresh tokens: the view built from it holds none.
pub(crate) struct ReadSession {
    pub(crate) key: [u8; 32],
    pub(crate) payload: SessionPayload,
    /// The instant of the read, paired with the database's time of it.
    pub(crate) read: ReadTime,
    /// When a renewal may next be tried, on the database's clock, if the
    /// issuer could not be reached before.
    pub(crate) renew_retry_at: Option<OffsetDateTime>,
}

impl ReadSession {
    /// Whether the read came at or after the deadline the session's seal
    /// holds, whatever the row's `deadline` column says.
    pub(super) fn past_sealed_deadline(&self) -> bool {
        self.payload.deadline <= self.read.now
    }
}

impl std::fmt::Debug for ReadSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReadSession")
            .field("payload", &self.payload)
            .finish_non_exhaustive()
    }
}

/// What one cookie read answered. Any session it names as ended is gone.
#[derive(Debug)]
pub(crate) struct SessionRead {
    pub(crate) session: Option<Box<ReadSession>>,
    /// The session found over and ended, if this read removed it, whose
    /// refresh tokens are still to be revoked.
    pub(crate) ended: Option<SweptSession>,
    /// How many rows the read found or took that did not open or decode.
    /// Nothing else of them is kept. The read logs them itself.
    #[cfg_attr(not(all(test, feature = "postgres-test")), allow(dead_code))]
    pub(crate) unreadable: usize,
}

/// What the first autocommit statement of a cookie read found, before any
/// over session is removed.
enum SessionSnapshot {
    Missing,
    Live(Box<ReadSession>),
    LiveUnreadable,
    Over,
}

/// Reads the session `key` on the database's clock: over when its deadline has
/// passed or `last_seen` is older than `idle_lifetime` plus the touch
/// allowance. One indexed autocommit statement with explicit parameter types
/// and no prepare, using `statement_timestamp()`. Writes `last_seen` only when
/// `touch` is true, the session is live, and `last_seen` is at least 60 seconds
/// old, keeping all predicates on the updated row with no clock regression.
/// Answers from that first snapshot alone; a live row that does not open is
/// absent and kept. Only when the snapshot finds the session over does it
/// recheck and end that row through `remove_over_sessions`.
pub(crate) async fn read_session(
    client: &mut Client,
    keys: &SealingKeys,
    key: &[u8; 32],
    idle_lifetime: Duration,
    touch: bool,
) -> Result<SessionRead, SessionSweepError> {
    let idle_micros = idle_micros(idle_lifetime).ok_or_else(|| SessionSweepError {
        sessions: Vec::new(),
    })?;
    match read_session_snapshot(client, keys, key, idle_micros, touch).await? {
        SessionSnapshot::Missing => Ok(SessionRead {
            session: None,
            ended: None,
            unreadable: 0,
        }),
        SessionSnapshot::Live(session) => Ok(SessionRead {
            session: Some(session),
            ended: None,
            unreadable: 0,
        }),
        SessionSnapshot::LiveUnreadable => {
            emit_unreadable_session_read();
            Ok(SessionRead {
                session: None,
                ended: None,
                unreadable: 1,
            })
        }
        SessionSnapshot::Over => {
            let removed = remove_over_sessions(client, keys, &[*key], idle_micros).await?;
            if removed.unreadable > 0 {
                emit_unreadable_session_read();
            }
            Ok(SessionRead {
                session: None,
                ended: removed.sessions.into_iter().next(),
                unreadable: removed.unreadable,
            })
        }
    }
}

/// Reads `key` in one indexed autocommit statement with explicit parameter
/// types and no prepare. When `touch` is false the statement is read-only;
/// when `touch` is true a single writable CTE updates `last_seen` only on a
/// live row whose `last_seen` is at least 60 seconds old, with all predicates
/// directly on the updated `sessions` row so concurrent updates are rechecked
/// and `last_seen` never moves backwards.
async fn read_session_snapshot(
    client: &Client,
    keys: &SealingKeys,
    key: &[u8; 32],
    idle_micros: i64,
    touch: bool,
) -> Result<SessionSnapshot, SessionSweepError> {
    let unavailable = || SessionSweepError {
        sessions: Vec::new(),
    };
    let query = if touch {
        "WITH touched AS ( \
             UPDATE sessions \
             SET last_seen = greatest(last_seen, statement_timestamp()) \
             WHERE session_key = $1 \
               AND deadline > statement_timestamp() \
               AND last_seen + $2::bigint * interval '1 microsecond' \
                   > statement_timestamp() \
               AND last_seen + interval '60 seconds' <= statement_timestamp() \
             RETURNING key_version, nonce, sealed, renew_retry_at \
         ) \
         SELECT false, \
                key_version, \
                nonce, \
                sealed, \
                renew_retry_at, \
                statement_timestamp() \
         FROM touched \
         UNION ALL \
         SELECT deadline <= statement_timestamp() \
                OR last_seen + $2::bigint * interval '1 microsecond' \
                   <= statement_timestamp(), \
                key_version, \
                nonce, \
                sealed, \
                renew_retry_at, \
                statement_timestamp() \
         FROM sessions \
         WHERE session_key = $1 \
           AND NOT EXISTS (SELECT 1 FROM touched)"
    } else {
        "SELECT deadline <= statement_timestamp() \
                OR last_seen + $2::bigint * interval '1 microsecond' \
                   <= statement_timestamp(), \
                key_version, \
                nonce, \
                sealed, \
                renew_retry_at, \
                statement_timestamp() \
         FROM sessions \
         WHERE session_key = $1"
    };
    let row = client
        .query_typed_opt(
            query,
            &[(&key.as_slice(), Type::BYTEA), (&idle_micros, Type::INT8)],
        )
        .await
        .map_err(|_| unavailable())?;
    let arrived = std::time::Instant::now();
    let Some(row) = row else {
        return Ok(SessionSnapshot::Missing);
    };
    if row.try_get::<_, bool>(0).map_err(|_| unavailable())? {
        return Ok(SessionSnapshot::Over);
    }
    let Some(payload) = opened_payload(keys, key, &row, 1) else {
        return Ok(SessionSnapshot::LiveUnreadable);
    };
    let Some(session) = read_session_from_row(*key, payload, &row, arrived, 4) else {
        return Err(unavailable());
    };
    if session.past_sealed_deadline() {
        return Ok(SessionSnapshot::Over);
    }
    Ok(SessionSnapshot::Live(Box::new(session)))
}

/// Ends the sessions named by `session_keys` that are still over on the
/// database's clock, in one `DELETE ... RETURNING` inside an explicit
/// transaction that commits after every taken row is read and opened.
pub(super) async fn remove_over_sessions(
    client: &mut Client,
    keys: &SealingKeys,
    session_keys: &[[u8; 32]],
    idle_micros: i64,
) -> Result<SessionSweep, SessionSweepError> {
    let unavailable = |sessions| SessionSweepError { sessions };
    let session_keys: Vec<&[u8]> = session_keys.iter().map(<[u8; 32]>::as_slice).collect();
    let transaction = client
        .transaction()
        .await
        .map_err(|_| unavailable(Vec::new()))?;
    // Inside the transaction `now()` is when it began. Recheck the over rule
    // against `statement_timestamp()` so a row touched between the read and
    // this removal is left alone.
    let rows = transaction
        .query_typed(
            "DELETE FROM sessions \
             WHERE session_key = ANY($1::bytea[]) \
               AND (deadline <= statement_timestamp() \
                 OR last_seen + $2::bigint * interval '1 microsecond' \
                    <= statement_timestamp()) \
             RETURNING session_key, key_version, nonce, sealed",
            &[
                (&session_keys, Type::BYTEA_ARRAY),
                (&idle_micros, Type::INT8),
            ],
        )
        .await
        .map_err(|_| unavailable(Vec::new()))?;
    let mut removed = SessionSweep {
        sessions: Vec::with_capacity(rows.len()),
        unreadable: 0,
    };
    for row in &rows {
        match opened_session(keys, row, 0) {
            Some(session) => removed.sessions.push(session),
            None => removed.unreadable += 1,
        }
    }
    match transaction.commit().await {
        Ok(()) => Ok(removed),
        Err(_) => Err(unavailable(removed.sessions)),
    }
}

/// Deletes up to `limit` sessions that are over on the database's clock, by
/// the rule `ended_among` answers with. Rows another transaction holds are
/// skipped, so two replicas sweeping at once each take a row at most once
/// between them. One `DELETE ... RETURNING` in an explicit transaction, read
/// and opened before the commit: a connection lost before the commit leaves
/// the rows for the next sweep.
///
/// The client waits for nothing past `deadline`. Each statement carries a
/// `statement_timeout` of the time left when the transaction set it, counted
/// by the database from that statement's own start, so a statement waiting
/// on a lock ends on the server too. A sweep that runs out of time is
/// unavailable, and its caller closes the connection.
pub(crate) async fn sweep_sessions(
    client: &mut Client,
    keys: &SealingKeys,
    idle_lifetime: Duration,
    limit: u32,
    deadline: Instant,
) -> Result<SessionSweep, SessionSweepError> {
    let unavailable = |sessions| SessionSweepError { sessions };
    let idle_micros = idle_micros(idle_lifetime).ok_or_else(|| unavailable(Vec::new()))?;
    let transaction = by(deadline, client.transaction())
        .await
        .ok_or_else(|| unavailable(Vec::new()))?;
    end_statements_by(&transaction, deadline)
        .await
        .ok_or_else(|| unavailable(Vec::new()))?;
    let rows = by(
        deadline,
        transaction.query(
            "DELETE FROM sessions WHERE session_key IN ( \
                 SELECT session_key FROM sessions \
                 WHERE deadline <= statement_timestamp() \
                    OR last_seen + $1::bigint * interval '1 microsecond' \
                       <= statement_timestamp() \
                 LIMIT $2 FOR UPDATE SKIP LOCKED) \
             RETURNING session_key, key_version, nonce, sealed",
            &[&idle_micros, &i64::from(limit)],
        ),
    )
    .await
    .ok_or_else(|| unavailable(Vec::new()))?;
    let mut swept = SessionSweep {
        sessions: Vec::with_capacity(rows.len()),
        unreadable: 0,
    };
    for row in &rows {
        match opened_session(keys, row, 0) {
            Some(session) => swept.sessions.push(session),
            None => swept.unreadable += 1,
        }
    }
    match by(deadline, transaction.commit()).await {
        Some(()) => {
            if swept.unreadable > 0 {
                emit_unreadable_session_sweep(swept.unreadable);
            }
            Ok(swept)
        }
        None => Err(unavailable(swept.sessions)),
    }
}

/// Extra database changes applied inside the same transaction when a
/// sealed-row rewrite writes the updated session.
#[derive(Clone, Copy, Default)]
pub(super) struct RewriteEffects {
    /// Reset `renew_failures = 0` and `renew_retry_at = NULL` in the same
    /// `UPDATE` statement.
    pub(super) clear_backoff: bool,
    /// Remember this `(bearer_digest, expires_at)` pair in `review_tokens`
    /// inside the same transaction after updating the session row.
    pub(super) review_bearer: Option<([u8; 32], OffsetDateTime)>,
}

/// What a caller's mutation decided for an opened live session payload.
pub(super) enum RewriteDecision<T> {
    /// The payload changed: reseal under the current key with a fresh nonce,
    /// update `person_digest` under the current key, write the row, apply any
    /// requested `RewriteEffects`, and commit.
    Write(T),
    /// Nothing changed: leave the row untouched, release the row lock, and
    /// return `T`.
    Keep(T),
}

/// What one locked sealed-row rewrite step answered.
pub(super) enum RewriteOutcome<T> {
    /// No row exists under that key.
    Missing,
    /// The row is past its deadline, the sealed deadline or its idle bound
    /// on the database's clock.
    /// The rewrite transaction rolled back without modifying the row; callers
    /// that end over sessions follow up with `remove_over_sessions`.
    Over,
    /// The live row's seal did not open or decode. Kept untouched per A2,
    /// with the unreadable read error already logged.
    Unreadable,
    /// The live row opened and the caller's mutation produced `T`.
    Applied(T),
}

/// Locks the session row `key` (`SELECT ... FOR UPDATE`), opens its seal,
/// answers over when the row's `deadline` or the sealed one has passed,
/// passes the payload and the statement's `statement_timestamp()` to `mutate`,
/// and when it asks to write, drops the expired earlier review bearers and
/// any past the bound, reseals under the current key with a fresh
/// nonce, updates `person_digest` under the current key, writes the row
/// without changing `last_seen` (clearing renewal backoff columns and
/// remembering a review bearer inside the same transaction when requested by
/// `effects`), and commits. Never holds a lock across an outside wait.
pub(super) async fn rewrite_session<T>(
    client: &mut Client,
    keys: &SealingKeys,
    key: &[u8; 32],
    idle_lifetime: Duration,
    effects: RewriteEffects,
    mutate: impl FnOnce(&mut SessionPayload, OffsetDateTime) -> RewriteDecision<T>,
) -> Result<RewriteOutcome<T>, SessionsUnavailable> {
    let idle_micros = idle_micros(idle_lifetime).ok_or(SessionsUnavailable)?;
    let transaction = client
        .transaction()
        .await
        .map_err(|_| SessionsUnavailable)?;
    let row = transaction
        .query_typed_opt(
            "SELECT deadline <= statement_timestamp() \
                    OR last_seen + $2::bigint * interval '1 microsecond' \
                       <= statement_timestamp(), \
                    key_version, \
                    nonce, \
                    sealed, \
                    statement_timestamp() \
             FROM sessions \
             WHERE session_key = $1 \
             FOR UPDATE",
            &[(&key.as_slice(), Type::BYTEA), (&idle_micros, Type::INT8)],
        )
        .await
        .map_err(|_| SessionsUnavailable)?;
    let Some(row) = row else {
        transaction
            .rollback()
            .await
            .map_err(|_| SessionsUnavailable)?;
        return Ok(RewriteOutcome::Missing);
    };
    if row.try_get::<_, bool>(0).map_err(|_| SessionsUnavailable)? {
        transaction
            .rollback()
            .await
            .map_err(|_| SessionsUnavailable)?;
        return Ok(RewriteOutcome::Over);
    }
    let Some(mut payload) = opened_payload(keys, key, &row, 1) else {
        transaction
            .rollback()
            .await
            .map_err(|_| SessionsUnavailable)?;
        emit_unreadable_session_read();
        return Ok(RewriteOutcome::Unreadable);
    };
    let statement_time = row
        .try_get::<_, SystemTime>(4)
        .ok()
        .and_then(|at| absolute_time(at).ok())
        .ok_or(SessionsUnavailable)?;
    if payload.deadline <= statement_time {
        transaction
            .rollback()
            .await
            .map_err(|_| SessionsUnavailable)?;
        return Ok(RewriteOutcome::Over);
    }
    let output = match mutate(&mut payload, statement_time) {
        RewriteDecision::Keep(output) => {
            transaction
                .rollback()
                .await
                .map_err(|_| SessionsUnavailable)?;
            return Ok(RewriteOutcome::Applied(output));
        }
        RewriteDecision::Write(output) => output,
    };
    payload.prune_earlier_review_bearers(statement_time);
    let digests = keys
        .person_digests(&payload.issuer, &payload.subject)
        .map_err(|_| SessionsUnavailable)?;
    let plaintext = payload.encode().map_err(|_| SessionsUnavailable)?;
    let sealed = seal(keys, Table::Sessions, key, &plaintext).map_err(|_| SessionsUnavailable)?;
    let update_query = if effects.clear_backoff {
        "UPDATE sessions \
         SET person_digest = $2, \
             key_version = $3, \
             nonce = $4, \
             sealed = $5, \
             renew_failures = 0, \
             renew_retry_at = NULL \
         WHERE session_key = $1"
    } else {
        "UPDATE sessions \
         SET person_digest = $2, \
             key_version = $3, \
             nonce = $4, \
             sealed = $5 \
         WHERE session_key = $1"
    };
    let updated = transaction
        .execute(
            update_query,
            &[
                &key.as_slice(),
                &digests.current.as_slice(),
                &i64::from(sealed.key_version),
                &sealed.nonce,
                &sealed.sealed,
            ],
        )
        .await
        .map_err(|_| SessionsUnavailable)?;
    if updated != 1 {
        return Err(SessionsUnavailable);
    }
    if let Some((bearer_digest, expires_at)) = effects.review_bearer {
        review::remember_review_bearer(&transaction, &bearer_digest, key, expires_at)
            .await
            .map_err(|_| SessionsUnavailable)?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| SessionsUnavailable)?;
    Ok(RewriteOutcome::Applied(output))
}

pub(super) fn emit_unreadable_session_read() {
    tracing::error!(
        "a stored session could not be opened with a configured sealing key and is treated as absent"
    );
}

fn emit_unreadable_session_sweep(count: usize) {
    tracing::error!(
        count,
        "sessions that were over could not be opened and were removed without revoking their tokens"
    );
}

/// The payload sealed in `row` for `key`, whose key version, nonce and sealed
/// bytes sit at `first` to `first + 2`, or `None` if it does not open or
/// decode. Which check failed is not told.
fn opened_payload(
    keys: &SealingKeys,
    key: &[u8; 32],
    row: &Row,
    first: usize,
) -> Option<SessionPayload> {
    let plaintext = opened_row(keys, Table::Sessions, key, row, first)?;
    SessionPayload::decode(&plaintext).ok()
}

/// The session in a taken `row` whose column `first` is the session key and
/// whose next three are the key version, nonce and sealed bytes, or `None` if
/// it does not open or decode. Which check failed is not told.
pub(super) fn opened_session(keys: &SealingKeys, row: &Row, first: usize) -> Option<SweptSession> {
    let key = row
        .try_get::<_, &[u8]>(first)
        .ok()
        .and_then(|key| <[u8; 32]>::try_from(key).ok())?;
    let payload = opened_payload(keys, &key, row, first + 1)?;
    Some(SweptSession { key, payload })
}

/// Builds a `ReadSession` from an already-opened key and payload, reading
/// `renew_retry_at` from column `retry_column` and the statement's
/// `statement_timestamp()` from `retry_column + 1`. Returns `None` if either
/// column cannot be read or falls outside the representable time range.
pub(super) fn read_session_from_row(
    key: [u8; 32],
    payload: SessionPayload,
    row: &Row,
    arrived: std::time::Instant,
    retry_column: usize,
) -> Option<ReadSession> {
    let read = row
        .try_get::<_, SystemTime>(retry_column + 1)
        .ok()
        .and_then(|now| ReadTime::new(arrived, now).ok())?;
    let renew_retry_at = match row.try_get::<_, Option<SystemTime>>(retry_column) {
        Ok(None) => None,
        Ok(Some(at)) => Some(absolute_time(at).ok()?),
        Err(_) => return None,
    };
    Some(ReadSession {
        key,
        payload,
        read,
        renew_retry_at,
    })
}

/// `idle_lifetime` plus the touch allowance in microseconds, or `None` if it
/// does not fit.
pub(super) fn idle_micros(idle_lifetime: Duration) -> Option<i64> {
    idle_lifetime
        .checked_add(TOUCH_ALLOWANCE)
        .and_then(|idle| i64::try_from(idle.as_micros()).ok())
}

#[cfg(all(test, feature = "postgres-test"))]
pub(super) mod tests {
    use std::collections::BTreeMap;
    use std::future::Future;

    use tokio_postgres::{Client, Transaction};
    use zeroize::Zeroizing;

    use super::*;
    use crate::store_payload::EarlierBearer;
    use crate::store_payload::{ActingForPayload, GrantPayload};
    use crate::store_postgres::review::{self, ReviewFound};
    use crate::store_postgres::tests::{
        assert_unreadable_read_log, assert_unreadable_sweep_log, capture_store_logs, connect,
        fresh_key, guarded, keys, ok, refuse_commits, rotating_keys, v2_only_keys, Named, Scratch,
        V1_KEY_VERSION, V2_KEY_VERSION,
    };
    use crate::store_seal::{open, seal, Sealed, SealingKey};

    pub(in crate::store_postgres) use super::admission::tests::REVIEW_AUDIENCE;

    /// The idle lifetime the tests ask with.
    pub(in crate::store_postgres) const IDLE: Duration = Duration::from_secs(30 * 60);

    /// A scratch schema migrated with the baseline store schema.
    pub(super) async fn sessions_schema() -> Scratch {
        Scratch::migrated("session_rows").await
    }

    /// Sealing key sets for v1 (`0x11`) -> v2 (`0x22`) rotation tests:
    /// `(v1_only, rotated, v2_only)`.
    pub(super) fn v1_v2_rotation_keys() -> (SealingKeys, SealingKeys, SealingKeys) {
        let key_v1 = || SealingKey::new(1, Zeroizing::new([0x11; 32]));
        let key_v2 = || SealingKey::new(2, Zeroizing::new([0x22; 32]));
        (
            ok(SealingKeys::new(key_v1(), None), "v1 key"),
            ok(SealingKeys::new(key_v2(), Some(key_v1())), "v2 + v1 keys"),
            ok(SealingKeys::new(key_v2(), None), "v2 key"),
        )
    }

    pub(super) fn secret(value: &str) -> Zeroizing<String> {
        Zeroizing::new(value.to_owned())
    }

    /// A session whose every value names `tag`.
    pub(super) fn payload(tag: &str) -> SessionPayload {
        let at = time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_765_000_000);
        SessionPayload {
            kind: "officer".to_owned(),
            issuer: format!("https://synthetic-issuer-{tag}.example"),
            subject: format!("synthetic-subject-{tag}"),
            external: false,
            claims: serde_json::Map::new(),
            grants: vec![GrantPayload {
                audience: "zulu-registry".to_owned(),
                access_token: secret(&format!("synthetic-access-{tag}")),
                expires_at: at + time::Duration::hours(1),
                issued_at: at,
                refresh_token: Some(secret(&format!("synthetic-refresh-{tag}"))),
            }],
            acting_for: Some(ActingForPayload {
                register: format!("synthetic-register-{tag}"),
                party: format!("synthetic-party-{tag}"),
            }),
            // Far past any test, so the row's `deadline` decides.
            deadline: at + time::Duration::days(365 * 100),
            earlier_review_bearers: Vec::new(),
        }
    }

    /// The refresh token of a session's first grant.
    pub(in crate::store_postgres) fn refresh_token(payload: &SessionPayload) -> Option<&str> {
        payload
            .grants
            .first()
            .and_then(|grant| grant.refresh_token.as_deref())
            .map(String::as_str)
    }

    /// A stored row: its row version, which changes with every write, its
    /// deadline and last touch in seconds since the epoch, its renewal
    /// failures, and its next renewal try in seconds since the epoch.
    #[derive(Debug, PartialEq)]
    pub(in crate::store_postgres) struct Row {
        pub(super) version: String,
        pub(super) deadline: f64,
        pub(super) last_seen: f64,
        pub(super) renew_failures: i32,
        pub(super) renew_retry_at: Option<f64>,
    }

    /// Adds a session whose deadline and last touch are the given offsets,
    /// in seconds, from the database's `now()` of the insert.
    async fn add_session(client: &Client, key: &[u8; 32], deadline: i64, last_seen: i64) {
        add_sealed_session(client, key, "row", deadline, last_seen).await;
    }

    /// Adds a session as `add_session` does, sealing the payload `tag` names
    /// for its row.
    pub(in crate::store_postgres) async fn add_sealed_session(
        client: &Client,
        key: &[u8; 32],
        tag: &str,
        deadline: i64,
        last_seen: i64,
    ) {
        add_sealed_session_with_keys(client, &keys(), key, tag, deadline, last_seen).await;
    }

    /// Adds a session as `add_sealed_session` does, sealing under `sealing_keys`.
    pub(in crate::store_postgres) async fn add_sealed_session_with_keys(
        client: &Client,
        sealing_keys: &SealingKeys,
        key: &[u8; 32],
        tag: &str,
        deadline: i64,
        last_seen: i64,
    ) {
        store_payload(
            client,
            sealing_keys,
            key,
            &payload(tag),
            deadline,
            last_seen,
        )
        .await;
    }

    /// Seals `payload` under `keys` for `key` and stores it with `deadline`
    /// and `last_seen` offsets, in seconds, from the database's `now()`.
    pub(super) async fn store_payload(
        client: &Client,
        keys: &SealingKeys,
        key: &[u8; 32],
        payload: &SessionPayload,
        deadline: i64,
        last_seen: i64,
    ) {
        let digests = ok(
            keys.person_digests(&payload.issuer, &payload.subject),
            "compute the person digest",
        );
        let plaintext = ok(payload.encode(), "the payload encodes");
        let sealed = ok(
            seal(keys, Table::Sessions, key, &plaintext),
            "the payload seals",
        );
        store_sealed(client, key, &digests.current, &sealed, deadline, last_seen).await;
    }

    /// Stores `sealed` as the sealed part of a session row `key`, whatever it
    /// was sealed for.
    pub(super) async fn store_sealed(
        client: &Client,
        key: &[u8; 32],
        person_digest: &[u8; 32],
        sealed: &Sealed,
        deadline: i64,
        last_seen: i64,
    ) {
        let added = ok(
            guarded(
                client.execute(
                    "INSERT INTO sessions \
                         (session_key, person_digest, deadline, last_seen, \
                          key_version, nonce, sealed) \
                     VALUES ($1, $2, now() + $3::bigint * interval '1 second', \
                             now() + $4::bigint * interval '1 second', $5, $6, $7)",
                    &[
                        &key.as_slice(),
                        &person_digest.as_slice(),
                        &deadline,
                        &last_seen,
                        &i64::from(sealed.key_version),
                        &sealed.nonce,
                        &sealed.sealed,
                    ],
                ),
                "add a session in time",
            )
            .await,
            "add a session",
        );
        assert_eq!(added, 1);
    }

    /// Opens the seal of the session row `key`, under whichever test key
    /// version sealed it, lets `change` edit the payload, and seals it again
    /// under that same version, leaving every other column as it was.
    pub(in crate::store_postgres) async fn reseal(
        client: &Client,
        key: &[u8; 32],
        change: impl FnOnce(&mut SessionPayload),
    ) {
        let row = ok(
            guarded(
                client.query_one(
                    "SELECT key_version, nonce, sealed FROM sessions WHERE session_key = $1",
                    &[&key.as_slice()],
                ),
                "read the seal in time",
            )
            .await,
            "read the seal",
        );
        let stored = Sealed {
            key_version: ok(u32::try_from(row.get::<_, i64>(0)), "a key version"),
            nonce: row.get(1),
            sealed: row.get(2),
        };
        let plaintext = ok(
            open(&rotating_keys(), Table::Sessions, key, &stored),
            "the seal opens",
        );
        let mut payload = ok(SessionPayload::decode(&plaintext), "the payload decodes");
        change(&mut payload);
        let same_version = if stored.key_version == V1_KEY_VERSION {
            keys()
        } else {
            v2_only_keys()
        };
        let plaintext = ok(payload.encode(), "the payload encodes");
        let resealed = ok(
            seal(&same_version, Table::Sessions, key, &plaintext),
            "the payload seals",
        );
        let updated = ok(
            guarded(
                client.execute(
                    "UPDATE sessions SET nonce = $2, sealed = $3 WHERE session_key = $1",
                    &[&key.as_slice(), &resealed.nonce, &resealed.sealed],
                ),
                "write the seal in time",
            )
            .await,
            "write the seal",
        );
        assert_eq!(updated, 1);
    }

    /// Makes the session row `key` hold the review bearer whose digest is
    /// `bearer_digest` until `expires_at`, as an earlier review bearer.
    pub(in crate::store_postgres) async fn seal_review_bearer(
        client: &Client,
        key: &[u8; 32],
        bearer_digest: &[u8; 32],
        expires_at: OffsetDateTime,
    ) {
        reseal(client, key, |payload| {
            payload.earlier_review_bearers.push(EarlierBearer {
                digest: *bearer_digest,
                expires_at,
            });
        })
        .await;
    }

    /// Every stored row, by its key's name.
    pub(in crate::store_postgres) async fn rows(
        client: &Client,
        named: &Named,
    ) -> BTreeMap<&'static str, Row> {
        let rows = ok(
            guarded(
                client.query(
                    "SELECT session_key, xmin::text, extract(epoch FROM deadline)::float8, \
                            extract(epoch FROM last_seen)::float8, renew_failures, \
                            extract(epoch FROM renew_retry_at)::float8 \
                     FROM sessions",
                    &[],
                ),
                "read the rows in time",
            )
            .await,
            "read the rows",
        );
        rows.iter()
            .map(|row| {
                let key: Vec<u8> = row.get(0);
                let stored = Row {
                    version: row.get(1),
                    deadline: row.get(2),
                    last_seen: row.get(3),
                    renew_failures: row.get(4),
                    renew_retry_at: row.get(5),
                };
                (named.name(&key), stored)
            })
            .collect()
    }

    /// A connection to `schema` whose server side has been ended.
    pub(in crate::store_postgres) async fn lost_connection(schema: &Scratch) -> Client {
        let (lost, other) = (schema.connect().await, connect().await);
        let pid = backend_pid(&lost).await;
        let ended = ok(
            guarded(
                other.query_one("SELECT pg_terminate_backend($1, 5000)", &[&pid]),
                "end the connection in time",
            )
            .await,
            "end the connection",
        );
        assert!(ended.get::<_, bool>(0));
        lost
    }

    pub(super) async fn backend_pid(client: &Client) -> i32 {
        ok(
            guarded(
                client.query_one("SELECT pg_backend_pid()", &[]),
                "a pid in time",
            )
            .await,
            "a pid",
        )
        .get(0)
    }

    /// Waits without sleeping until `statement_timestamp()` in `transaction`
    /// is strictly past `now()`, so a following statement's clock differs from
    /// transaction start.
    async fn advance_past_transaction_start(transaction: &Transaction<'_>) {
        guarded(
            async {
                loop {
                    let later: bool = ok(
                        transaction
                            .query_one("SELECT statement_timestamp() > now()", &[])
                            .await,
                        "compare statement_timestamp() with now()",
                    )
                    .get(0);
                    if later {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            },
            "statement_timestamp() moves past now() in time",
        )
        .await;
    }

    /// Adds a test-only column and `BEFORE UPDATE` trigger on `sessions` in
    /// `schema` that records each `UPDATE`'s `statement_timestamp()` on the
    /// updated row.
    async fn record_update_times(client: &Client, schema: &Scratch) {
        ok(
            guarded(
                client.batch_execute(&format!(
                    "ALTER TABLE {name}.sessions ADD COLUMN updated_at timestamptz; \
                     CREATE FUNCTION {name}.record_update_time() RETURNS trigger \
                     LANGUAGE plpgsql AS $$ \
                     BEGIN NEW.updated_at := statement_timestamp(); RETURN NEW; END $$; \
                     CREATE TRIGGER record_update_time BEFORE UPDATE ON {name}.sessions \
                     FOR EACH ROW EXECUTE FUNCTION {name}.record_update_time()",
                    name = schema.name
                )),
                "install the test-only update timestamp trigger in time",
            )
            .await,
            "install the test-only update timestamp trigger",
        );
    }

    /// Notes an unreachable issuer for `key` in a transaction of its own on
    /// `client`, after the statement clock has moved past the transaction's
    /// `now()`, and answers the failure count and the wait from the `UPDATE`'s
    /// `statement_timestamp()` to the next try, in seconds. Expects
    /// `record_update_times` on the schema.
    async fn note_and_read(client: &mut Client, key: &[u8; 32]) -> (i32, f64) {
        let transaction = ok(
            guarded(client.transaction(), "begin in time").await,
            "begin",
        );
        advance_past_transaction_start(&transaction).await;
        ok(
            guarded(note_unavailable(&transaction, key), "note in time").await,
            "note the issuer unavailable",
        );
        let row = ok(
            guarded(
                transaction.query_one(
                    "SELECT renew_failures, \
                            extract(epoch FROM renew_retry_at - updated_at)::float8, \
                            updated_at > now() \
                     FROM sessions WHERE session_key = $1",
                    &[&key.as_slice()],
                ),
                "read the backoff in time",
            )
            .await,
            "read the backoff",
        );
        ok(
            guarded(transaction.commit(), "commit in time").await,
            "commit",
        );
        assert!(
            row.get::<_, bool>(2),
            "the update ran after the transaction started"
        );
        (row.get(0), row.get(1))
    }

    async fn ask(client: &Client, keys: &[[u8; 32]]) -> Result<Vec<[u8; 32]>, SessionsUnavailable> {
        guarded(ended_among(client, keys, IDLE), "ask in time").await
    }

    #[tokio::test]
    async fn no_keys_name_no_ended_session() {
        let schema = sessions_schema().await;
        let client = schema.connect().await;
        let named = Named::new(&["over"]);
        add_session(&client, &named.get("over"), -60, -7_200).await;

        assert_eq!(
            ask(&client, &[]).await.map(|ended| named.names(&ended)),
            Ok(Vec::new())
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn only_requested_sessions_missing_past_their_deadline_or_idle_too_long_are_named() {
        let schema = sessions_schema().await;
        let client = schema.connect().await;
        let named = Named::new(&["live", "missing", "past deadline", "idle", "unrelated"]);
        let idle = i64::try_from(IDLE.as_secs()).unwrap_or(i64::MAX);
        add_session(&client, &named.get("live"), 3_600, -60).await;
        add_session(&client, &named.get("past deadline"), -60, 0).await;
        add_session(&client, &named.get("idle"), 3_600, -idle - 600).await;
        add_session(&client, &named.get("unrelated"), -60, -idle - 600).await;
        let before = rows(&client, &named).await;

        let requested = [
            named.get("live"),
            named.get("missing"),
            named.get("past deadline"),
            named.get("idle"),
        ];
        let ended = ok(ask(&client, &requested).await, "ask which sessions ended");
        assert_eq!(named.names(&ended), ["idle", "missing", "past deadline"]);
        // Nothing is touched or removed, the unrelated row included.
        assert_eq!(rows(&client, &named).await, before);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_session_idle_past_its_lifetime_but_within_the_touch_allowance_is_live() {
        let schema = sessions_schema().await;
        let client = schema.connect().await;
        let named = Named::new(&["within", "beyond"]);
        let idle = i64::try_from(IDLE.as_secs()).unwrap_or(i64::MAX);
        // Thirty seconds either side of the 60 second allowance, so the time
        // between the insert and the question never decides the answer.
        add_session(&client, &named.get("within"), 3_600, -idle - 30).await;
        add_session(&client, &named.get("beyond"), 3_600, -idle - 90).await;

        let ended = ok(
            ask(&client, &[named.get("within"), named.get("beyond")]).await,
            "ask which sessions ended",
        );
        assert_eq!(named.names(&ended), ["beyond"]);
        schema.drop().await;
    }

    #[tokio::test]
    async fn ended_among_compares_against_statement_time_not_transaction_start() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["live", "past deadline", "idle"]);
        for name in ["live", "past deadline", "idle"] {
            add_session(&client, &named.get(name), 3_600, 0).await;
        }
        let idle_allowance_micros = ok(idle_micros(IDLE).ok_or(()), "idle micros fit");

        let transaction = ok(
            guarded(client.transaction(), "begin in time").await,
            "begin",
        );
        advance_past_transaction_start(&transaction).await;

        // Place both expiry boundaries strictly after `now()`, then let the
        // statement clock pass them. Under `now()` both sessions still look
        // live; under `statement_timestamp()` both have ended.
        let deadline_after_start: bool = ok(
            guarded(
                transaction.query_one(
                    "UPDATE sessions \
                     SET deadline = statement_timestamp(), \
                         last_seen = statement_timestamp() \
                     WHERE session_key = $1 \
                     RETURNING deadline > now()",
                    &[&named.get("past deadline").as_slice()],
                ),
                "pin deadline after transaction start in time",
            )
            .await,
            "pin deadline after transaction start",
        )
        .get(0);
        assert!(deadline_after_start, "deadline is after transaction start");

        let idle_after_start: bool = ok(
            guarded(
                transaction.query_one(
                    "UPDATE sessions \
                     SET last_seen = statement_timestamp() - $2::bigint * interval '1 microsecond' \
                     WHERE session_key = $1 \
                     RETURNING last_seen + $2::bigint * interval '1 microsecond' > now()",
                    &[&named.get("idle").as_slice(), &idle_allowance_micros],
                ),
                "pin idle expiry after transaction start in time",
            )
            .await,
            "pin idle expiry after transaction start",
        )
        .get(0);
        assert!(idle_after_start, "idle expiry is after transaction start");

        guarded(
            async {
                loop {
                    let both_passed: bool = ok(
                        transaction
                            .query_one(
                                "SELECT (SELECT deadline < statement_timestamp() \
                                         FROM sessions WHERE session_key = $1) \
                                    AND (SELECT last_seen + $3::bigint * interval '1 microsecond' \
                                                < statement_timestamp() \
                                         FROM sessions WHERE session_key = $2)",
                                &[
                                    &named.get("past deadline").as_slice(),
                                    &named.get("idle").as_slice(),
                                    &idle_allowance_micros,
                                ],
                            )
                            .await,
                        "compare both boundaries with statement_timestamp()",
                    )
                    .get(0);
                    if both_passed {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            },
            "statement_timestamp() passes both boundaries in time",
        )
        .await;

        let requested = [
            named.get("live"),
            named.get("past deadline"),
            named.get("idle"),
        ];
        let ended = ok(
            guarded(ended_among(&transaction, &requested, IDLE), "ask in time").await,
            "ask which sessions ended",
        );
        assert_eq!(named.names(&ended), ["idle", "past deadline"]);
        ok(
            guarded(transaction.commit(), "commit in time").await,
            "commit",
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_lost_connection_is_unavailable() {
        let schema = sessions_schema().await;
        let lost = lost_connection(&schema).await;

        let named = Named::new(&["requested"]);
        assert_eq!(
            ask(&lost, &[named.get("requested")])
                .await
                .map(|ended| named.names(&ended)),
            Err(SessionsUnavailable)
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn each_unreachable_issuer_doubles_the_wait_from_5_to_60_seconds_on_the_database_clock() {
        let schema = sessions_schema().await;
        // Two connections take turns, so the count lives in the row and not
        // in a connection.
        let mut clients = [schema.connect().await, schema.connect().await];
        record_update_times(&clients[0], &schema).await;
        let named = Named::new(&["renewing"]);
        add_session(&clients[0], &named.get("renewing"), 3_600, 0).await;

        let mut noted = Vec::new();
        for turn in 0..6 {
            noted.push(note_and_read(&mut clients[turn % 2], &named.get("renewing")).await);
        }
        assert_eq!(
            noted,
            [
                (1, 5.0),
                (2, 10.0),
                (3, 20.0),
                (4, 40.0),
                (5, 60.0),
                (6, 60.0)
            ]
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn an_unreachable_issuer_changes_only_the_backoff_of_the_named_session() {
        let schema = sessions_schema().await;
        let client = schema.connect().await;
        let named = Named::new(&["renewing", "other", "missing"]);
        add_session(&client, &named.get("renewing"), 3_600, -30).await;
        add_session(&client, &named.get("other"), 3_600, -30).await;
        // The other session has a backoff of its own, so a stray write to it
        // would show in its values as well as its row version.
        let set = ok(
            guarded(
                client.execute(
                    "UPDATE sessions SET renew_failures = 2, \
                                         renew_retry_at = now() + interval '10 seconds' \
                     WHERE session_key = $1",
                    &[&named.get("other").as_slice()],
                ),
                "set a backoff in time",
            )
            .await,
            "set a backoff",
        );
        assert_eq!(set, 1);
        let before = rows(&client, &named).await;

        for name in ["renewing", "missing"] {
            assert_eq!(
                guarded(note_unavailable(&client, &named.get(name)), "note in time").await,
                Ok(())
            );
        }

        let after = rows(&client, &named).await;
        assert_eq!(
            after.keys().collect::<Vec<_>>(),
            before.keys().collect::<Vec<_>>()
        );
        assert_eq!(after["other"], before["other"]);
        let (renewing, was) = (&after["renewing"], &before["renewing"]);
        assert_eq!(
            (
                renewing.deadline,
                renewing.last_seen,
                renewing.renew_failures
            ),
            (was.deadline, was.last_seen, 1)
        );
        assert!(renewing.renew_retry_at.is_some());
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_note_waiting_on_another_counts_on_from_its_write() {
        let schema = sessions_schema().await;
        let (mut holder, waiter, observer) = (
            schema.connect().await,
            schema.connect().await,
            connect().await,
        );
        let named = Named::new(&["renewing"]);
        let key = named.get("renewing");
        add_session(&holder, &key, 3_600, 0).await;
        let waiter_pid = backend_pid(&waiter).await;

        let transaction = ok(
            guarded(holder.transaction(), "begin in time").await,
            "begin",
        );
        ok(
            guarded(note_unavailable(&transaction, &key), "note in time").await,
            "note the issuer unavailable",
        );
        let second = tokio::spawn(async move { note_unavailable(&waiter, &key).await });
        guarded(
            async {
                loop {
                    let waiting = ok(
                        observer
                            .query_one(
                                "SELECT wait_event_type IS NOT DISTINCT FROM 'Lock' \
                                 FROM pg_stat_activity WHERE pid = $1",
                                &[&waiter_pid],
                            )
                            .await,
                        "observe the second note",
                    );
                    if waiting.get::<_, bool>(0) {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            },
            "the second note waits for the row in time",
        )
        .await;
        ok(
            guarded(transaction.commit(), "commit in time").await,
            "commit",
        );
        assert_eq!(
            ok(
                guarded(second, "the second note in time").await,
                "the second note ran"
            ),
            Ok(())
        );

        assert_eq!(rows(&holder, &named).await["renewing"].renew_failures, 2);
        schema.drop().await;
    }

    async fn remove_with_keys(
        client: &mut Client,
        sealing_keys: &SealingKeys,
        key: &[u8; 32],
    ) -> Result<SessionRemoval, SessionRemovalError> {
        guarded(remove_session(client, sealing_keys, key), "remove in time").await
    }

    async fn remove(
        client: &mut Client,
        key: &[u8; 32],
    ) -> Result<SessionRemoval, SessionRemovalError> {
        remove_with_keys(client, &keys(), key).await
    }

    /// Changes the stored row `key` with `assignment`, a `SET` list whose
    /// `$2`, if any, is `other`.
    pub(in crate::store_postgres) async fn change(
        client: &Client,
        key: &[u8; 32],
        assignment: &str,
        other: Option<&[u8; 32]>,
    ) {
        let query = format!("UPDATE sessions SET {assignment} WHERE session_key = $1");
        let changed = match other {
            None => client.execute(&query, &[&key.as_slice()]).await,
            Some(other) => {
                client
                    .execute(&query, &[&key.as_slice(), &other.as_slice()])
                    .await
            }
        };
        assert_eq!(ok(changed, "change the stored row"), 1);
    }

    #[tokio::test]
    async fn a_removed_session_hands_back_its_payload_and_leaves_other_rows() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["live", "expired", "other", "missing"]);
        add_sealed_session(&client, &named.get("live"), "live", 3_600, -30).await;
        add_sealed_session(&client, &named.get("expired"), "expired", -60, -30).await;
        add_sealed_session(&client, &named.get("other"), "other", 3_600, -30).await;
        let before = rows(&client, &named).await;

        // A sign-out removes a session whether or not it is over.
        for tag in ["live", "expired"] {
            match remove(&mut client, &named.get(tag)).await {
                Ok(SessionRemoval::Removed(removed)) => {
                    assert_eq!(removed.subject, format!("synthetic-subject-{tag}"));
                    assert_eq!(
                        removed.issuer,
                        format!("https://synthetic-issuer-{tag}.example")
                    );
                    assert_eq!(
                        refresh_token(&removed),
                        Some(format!("synthetic-refresh-{tag}").as_str())
                    );
                    let acting_for = ok(removed.acting_for.ok_or(()), "the party is kept");
                    assert_eq!(acting_for.party, format!("synthetic-party-{tag}"));
                }
                other => panic!("a stored session is removed, not {other:?}"),
            }
        }
        for name in ["live", "missing"] {
            assert!(matches!(
                remove(&mut client, &named.get(name)).await,
                Ok(SessionRemoval::Missing)
            ));
        }

        let after = rows(&client, &named).await;
        assert_eq!(after.keys().copied().collect::<Vec<_>>(), ["other"]);
        assert_eq!(after["other"], before["other"]);
        schema.drop().await;
    }

    #[tokio::test]
    async fn removing_a_session_cascades_its_review_bearers_and_keeps_other_sessions_bearers() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["shared", "own", "ended", "staying"]);
        add_sealed_session(&client, &named.get("ended"), "ended", 3_600, 0).await;
        add_sealed_session(&client, &named.get("staying"), "staying", 3_600, 0).await;

        let expires_at = review::tests::from_database_now(&client, 600).await;
        for (bearer, session) in [("shared", "ended"), ("own", "ended"), ("shared", "staying")] {
            seal_review_bearer(&client, &named.get(session), &named.get(bearer), expires_at).await;
            review::tests::remember(
                &mut client,
                &named.get(bearer),
                &named.get(session),
                expires_at,
            )
            .await;
        }

        match remove(&mut client, &named.get("ended")).await {
            Ok(SessionRemoval::Removed(removed)) => {
                assert_eq!(removed.subject, "synthetic-subject-ended");
                assert_eq!(refresh_token(&removed), Some("synthetic-refresh-ended"));
            }
            other => panic!("a stored session is removed, not {other:?}"),
        }

        // Removing the session cascades only its own `review_tokens` rows via
        // the foreign key, leaving the other session's shared bearer readable.
        assert_eq!(
            review::tests::pairs(&client, &named).await,
            [("shared", "staying")]
        );
        let own = ok(
            guarded(
                review::review_read(
                    &mut client,
                    &keys(),
                    &named.get("own"),
                    Some(REVIEW_AUDIENCE),
                    IDLE,
                ),
                "read cascaded bearer in time",
            )
            .await,
            "read cascaded bearer",
        );
        assert!(matches!(own.found, ReviewFound::Missing));
        assert!(own.ended.is_empty());
        assert_eq!(own.unreadable, 0);

        let shared = ok(
            guarded(
                review::review_read(
                    &mut client,
                    &keys(),
                    &named.get("shared"),
                    Some(REVIEW_AUDIENCE),
                    IDLE,
                ),
                "read shared bearer in time",
            )
            .await,
            "read shared bearer",
        );
        match shared.found {
            ReviewFound::One(session) => assert_session_matches(&named, &session, "staying"),
            other => panic!("only the staying session holds the shared bearer, not {other:?}"),
        }
        assert!(shared.ended.is_empty());
        assert_eq!(shared.unreadable, 0);
        assert_eq!(
            rows(&client, &named)
                .await
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            ["staying"]
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_session_is_removed_once_by_two_connections() {
        let schema = sessions_schema().await;
        let mut holder = schema.connect().await;
        let (mut first, mut second) = (schema.connect().await, schema.connect().await);
        let named = Named::new(&["once"]);
        let key = named.get("once");
        add_sealed_session(&holder, &key, "once", 3_600, 0).await;

        // A third connection holds the row, so both removals reach its lock
        // before either can delete it.
        let holding = ok(
            guarded(holder.transaction(), "begin in time").await,
            "open the holding transaction",
        );
        ok(
            guarded(
                holding.execute(
                    "SELECT 1 FROM sessions WHERE session_key = $1 FOR UPDATE",
                    &[&key.as_slice()],
                ),
                "hold the row in time",
            )
            .await,
            "hold the row",
        );
        let removers = [backend_pid(&first).await, backend_pid(&second).await];
        let watcher = schema.connect().await;
        let removals = async { tokio::join!(remove(&mut first, &key), remove(&mut second, &key)) };
        let release = async {
            guarded(
                async {
                    loop {
                        let waiting: i64 = ok(
                            watcher
                                .query_one(
                                    "SELECT count(*) FROM pg_stat_activity \
                                     WHERE pid = ANY($1) AND wait_event_type = 'Lock'",
                                    &[&removers.as_slice()],
                                )
                                .await,
                            "count the waiting removals",
                        )
                        .get(0);
                        if waiting == 2 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                },
                "both removals wait for the row in time",
            )
            .await;
            ok(holding.commit().await, "release the row");
        };
        let ((first, second), ()) = tokio::join!(removals, release);

        let results = [first, second];
        let removed: Vec<_> = results
            .iter()
            .filter_map(|removal| match removal {
                Ok(SessionRemoval::Removed(removed)) => refresh_token(removed),
                _ => None,
            })
            .collect();
        assert_eq!(
            removed,
            ["synthetic-refresh-once"],
            "one removal finds the row"
        );
        let missing = results
            .iter()
            .filter(|removal| matches!(removal, Ok(SessionRemoval::Missing)))
            .count();
        assert_eq!(missing, 1);
        assert!(rows(&watcher, &named).await.is_empty());
        schema.drop().await;
    }

    #[tokio::test]
    async fn an_unreadable_session_is_removed_without_its_contents() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&[
            "tampered",
            "unknown version",
            "moved",
            "other table",
            "undecodable",
            "other",
        ]);
        for name in ["tampered", "unknown version", "moved", "other"] {
            add_sealed_session(&client, &named.get(name), name, 3_600, 0).await;
        }
        change(
            &client,
            &named.get("tampered"),
            "sealed = set_byte(sealed, 0, get_byte(sealed, 0) # 1)",
            None,
        )
        .await;
        change(
            &client,
            &named.get("unknown version"),
            "key_version = 8",
            None,
        )
        .await;
        // Sealed for another row of the same table.
        change(
            &client,
            &named.get("moved"),
            "(nonce, sealed) = (SELECT nonce, sealed FROM sessions WHERE session_key = $2)",
            Some(&named.get("other")),
        )
        .await;
        // Sealed for the same key in another table.
        let keys = keys();
        let other_payload = payload("other table");
        let other_digests = ok(
            keys.person_digests(&other_payload.issuer, &other_payload.subject),
            "compute the person digest",
        );
        let plaintext = ok(other_payload.encode(), "the payload encodes");
        let other_table = ok(
            seal(
                &keys,
                Table::PendingSignIns,
                &named.get("other table"),
                &plaintext,
            ),
            "seal for another table",
        );
        store_sealed(
            &client,
            &named.get("other table"),
            &other_digests.current,
            &other_table,
            3_600,
            0,
        )
        .await;
        // Opens under the right key and row, but is not a session payload.
        let garbage = ok(
            seal(
                &keys,
                Table::Sessions,
                &named.get("undecodable"),
                b"not a payload",
            ),
            "seal bytes that do not decode",
        );
        store_sealed(
            &client,
            &named.get("undecodable"),
            &fresh_key(),
            &garbage,
            3_600,
            0,
        )
        .await;
        let before = rows(&client, &named).await;

        for name in [
            "tampered",
            "unknown version",
            "moved",
            "other table",
            "undecodable",
        ] {
            let removed = remove(&mut client, &named.get(name)).await;
            assert!(
                matches!(removed, Ok(SessionRemoval::Unreadable)),
                "the {name} row is removed as unreadable, not {removed:?}"
            );
        }
        // Only the untouched row is left, and it still opens.
        let after = rows(&client, &named).await;
        assert_eq!(after.keys().copied().collect::<Vec<_>>(), ["other"]);
        assert_eq!(after["other"], before["other"]);
        match remove(&mut client, &named.get("other")).await {
            Ok(SessionRemoval::Removed(removed)) => {
                assert_eq!(refresh_token(&removed), Some("synthetic-refresh-other"));
            }
            other => panic!("the untouched row opens, not {other:?}"),
        }
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_session_with_malformed_key_version_or_short_nonce_is_removed_without_its_contents() {
        let schema = sessions_schema().await;
        // Baseline checks refuse negative key versions and short nonces;
        // relax only those two checks in this disposable schema to keep
        // defense-in-depth decoding coverage for rows that violate them.
        schema
            .relax_checks(
                "sessions",
                &["sessions_key_version_check", "sessions_nonce_check"],
            )
            .await;
        let mut client = schema.connect().await;
        let named = Named::new(&["version out of range", "short nonce", "other"]);
        for name in ["version out of range", "short nonce", "other"] {
            add_sealed_session(&client, &named.get(name), name, 3_600, 0).await;
        }
        change(
            &client,
            &named.get("version out of range"),
            "key_version = -1",
            None,
        )
        .await;
        change(
            &client,
            &named.get("short nonce"),
            "nonce = substring(nonce from 2)",
            None,
        )
        .await;
        let before = rows(&client, &named).await;

        for name in ["version out of range", "short nonce"] {
            let removed = remove(&mut client, &named.get(name)).await;
            assert!(
                matches!(removed, Ok(SessionRemoval::Unreadable)),
                "the {name} row is removed as unreadable, not {removed:?}"
            );
        }
        // Only the untouched row is left, and it still opens.
        let after = rows(&client, &named).await;
        assert_eq!(after.keys().copied().collect::<Vec<_>>(), ["other"]);
        assert_eq!(after["other"], before["other"]);
        match remove(&mut client, &named.get("other")).await {
            Ok(SessionRemoval::Removed(removed)) => {
                assert_eq!(refresh_token(&removed), Some("synthetic-refresh-other"));
            }
            other => panic!("the untouched row opens, not {other:?}"),
        }
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_removal_on_a_lost_connection_is_unavailable_and_leaves_the_row() {
        let schema = sessions_schema().await;
        let other = schema.connect().await;
        let named = Named::new(&["kept"]);
        add_sealed_session(&other, &named.get("kept"), "kept", 3_600, 0).await;
        let before = rows(&other, &named).await;
        let mut lost = lost_connection(&schema).await;

        match remove(&mut lost, &named.get("kept")).await {
            Err(SessionRemovalError { payload: None }) => {}
            other => panic!("a lost connection is unavailable with nothing read, not {other:?}"),
        }
        assert_eq!(rows(&other, &named).await, before);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_refused_commit_is_unavailable_keeps_the_payload_it_read_and_the_row() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        // A deferred trigger refuses every delete at commit, after the
        // removal has read and decoded the row.
        refuse_commits(&client, &schema, "sessions").await;
        let named = Named::new(&["live", "expired", "unreadable", "missing"]);
        add_sealed_session(&client, &named.get("live"), "live", 3_600, 0).await;
        add_sealed_session(&client, &named.get("expired"), "expired", -60, 0).await;
        add_sealed_session(&client, &named.get("unreadable"), "unreadable", 3_600, 0).await;
        change(&client, &named.get("unreadable"), "key_version = 8", None).await;
        let before = rows(&client, &named).await;

        for tag in ["live", "expired"] {
            match remove(&mut client, &named.get(tag)).await {
                Err(SessionRemovalError {
                    payload: Some(payload),
                }) => {
                    assert_eq!(
                        refresh_token(&payload),
                        Some(format!("synthetic-refresh-{tag}").as_str())
                    );
                }
                other => panic!("a refused commit keeps the payload it read, not {other:?}"),
            }
        }
        match remove(&mut client, &named.get("unreadable")).await {
            Err(SessionRemovalError { payload: None }) => {}
            other => panic!("a refused commit of an unreadable row keeps nothing, not {other:?}"),
        }
        // No row was deleted, so the commit of an absent key is not refused.
        assert!(matches!(
            remove(&mut client, &named.get("missing")).await,
            Ok(SessionRemoval::Missing)
        ));
        // The rows stay, unchanged, for the next attempt.
        assert_eq!(rows(&client, &named).await, before);
        schema.drop().await;
    }

    #[tokio::test]
    async fn noting_on_a_lost_connection_is_unavailable() {
        let schema = sessions_schema().await;
        let lost = lost_connection(&schema).await;
        let named = Named::new(&["renewing"]);

        assert_eq!(
            guarded(
                note_unavailable(&lost, &named.get("renewing")),
                "note in time"
            )
            .await,
            Err(SessionsUnavailable)
        );
        schema.drop().await;
    }

    async fn sweep_with_keys(
        client: &mut Client,
        sealing_keys: &SealingKeys,
        limit: u32,
    ) -> Result<SessionSweep, SessionSweepError> {
        guarded(
            sweep_sessions(
                client,
                sealing_keys,
                IDLE,
                limit,
                Instant::now() + Duration::from_secs(10),
            ),
            "the sweep answers in time",
        )
        .await
    }

    async fn sweep(client: &mut Client, limit: u32) -> Result<SessionSweep, SessionSweepError> {
        sweep_with_keys(client, &keys(), limit).await
    }

    /// The names of the swept sessions' keys, sorted, after asserting each
    /// carries the subject and refresh token of the payload its name tagged.
    /// A failure names the session, never a value.
    pub(in crate::store_postgres) fn swept_names(
        named: &Named,
        swept: &[SweptSession],
    ) -> Vec<&'static str> {
        let mut names: Vec<_> = swept
            .iter()
            .map(|session| {
                let name = named.name(&session.key);
                assert!(
                    session.payload.subject == format!("synthetic-subject-{name}")
                        && refresh_token(&session.payload)
                            == Some(format!("synthetic-refresh-{name}").as_str()),
                    "the {name} session carries its own values"
                );
                name
            })
            .collect();
        names.sort_unstable();
        names
    }

    #[tokio::test]
    async fn a_sweep_takes_bounded_batches_of_sessions_over_by_either_rule_and_keeps_live_ones() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&[
            "live",
            "within allowance",
            "live unreadable",
            "past deadline",
            "idle",
            "beyond allowance",
            "both",
            "unreadable",
        ]);
        let idle = i64::try_from(IDLE.as_secs()).unwrap_or(i64::MAX);
        // Thirty seconds either side of the 60 second allowance, so the time
        // between the insert and the sweep never decides the answer.
        for (name, deadline, last_seen) in [
            ("live", 3_600, -60),
            ("within allowance", 3_600, -idle - 30),
            ("live unreadable", 3_600, 0),
            ("past deadline", -60, 0),
            ("idle", 3_600, -idle - 600),
            ("beyond allowance", 3_600, -idle - 90),
            ("both", -60, -idle - 600),
            ("unreadable", -60, 0),
        ] {
            add_sealed_session(&client, &named.get(name), name, deadline, last_seen).await;
        }
        for name in ["live unreadable", "unreadable"] {
            change(&client, &named.get(name), "key_version = 8", None).await;
        }
        let before = rows(&client, &named).await;

        // Five sessions are over: batches of three and two, then nothing.
        let (first, _, first_events) = capture_store_logs(sweep(&mut client, 3)).await;
        let first = ok(first, "the first sweep commits");
        assert_eq!(first.sessions.len() + first.unreadable, 3);
        if first.unreadable > 0 {
            assert_unreadable_sweep_log(&first_events, first.unreadable);
        } else {
            assert!(first_events.is_empty());
        }
        assert_eq!(rows(&client, &named).await.len(), 5);
        let (second, _, second_events) = capture_store_logs(sweep(&mut client, 3)).await;
        let second = ok(second, "the second sweep commits");
        assert_eq!(second.sessions.len() + second.unreadable, 2);
        if second.unreadable > 0 {
            assert_unreadable_sweep_log(&second_events, second.unreadable);
        } else {
            assert!(second_events.is_empty());
        }
        assert_eq!(first_events.len() + second_events.len(), 1);
        let (third, _, third_events) = capture_store_logs(sweep(&mut client, 3)).await;
        let third = ok(third, "the third sweep commits");
        assert!(third.sessions.is_empty());
        assert_eq!(third.unreadable, 0);
        assert!(third_events.is_empty());

        let mut swept = first.sessions;
        swept.extend(second.sessions);
        assert_eq!(
            swept_names(&named, &swept),
            ["beyond allowance", "both", "idle", "past deadline"]
        );
        assert_eq!(first.unreadable + second.unreadable, 1);

        // Live rows stay unchanged, readable or not.
        let after = rows(&client, &named).await;
        assert_eq!(
            after.keys().copied().collect::<Vec<_>>(),
            ["live", "live unreadable", "within allowance"]
        );
        for name in ["live", "live unreadable", "within allowance"] {
            assert_eq!(after[name], before[name], "the {name} row is unchanged");
        }
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_sweep_skips_a_locked_session_and_takes_it_after_release() {
        let schema = sessions_schema().await;
        let (mut client, mut holder) = (schema.connect().await, schema.connect().await);
        let named = Named::new(&["held", "free"]);
        for name in ["held", "free"] {
            add_sealed_session(&client, &named.get(name), name, -60, 0).await;
        }

        let holding = ok(
            guarded(holder.transaction(), "begin in time").await,
            "open the holding transaction",
        );
        ok(
            guarded(
                holding.execute(
                    "SELECT 1 FROM sessions WHERE session_key = $1 FOR UPDATE",
                    &[&named.get("held").as_slice()],
                ),
                "hold the row in time",
            )
            .await,
            "hold the row",
        );
        let (swept, _, events) = capture_store_logs(sweep(&mut client, 10)).await;
        let swept = ok(swept, "the sweep commits");
        assert_eq!(swept_names(&named, &swept.sessions), ["free"]);
        assert_eq!(swept.unreadable, 0);
        assert!(events.is_empty());
        assert_eq!(
            rows(&client, &named)
                .await
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            ["held"]
        );

        ok(
            guarded(holding.commit(), "release in time").await,
            "release the row",
        );
        let (swept, _, events) = capture_store_logs(sweep(&mut client, 10)).await;
        let swept = ok(swept, "the sweep commits");
        assert_eq!(swept_names(&named, &swept.sessions), ["held"]);
        assert!(events.is_empty());
        assert!(rows(&client, &named).await.is_empty());
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_refused_sweep_commit_is_unavailable_keeps_the_payloads_it_read_and_the_rows() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        refuse_commits(&client, &schema, "sessions").await;
        let named = Named::new(&["live", "one", "two", "unreadable"]);
        add_sealed_session(&client, &named.get("live"), "live", 3_600, 0).await;
        for name in ["one", "two", "unreadable"] {
            add_sealed_session(&client, &named.get(name), name, -60, 0).await;
        }
        change(&client, &named.get("unreadable"), "key_version = 8", None).await;
        let before = rows(&client, &named).await;

        let (swept, _, events) = capture_store_logs(sweep(&mut client, 10)).await;
        match swept {
            Err(SessionSweepError { sessions }) => {
                assert_eq!(swept_names(&named, &sessions), ["one", "two"]);
            }
            Ok(swept) => panic!(
                "a refused commit is unavailable, not a sweep of {} rows",
                swept.sessions.len() + swept.unreadable
            ),
        }
        assert!(events.is_empty());
        // The rows stay, unchanged, for the next sweep.
        assert_eq!(rows(&client, &named).await, before);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_sweep_logs_one_error_with_the_count_of_removed_unreadable_sessions() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&[
            "live unreadable",
            "readable over",
            "wrong key over",
            "tampered over",
        ]);
        add_sealed_session(
            &client,
            &named.get("live unreadable"),
            "live unreadable",
            3_600,
            0,
        )
        .await;
        for name in ["readable over", "wrong key over", "tampered over"] {
            add_sealed_session(&client, &named.get(name), name, -60, 0).await;
        }
        for name in ["live unreadable", "wrong key over"] {
            change(&client, &named.get(name), "key_version = 8", None).await;
        }
        change(
            &client,
            &named.get("tampered over"),
            "sealed = set_byte(sealed, 0, get_byte(sealed, 0) # 1)",
            None,
        )
        .await;
        let before = rows(&client, &named).await;

        let mut lost = lost_connection(&schema).await;
        let (failed, _, events) = capture_store_logs(sweep(&mut lost, 10)).await;
        match failed {
            Err(SessionSweepError { sessions }) => assert!(sessions.is_empty()),
            Ok(_) => panic!("a lost connection sweep is unavailable"),
        }
        assert!(events.is_empty());
        assert_eq!(rows(&client, &named).await, before);

        let (swept, _, events) = capture_store_logs(sweep(&mut client, 10)).await;
        let swept = ok(swept, "the sweep commits");
        assert_eq!(swept_names(&named, &swept.sessions), ["readable over"]);
        assert_eq!(swept.unreadable, 2);
        assert_unreadable_sweep_log(&events, 2);

        let (empty, _, events) = capture_store_logs(sweep(&mut client, 10)).await;
        let empty = ok(empty, "the follow-up sweep commits");
        assert!(empty.sessions.is_empty());
        assert_eq!(empty.unreadable, 0);
        assert!(events.is_empty());

        let after = rows(&client, &named).await;
        assert_eq!(
            after.keys().copied().collect::<Vec<_>>(),
            ["live unreadable"]
        );
        assert_eq!(after["live unreadable"], before["live unreadable"]);
        schema.drop().await;
    }

    async fn count(client: &Client) -> Result<usize, SessionsUnavailable> {
        guarded(session_count(client), "count in time").await
    }

    #[tokio::test]
    async fn an_empty_store_counts_no_sessions() {
        let schema = sessions_schema().await;
        let client = schema.connect().await;

        assert_eq!(count(&client).await, Ok(0));
        schema.drop().await;
    }

    #[tokio::test]
    async fn every_held_session_is_counted_over_or_unreadable_without_touching_a_row() {
        let schema = sessions_schema().await;
        let client = schema.connect().await;
        let named = Named::new(&[
            "live",
            "past deadline",
            "idle",
            "live unreadable",
            "unreadable",
        ]);
        let idle = i64::try_from(IDLE.as_secs()).unwrap_or(i64::MAX);
        for (name, deadline, last_seen) in [
            ("live", 3_600, -60),
            ("past deadline", -60, 0),
            ("idle", 3_600, -idle - 600),
            ("live unreadable", 3_600, 0),
            ("unreadable", -60, 0),
        ] {
            add_sealed_session(&client, &named.get(name), name, deadline, last_seen).await;
        }
        for name in ["live unreadable", "unreadable"] {
            change(&client, &named.get(name), "key_version = 8", None).await;
        }
        let before = rows(&client, &named).await;

        assert_eq!(count(&client).await, Ok(5));
        // Nothing is touched or removed, the rows that are over included.
        assert_eq!(rows(&client, &named).await, before);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_count_on_a_lost_connection_is_unavailable() {
        let schema = sessions_schema().await;
        let lost = lost_connection(&schema).await;

        assert_eq!(count(&lost).await, Err(SessionsUnavailable));
        schema.drop().await;
    }

    async fn read_with_keys(
        client: &mut Client,
        sealing_keys: &SealingKeys,
        key: &[u8; 32],
        touch: bool,
    ) -> Result<SessionRead, SessionSweepError> {
        guarded(
            read_session(client, sealing_keys, key, IDLE, touch),
            "the session read answers in time",
        )
        .await
    }

    pub(super) async fn read(
        client: &mut Client,
        key: &[u8; 32],
        touch: bool,
    ) -> Result<SessionRead, SessionSweepError> {
        read_with_keys(client, &keys(), key, touch).await
    }

    /// Asserts that `session` is the session `name` tagged, naming only the
    /// tag on failure.
    fn assert_session_matches(named: &Named, session: &ReadSession, name: &str) {
        assert_eq!(named.name(&session.key), name);
        assert!(
            session.payload.subject == format!("synthetic-subject-{name}")
                && refresh_token(&session.payload)
                    == Some(format!("synthetic-refresh-{name}").as_str()),
            "the {name} session carries its own values"
        );
    }

    /// Waits without sleeping until `pid` is blocked on a lock.
    pub(super) async fn wait_for_lock(observer: &Client, pid: i32) {
        guarded(
            async {
                loop {
                    let waiting = ok(
                        observer
                            .query_one(
                                "SELECT wait_event_type IS NOT DISTINCT FROM 'Lock' \
                                 FROM pg_stat_activity WHERE pid = $1",
                                &[&pid],
                            )
                            .await,
                        "observe the waiting statement",
                    );
                    if waiting.get::<_, bool>(0) {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            },
            "the statement waits for the lock in time",
        )
        .await;
    }

    /// Holds `key` under `FOR UPDATE` on `holder` until both `pids` wait on
    /// its row lock, then commits so `first` and `second` race on the same
    /// session row deterministically.
    pub(super) async fn race_on_row<F1, F2, R1, R2>(
        holder: &mut Client,
        observer: &Client,
        key: &[u8; 32],
        pids: [i32; 2],
        first: F1,
        second: F2,
    ) -> (R1, R2)
    where
        F1: Future<Output = R1>,
        F2: Future<Output = R2>,
    {
        let holding = ok(
            guarded(holder.transaction(), "begin in time").await,
            "open the holding transaction",
        );
        ok(
            guarded(
                holding.execute(
                    "SELECT 1 FROM sessions WHERE session_key = $1 FOR UPDATE",
                    &[&key.as_slice()],
                ),
                "hold the row in time",
            )
            .await,
            "hold the row",
        );
        let ops = async { tokio::join!(first, second) };
        let release = async {
            wait_for_lock(observer, pids[0]).await;
            wait_for_lock(observer, pids[1]).await;
            ok(
                guarded(holding.commit(), "release the row in time").await,
                "release the row",
            );
        };
        let (results, ()) = tokio::join!(ops, release);
        results
    }

    async fn prepared_statement_count(client: &Client) -> i64 {
        ok(
            guarded(
                client.query_typed_one("SELECT count(*) FROM pg_prepared_statements", &[]),
                "count prepared statements in time",
            )
            .await,
            "count prepared statements",
        )
        .get(0)
    }

    #[tokio::test]
    async fn unreadable_session_diagnostics_format_matches_the_ruling() {
        let ((), _, events) = capture_store_logs(async {
            emit_unreadable_session_read();
        })
        .await;
        assert_unreadable_read_log(&events);

        let ((), _, events) = capture_store_logs(async {
            emit_unreadable_session_sweep(3);
        })
        .await;
        assert_unreadable_sweep_log(&events, 3);
    }

    #[test]
    fn read_session_debug_redacts_key_and_payload_secrets() {
        let read_time = ok(
            ReadTime::new(std::time::Instant::now(), std::time::SystemTime::UNIX_EPOCH),
            "the epoch is in range",
        );
        let session = ReadSession {
            key: [0xab; 32],
            payload: payload("secret"),
            read: read_time,
            renew_retry_at: None,
        };
        let rendered = format!("{session:?}");
        assert!(rendered.contains("ReadSession"));
        assert!(rendered.contains("officer"));
        for forbidden in [
            "synthetic-subject-secret",
            "synthetic-access-secret",
            "synthetic-refresh-secret",
            "synthetic-party-secret",
            "synthetic-issuer-secret",
            "171",
        ] {
            assert!(
                !rendered.contains(forbidden),
                "ReadSession Debug must not contain {forbidden}"
            );
        }
    }

    #[tokio::test]
    async fn a_missing_session_is_absent_and_changes_nothing() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["missing", "live", "over"]);
        add_sealed_session(&client, &named.get("live"), "live", 3_600, -120).await;
        add_sealed_session(&client, &named.get("over"), "over", -60, 0).await;
        let before = rows(&client, &named).await;

        for touch in [false, true] {
            let (found, _, events) =
                capture_store_logs(read(&mut client, &named.get("missing"), touch)).await;
            let found = ok(found, "reading a missing session succeeds");
            assert!(found.session.is_none());
            assert!(found.ended.is_none());
            assert_eq!(found.unreadable, 0);
            assert!(events.is_empty());
        }
        assert_eq!(prepared_statement_count(&client).await, 0);
        assert_eq!(rows(&client, &named).await, before);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_read_without_touch_returns_the_session_its_retry_and_read_time_on_a_read_only_connection(
    ) {
        let schema = sessions_schema().await;
        let writer = schema.connect().await;
        let mut reader = schema.connect().await;
        let named = Named::new(&["one"]);
        // Last seen two minutes ago, so a touching read would move it.
        add_sealed_session(&writer, &named.get("one"), "one", 3_600, -120).await;
        change(
            &writer,
            &named.get("one"),
            "renew_retry_at = now() + interval '30 seconds'",
            None,
        )
        .await;
        let before = rows(&writer, &named).await;

        ok(
            guarded(
                reader.batch_execute("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY"),
                "make the connection read-only in time",
            )
            .await,
            "make the connection read-only",
        );
        assert!(
            guarded(
                reader.simple_query("DELETE FROM sessions WHERE false"),
                "refuse a delete on a read-only connection in time",
            )
            .await
            .is_err(),
            "a read-only connection refuses even a no-op delete"
        );

        let (found, _, events) =
            capture_store_logs(read(&mut reader, &named.get("one"), false)).await;
        let found = ok(
            found,
            "a non-touching read succeeds on a read-only connection",
        );
        assert!(events.is_empty());
        assert!(found.ended.is_none());
        assert_eq!(found.unreadable, 0);
        let session = ok(found.session.ok_or(()), "one live session is returned");
        assert_session_matches(&named, &session, "one");
        let retry_at = ok(session.renew_retry_at.ok_or(()), "the retry time is read");
        let wait = retry_at - session.read.now;
        assert!(
            wait > time::Duration::seconds(20) && wait <= time::Duration::seconds(30),
            "the retry is due {wait} after the read"
        );
        ok(
            session.read.instant(retry_at),
            "the retry time converts to a process instant",
        );
        let party = ok(session.payload.acting_for.as_ref().ok_or(()), "the party");
        assert!(party.party == "synthetic-party-one", "the party is read");

        assert_eq!(prepared_statement_count(&reader).await, 0);
        assert_eq!(rows(&writer, &named).await, before);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_touch_is_written_at_most_once_a_minute() {
        let schema = sessions_schema().await;
        let (mut client, mut holder, mut waiter, observer) = (
            schema.connect().await,
            schema.connect().await,
            schema.connect().await,
            connect().await,
        );
        let named = Named::new(&["active", "expired in flight"]);
        let key = named.get("active");
        // Thirty seconds old: live and not yet due for a touch.
        add_sealed_session(&client, &key, "active", 3_600, -30).await;
        let initial = rows(&client, &named).await;

        let found = ok(
            read(&mut client, &key, true).await,
            "a read before 60s succeeds",
        );
        let session = ok(found.session.ok_or(()), "the session is live");
        assert_session_matches(&named, &session, "active");
        assert!(found.ended.is_none());
        assert_eq!(found.unreadable, 0);
        assert_eq!(rows(&client, &named).await, initial);

        // At 60 seconds old, a touching read updates `last_seen` once.
        change(
            &client,
            &key,
            "last_seen = statement_timestamp() - interval '60 seconds'",
            None,
        )
        .await;
        let due = rows(&client, &named).await;

        let (found, _, events) = capture_store_logs(read(&mut client, &key, true)).await;
        let found = ok(found, "a read at 60s touches and succeeds");
        assert!(events.is_empty());
        let session = ok(found.session.ok_or(()), "the session is live");
        assert_session_matches(&named, &session, "active");
        assert!(found.ended.is_none());
        assert_eq!(found.unreadable, 0);
        let touched = rows(&client, &named).await;
        assert_ne!(touched["active"].version, due["active"].version);
        assert!(touched["active"].last_seen >= due["active"].last_seen + 59.0);
        assert_eq!(prepared_statement_count(&client).await, 0);

        // Reading again straight away writes nothing.
        let found = ok(
            read(&mut client, &key, true).await,
            "an immediate second read succeeds",
        );
        let session = ok(found.session.ok_or(()), "the session stays live");
        assert_session_matches(&named, &session, "active");
        assert_eq!(rows(&client, &named).await, touched);

        // Concurrent touch: another transaction already moved `last_seen` ahead
        // of this read's statement timestamp. When this read wakes up, it keeps
        // the concurrent predicates on the updated row and does not write or
        // regress `last_seen`.
        change(
            &client,
            &key,
            "last_seen = statement_timestamp() - interval '120 seconds'",
            None,
        )
        .await;
        let waiter_pid = backend_pid(&waiter).await;
        let holding = ok(
            guarded(holder.transaction(), "begin in time").await,
            "begin",
        );
        let held_row = ok(
            guarded(
                holding.query_one(
                    "UPDATE sessions \
                     SET last_seen = statement_timestamp() + interval '5 seconds' \
                     WHERE session_key = $1 \
                     RETURNING xmin::text, extract(epoch FROM last_seen)::float8",
                    &[&key.as_slice()],
                ),
                "advance last_seen under lock in time",
            )
            .await,
            "advance last_seen under lock",
        );
        let held_version: String = held_row.get(0);
        let held_last_seen: f64 = held_row.get(1);

        let waiting_read = tokio::spawn(async move { read(&mut waiter, &key, true).await });
        wait_for_lock(&observer, waiter_pid).await;
        ok(
            guarded(holding.commit(), "commit in time").await,
            "commit the concurrent touch",
        );
        let waited = ok(
            ok(
                guarded(waiting_read, "the waiting read answers in time").await,
                "the waiting read ran",
            ),
            "the waiting read succeeds",
        );
        let session = ok(
            waited.session.ok_or(()),
            "the waiting read sees the snapshot",
        );
        assert_session_matches(&named, &session, "active");
        assert!(waited.ended.is_none());
        assert_eq!(waited.unreadable, 0);
        let after_race = rows(&client, &named).await;
        assert_eq!(after_race["active"].version, held_version);
        assert_eq!(after_race["active"].last_seen, held_last_seen);

        // Concurrent expiry: another transaction moves `deadline` into the past
        // while a touching read waits on the row lock. The waiting read does
        // not touch the now-expired row.
        let expired_key = named.get("expired in flight");
        add_sealed_session(&client, &expired_key, "expired in flight", 3_600, -120).await;
        let mut second_waiter = schema.connect().await;
        let second_waiter_pid = backend_pid(&second_waiter).await;
        let holding = ok(
            guarded(holder.transaction(), "begin in time").await,
            "begin",
        );
        let held_expired = ok(
            guarded(
                holding.query_one(
                    "UPDATE sessions \
                     SET deadline = statement_timestamp() - interval '60 seconds' \
                     WHERE session_key = $1 \
                     RETURNING xmin::text, extract(epoch FROM last_seen)::float8",
                    &[&expired_key.as_slice()],
                ),
                "expire the session under lock in time",
            )
            .await,
            "expire the session under lock",
        );
        let expired_version: String = held_expired.get(0);
        let expired_last_seen: f64 = held_expired.get(1);

        let waiting_expired =
            tokio::spawn(async move { read(&mut second_waiter, &expired_key, true).await });
        wait_for_lock(&observer, second_waiter_pid).await;
        ok(
            guarded(holding.commit(), "commit in time").await,
            "commit the concurrent expiry",
        );
        let waited = ok(
            ok(
                guarded(waiting_expired, "the waiting read answers in time").await,
                "the waiting read ran",
            ),
            "the waiting read succeeds",
        );
        let session = ok(
            waited.session.ok_or(()),
            "the waiting read answers from its first snapshot",
        );
        assert_session_matches(&named, &session, "expired in flight");
        let after_expired_race = rows(&client, &named).await;
        assert_eq!(
            after_expired_race["expired in flight"].version,
            expired_version
        );
        assert_eq!(
            after_expired_race["expired in flight"].last_seen,
            expired_last_seen
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_session_in_use_never_ends_before_its_idle_lifetime() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["within allowance", "beyond allowance"]);
        let idle = i64::try_from(IDLE.as_secs()).unwrap_or(i64::MAX);
        // Thirty seconds either side of the 60 second touch allowance: a
        // session whose last use fell just under a minute after `last_seen` is
        // still within its idle lifetime at `idle + 30s` and is touched fresh.
        add_sealed_session(
            &client,
            &named.get("within allowance"),
            "within allowance",
            3_600,
            -idle - 30,
        )
        .await;
        add_sealed_session(
            &client,
            &named.get("beyond allowance"),
            "beyond allowance",
            3_600,
            -idle - 90,
        )
        .await;
        let before = rows(&client, &named).await;

        let alive = ok(
            read(&mut client, &named.get("within allowance"), true).await,
            "a session within the touch allowance stays live",
        );
        let session = ok(alive.session.ok_or(()), "the session is returned");
        assert_session_matches(&named, &session, "within allowance");
        assert!(alive.ended.is_none());
        assert_eq!(alive.unreadable, 0);

        let after_touch = rows(&client, &named).await;
        assert!(
            after_touch["within allowance"].last_seen
                > before["within allowance"].last_seen + IDLE.as_secs_f64(),
            "touching the live session moves last_seen forward"
        );

        let over = ok(
            read(&mut client, &named.get("beyond allowance"), true).await,
            "a session beyond the touch allowance ends",
        );
        assert!(over.session.is_none());
        assert_eq!(over.unreadable, 0);
        let ended = ok(over.ended.ok_or(()), "the ended session is handed back");
        assert_eq!(swept_names(&named, &[ended]), ["beyond allowance"]);
        assert_eq!(
            rows(&client, &named)
                .await
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            ["within allowance"]
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_live_unreadable_session_is_absent_and_kept() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["wrong key", "tampered"]);
        add_sealed_session(&client, &named.get("wrong key"), "wrong key", 3_600, -120).await;
        add_sealed_session(&client, &named.get("tampered"), "tampered", 3_600, -120).await;
        change(&client, &named.get("wrong key"), "key_version = 8", None).await;
        change(
            &client,
            &named.get("tampered"),
            "sealed = set_byte(sealed, 0, get_byte(sealed, 0) # 1)",
            None,
        )
        .await;
        let before = rows(&client, &named).await;

        // Without touch: absent, counted as unreadable, logged once, and row untouched.
        for name in ["wrong key", "tampered"] {
            let (found, _, events) =
                capture_store_logs(read(&mut client, &named.get(name), false)).await;
            let found = ok(found, "reading an unreadable live session succeeds");
            assert!(found.session.is_none());
            assert!(found.ended.is_none());
            assert_eq!(found.unreadable, 1);
            assert_unreadable_read_log(&events);
        }
        assert_eq!(rows(&client, &named).await, before);

        // With touch: still absent, counted, logged once, and kept so restoring
        // the key recovers the session.
        let (found, _, events) =
            capture_store_logs(read(&mut client, &named.get("wrong key"), true)).await;
        let found = ok(
            found,
            "reading an unreadable live session with touch succeeds",
        );
        assert!(found.session.is_none());
        assert!(found.ended.is_none());
        assert_eq!(found.unreadable, 1);
        assert_unreadable_read_log(&events);
        assert_eq!(
            rows(&client, &named)
                .await
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            ["tampered", "wrong key"]
        );

        // Restoring the key version lets the retained row open again with no log.
        change(&client, &named.get("wrong key"), "key_version = 7", None).await;
        let (recovered, _, events) =
            capture_store_logs(read(&mut client, &named.get("wrong key"), false)).await;
        let recovered = ok(recovered, "the retained row opens once the key is back");
        let session = ok(recovered.session.ok_or(()), "the session is recovered");
        assert_session_matches(&named, &session, "wrong key");
        assert!(recovered.ended.is_none());
        assert_eq!(recovered.unreadable, 0);
        assert!(events.is_empty());
        schema.drop().await;
    }

    #[tokio::test]
    async fn an_over_session_by_deadline_or_idle_is_ended_and_unreadable_over_is_counted() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["past deadline", "idle", "unreadable over", "unrelated over"]);
        let idle = i64::try_from(IDLE.as_secs()).unwrap_or(i64::MAX);
        add_sealed_session(
            &client,
            &named.get("past deadline"),
            "past deadline",
            -60,
            -120,
        )
        .await;
        add_sealed_session(&client, &named.get("idle"), "idle", 3_600, -idle - 600).await;
        add_sealed_session(
            &client,
            &named.get("unreadable over"),
            "unreadable over",
            -60,
            0,
        )
        .await;
        add_sealed_session(
            &client,
            &named.get("unrelated over"),
            "unrelated over",
            -60,
            0,
        )
        .await;
        change(
            &client,
            &named.get("unreadable over"),
            "key_version = 8",
            None,
        )
        .await;
        let before = rows(&client, &named).await;

        // Past deadline: even with `touch = true`, it is not touched and is
        // ended with its payload handed back.
        let (deadline_over, _, events) =
            capture_store_logs(read(&mut client, &named.get("past deadline"), true)).await;
        let deadline_over = ok(deadline_over, "reading a deadline-over session ends it");
        assert!(deadline_over.session.is_none());
        assert_eq!(deadline_over.unreadable, 0);
        assert!(events.is_empty());
        let ended = ok(
            deadline_over.ended.ok_or(()),
            "the deadline-over session is handed back",
        );
        assert_eq!(swept_names(&named, &[ended]), ["past deadline"]);

        // Idle over: ended with its payload handed back.
        let (idle_over, _, events) =
            capture_store_logs(read(&mut client, &named.get("idle"), false)).await;
        let idle_over = ok(idle_over, "reading an idle-over session ends it");
        assert!(idle_over.session.is_none());
        assert_eq!(idle_over.unreadable, 0);
        assert!(events.is_empty());
        let ended = ok(
            idle_over.ended.ok_or(()),
            "the idle-over session is handed back",
        );
        assert_eq!(swept_names(&named, &[ended]), ["idle"]);

        // Over and unreadable: deleted, counted, and logged once, with no ended payload.
        let (unreadable, _, events) =
            capture_store_logs(read(&mut client, &named.get("unreadable over"), true)).await;
        let unreadable = ok(
            unreadable,
            "reading an unreadable over session ends and counts it",
        );
        assert!(unreadable.session.is_none());
        assert!(unreadable.ended.is_none());
        assert_eq!(unreadable.unreadable, 1);
        assert_unreadable_read_log(&events);

        // Only the unrelated over row remains, untouched.
        let after = rows(&client, &named).await;
        assert_eq!(
            after.keys().copied().collect::<Vec<_>>(),
            ["unrelated over"]
        );
        assert_eq!(after["unrelated over"], before["unrelated over"]);

        // Re-reading an ended session finds nothing and emits no log.
        let (again, _, events) =
            capture_store_logs(read(&mut client, &named.get("past deadline"), false)).await;
        let again = ok(again, "re-reading an ended session is missing");
        assert!(again.session.is_none());
        assert!(again.ended.is_none());
        assert_eq!(again.unreadable, 0);
        assert!(events.is_empty());
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_session_touched_or_gone_between_snapshot_and_removal_returns_no_ended_payload() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let other = schema.connect().await;
        let named = Named::new(&["touched", "gone"]);
        let idle = i64::try_from(IDLE.as_secs()).unwrap_or(i64::MAX);
        add_sealed_session(
            &client,
            &named.get("touched"),
            "touched",
            3_600,
            -idle - 600,
        )
        .await;
        add_sealed_session(&client, &named.get("gone"), "gone", -60, 0).await;

        let idle_micros = ok(idle_micros(IDLE).ok_or(()), "idle micros fit");
        for name in ["touched", "gone"] {
            let snapshot = ok(
                guarded(
                    read_session_snapshot(&client, &keys(), &named.get(name), idle_micros, true),
                    "read the session snapshot in time",
                )
                .await,
                "read the session snapshot",
            );
            assert!(matches!(snapshot, SessionSnapshot::Over));
        }

        // Between the snapshot and the removal, one session is touched back
        // into liveness and the other is already gone.
        change(
            &other,
            &named.get("touched"),
            "last_seen = statement_timestamp()",
            None,
        )
        .await;
        let deleted = ok(
            guarded(
                other.execute(
                    "DELETE FROM sessions WHERE session_key = $1",
                    &[&named.get("gone").as_slice()],
                ),
                "delete the gone session in time",
            )
            .await,
            "delete the gone session",
        );
        assert_eq!(deleted, 1);
        let after_race = rows(&other, &named).await;

        for name in ["touched", "gone"] {
            let removed = ok(
                guarded(
                    remove_over_sessions(&mut client, &keys(), &[named.get(name)], idle_micros),
                    "remove the over session in time",
                )
                .await,
                "remove the over session",
            );
            assert!(removed.sessions.is_empty());
            assert_eq!(removed.unreadable, 0);
        }
        assert_eq!(rows(&other, &named).await, after_race);

        let live = ok(
            read(&mut client, &named.get("touched"), false).await,
            "the touched session is still live",
        );
        let session = ok(live.session.ok_or(()), "the touched session is read");
        assert_session_matches(&named, &session, "touched");
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_read_on_a_lost_connection_or_refused_commit_is_unavailable_and_preserves_tokens() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["live", "over", "unreadable over"]);
        add_sealed_session(&client, &named.get("live"), "live", 3_600, -120).await;
        add_sealed_session(&client, &named.get("over"), "over", -60, 0).await;
        add_sealed_session(
            &client,
            &named.get("unreadable over"),
            "unreadable over",
            -60,
            0,
        )
        .await;
        change(
            &client,
            &named.get("unreadable over"),
            "key_version = 8",
            None,
        )
        .await;
        let before = rows(&client, &named).await;

        // Lost connection: unavailable with nothing read, no log, and rows unchanged.
        let mut lost = lost_connection(&schema).await;
        for name in ["live", "over"] {
            let (outcome, _, events) =
                capture_store_logs(read(&mut lost, &named.get(name), true)).await;
            match outcome {
                Err(SessionSweepError { sessions }) => assert!(sessions.is_empty()),
                Ok(_) => panic!("a lost connection is unavailable"),
            }
            assert!(events.is_empty());
        }
        assert_eq!(rows(&client, &named).await, before);

        // Refused commit on DELETE: a live read does not delete and still
        // succeeds, while an over read fails closed, preserves the ended
        // payload's tokens for revocation, and emits no unreadable log.
        refuse_commits(&client, &schema, "sessions").await;
        let (live, _, events) =
            capture_store_logs(read(&mut client, &named.get("live"), false)).await;
        let live = ok(live, "a live read does not delete");
        let session = ok(live.session.ok_or(()), "the live session is read");
        assert_session_matches(&named, &session, "live");
        assert!(events.is_empty());

        let (outcome, _, events) =
            capture_store_logs(read(&mut client, &named.get("over"), true)).await;
        match outcome {
            Err(SessionSweepError { sessions }) => {
                assert_eq!(swept_names(&named, &sessions), ["over"]);
            }
            Ok(_) => panic!("a refused commit is unavailable"),
        }
        assert!(events.is_empty());
        let (outcome, _, events) =
            capture_store_logs(read(&mut client, &named.get("unreadable over"), true)).await;
        match outcome {
            Err(SessionSweepError { sessions }) => assert!(sessions.is_empty()),
            Ok(_) => panic!("a refused commit on an unreadable over row is unavailable"),
        }
        assert!(events.is_empty());
        assert_eq!(rows(&client, &named).await, before);
        schema.drop().await;
    }

    async fn stored_key_version(client: &Client, key: &[u8; 32]) -> i64 {
        ok(
            guarded(
                client.query_one(
                    "SELECT key_version FROM sessions WHERE session_key = $1",
                    &[&key.as_slice()],
                ),
                "read key_version in time",
            )
            .await,
            "read key_version",
        )
        .get(0)
    }

    /// Seeds the sessions shared by the v1/v2 rotation tests, plus any `extra`
    /// rows, and returns their `Named` keys.
    async fn seed_rotation_sessions(
        client: &Client,
        v1: &SealingKeys,
        rotating: &SealingKeys,
        extra: &[(&'static str, &SealingKeys, i64, i64)],
    ) -> Named {
        let idle = i64::try_from(IDLE.as_secs()).unwrap_or(i64::MAX);
        let mut specs = vec![
            ("live v1", v1, 3_600, -120),
            ("live v2", rotating, 3_600, -120),
            ("signout v1", v1, 3_600, 0),
            ("over v1 read", v1, -60, 0),
            ("over v1 deadline", v1, -60, 0),
            ("over v1 idle", v1, 3_600, -idle - 600),
            ("over v2", rotating, -60, 0),
        ];
        specs.extend_from_slice(extra);
        let names: Vec<&'static str> = specs.iter().map(|(name, _, _, _)| *name).collect();
        let named = Named::new(&names);
        for (name, seed_keys, deadline, last_seen) in specs {
            add_sealed_session_with_keys(
                client,
                seed_keys,
                &named.get(name),
                name,
                deadline,
                last_seen,
            )
            .await;
        }
        named
    }

    #[tokio::test]
    async fn previous_key_sessions_are_read_removed_and_swept_during_rotation() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let (v1, rotating) = (keys(), rotating_keys());
        let named = seed_rotation_sessions(
            &client,
            &v1,
            &rotating,
            &[("signout v2", &rotating, 3_600, 0)],
        )
        .await;
        assert_eq!(
            stored_key_version(&client, &named.get("live v1")).await,
            i64::from(V1_KEY_VERSION)
        );
        assert_eq!(
            stored_key_version(&client, &named.get("live v2")).await,
            i64::from(V2_KEY_VERSION)
        );
        let before = rows(&client, &named).await;

        // Cookie reads under (v2, Some(v1)) open both v1 and v2 rows; touching
        // a v1 row updates `last_seen` without re-sealing it.
        for (name, touch) in [("live v1", false), ("live v1", true), ("live v2", false)] {
            let (found, _, events) = capture_store_logs(read_with_keys(
                &mut client,
                &rotating,
                &named.get(name),
                touch,
            ))
            .await;
            let found = ok(found, "reading a live session during rotation succeeds");
            let session = ok(found.session.ok_or(()), "the live session opens");
            assert_session_matches(&named, &session, name);
            assert!(found.ended.is_none());
            assert_eq!(found.unreadable, 0);
            assert!(events.is_empty());
            if name == "live v1" && !touch {
                assert_eq!(rows(&client, &named).await["live v1"], before["live v1"]);
            }
        }
        assert!(
            rows(&client, &named).await["live v1"].last_seen > before["live v1"].last_seen + 100.0
        );
        assert_eq!(
            stored_key_version(&client, &named.get("live v1")).await,
            i64::from(V1_KEY_VERSION)
        );

        // Reading an over v1 row lazily ends it and hands back its tokens.
        let (over, _, events) = capture_store_logs(read_with_keys(
            &mut client,
            &rotating,
            &named.get("over v1 read"),
            false,
        ))
        .await;
        let over = ok(over, "reading an over v1 session ends it");
        assert!(over.session.is_none());
        assert_eq!(over.unreadable, 0);
        assert!(events.is_empty());
        let ended = ok(over.ended.ok_or(()), "the ended v1 session is handed back");
        assert_eq!(swept_names(&named, &[ended]), ["over v1 read"]);

        // Sign-out removes v1 and v2 rows and hands back their payloads once.
        for name in ["signout v1", "signout v2"] {
            let (removed, _, events) =
                capture_store_logs(remove_with_keys(&mut client, &rotating, &named.get(name)))
                    .await;
            match removed {
                Ok(SessionRemoval::Removed(session)) => {
                    assert!(
                        session.subject == format!("synthetic-subject-{name}")
                            && refresh_token(&session)
                                == Some(format!("synthetic-refresh-{name}").as_str()),
                        "sign-out returns the {name} payload"
                    );
                }
                other => panic!("sign-out removes {name}, not {other:?}"),
            }
            assert!(events.is_empty());
            assert!(matches!(
                remove_with_keys(&mut client, &rotating, &named.get(name)).await,
                Ok(SessionRemoval::Missing)
            ));
        }

        // Sweep opens and returns over rows sealed under both v1 and v2.
        let (swept, _, events) =
            capture_store_logs(sweep_with_keys(&mut client, &rotating, 10)).await;
        let swept = ok(swept, "the rotation sweep commits");
        assert_eq!(
            swept_names(&named, &swept.sessions),
            ["over v1 deadline", "over v1 idle", "over v2"]
        );
        assert_eq!(swept.unreadable, 0);
        assert!(events.is_empty());

        let after = rows(&client, &named).await;
        assert_eq!(
            after.keys().copied().collect::<Vec<_>>(),
            ["live v1", "live v2"]
        );
        assert_eq!(after["live v2"], before["live v2"]);
        schema.drop().await;
    }

    #[tokio::test]
    async fn dropping_previous_key_keeps_live_rows_absent_and_sweeps_over_rows_as_unreadable() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let (v1, rotating, v2_only) = (keys(), rotating_keys(), v2_only_keys());
        let named = seed_rotation_sessions(&client, &v1, &rotating, &[]).await;
        let before = rows(&client, &named).await;

        // Live v1 rows are absent and kept with the ruled A2 read diagnostic.
        for touch in [false, true] {
            let (found, _, events) = capture_store_logs(read_with_keys(
                &mut client,
                &v2_only,
                &named.get("live v1"),
                touch,
            ))
            .await;
            let found = ok(found, "reading a live v1 row without v1 succeeds");
            assert!(found.session.is_none());
            assert!(found.ended.is_none());
            assert_eq!(found.unreadable, 1);
            assert_unreadable_read_log(&events);
            if !touch {
                assert_eq!(rows(&client, &named).await["live v1"], before["live v1"]);
            }
        }
        assert!(rows(&client, &named).await.contains_key("live v1"));

        // Live v2 rows stay readable, while an over v1 read removes the row as unreadable.
        let (live_v2, _, events) = capture_store_logs(read_with_keys(
            &mut client,
            &v2_only,
            &named.get("live v2"),
            false,
        ))
        .await;
        let live_v2 = ok(live_v2, "reading a live v2 row succeeds");
        let session = ok(live_v2.session.ok_or(()), "live v2 opens");
        assert_session_matches(&named, &session, "live v2");
        assert_eq!(live_v2.unreadable, 0);
        assert!(events.is_empty());

        let (over_read, _, events) = capture_store_logs(read_with_keys(
            &mut client,
            &v2_only,
            &named.get("over v1 read"),
            false,
        ))
        .await;
        let over_read = ok(over_read, "reading an over v1 row removes it as unreadable");
        assert!(over_read.session.is_none());
        assert!(over_read.ended.is_none());
        assert_eq!(over_read.unreadable, 1);
        assert_unreadable_read_log(&events);

        // Sign-out of a v1 row after dropping v1 removes it as unreadable.
        let (removed, _, events) = capture_store_logs(remove_with_keys(
            &mut client,
            &v2_only,
            &named.get("signout v1"),
        ))
        .await;
        assert!(matches!(removed, Ok(SessionRemoval::Unreadable)));
        assert!(events.is_empty());
        assert!(matches!(
            remove_with_keys(&mut client, &v2_only, &named.get("signout v1")).await,
            Ok(SessionRemoval::Missing)
        ));

        // Sweep removes over v1 rows with the ruled unreadable count while
        // recovering over v2 rows and keeping live rows.
        let (swept, _, events) =
            capture_store_logs(sweep_with_keys(&mut client, &v2_only, 10)).await;
        let swept = ok(swept, "the post-rotation sweep commits");
        assert_eq!(swept_names(&named, &swept.sessions), ["over v2"]);
        assert_eq!(swept.unreadable, 2);
        assert_unreadable_sweep_log(&events, 2);

        let after = rows(&client, &named).await;
        assert_eq!(
            after.keys().copied().collect::<Vec<_>>(),
            ["live v1", "live v2"]
        );
        assert_eq!(after["live v2"], before["live v2"]);

        // Restoring v1 as previous recovers the kept live v1 row with no log.
        let (recovered, _, events) = capture_store_logs(read_with_keys(
            &mut client,
            &rotating,
            &named.get("live v1"),
            false,
        ))
        .await;
        let recovered = ok(recovered, "restoring v1 recovers the kept live v1 row");
        let session = ok(recovered.session.ok_or(()), "live v1 opens again");
        assert_session_matches(&named, &session, "live v1");
        assert_eq!(recovered.unreadable, 0);
        assert!(events.is_empty());
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_session_past_its_sealed_deadline_is_over_whatever_its_row_says() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["live", "sealed over"]);
        for name in ["live", "sealed over"] {
            add_sealed_session(&client, &named.get(name), name, 3_600, -120).await;
        }
        // Both rows' `deadline` columns are an hour ahead. One seal ends an
        // hour ahead too, the other a second ago.
        for (name, seconds) in [("live", 3_600), ("sealed over", -1)] {
            let deadline = review::tests::from_database_now(&client, seconds).await;
            reseal(&client, &named.get(name), |payload| {
                payload.deadline = deadline
            })
            .await;
        }

        for touch in [false, true] {
            let live = ok(read(&mut client, &named.get("live"), touch).await, "a read");
            let live = ok(live.session.ok_or(()), "the live session is read");
            assert_session_matches(&named, &live, "live");
            let over = ok(
                read(&mut client, &named.get("sealed over"), touch).await,
                "a read",
            );
            assert!(over.session.is_none(), "touch {touch}");
        }

        let party = |name: &str| ActingForPayload {
            register: format!("synthetic-register-{name}"),
            party: format!("synthetic-party-{name}"),
        };
        for (name, expected) in [
            ("live", SetActingFor::Stored),
            ("sealed over", SetActingFor::SessionGone),
        ] {
            let answer = ok(
                guarded(
                    set_acting_for(
                        &mut client,
                        &keys(),
                        &named.get(name),
                        IDLE,
                        Some(&party(name)),
                        party("chosen"),
                    ),
                    "set the party in time",
                )
                .await,
                "set the party",
            );
            assert_eq!(answer, expected, "{name}");
        }
        schema.drop().await;
    }
}

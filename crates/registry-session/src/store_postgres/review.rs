// SPDX-License-Identifier: Apache-2.0

//! The review index in the PostgreSQL backend.
//!
//! A `review_tokens` row names one session that holds one Casework bearer,
//! by the bearer's digest and the session key, until the bearer's expiry on
//! the database's clock. It keeps the in-memory index's meaning: a bearer
//! held by two sessions is two rows, a bearer remembered again for the same
//! session moves that row's expiry, and a session's earlier bearer stays
//! until its own expiry. A session's rows are deleted with the session, by
//! the foreign key. A sweep deletes expired rows only, one bounded batch at a
//! time.
//!
//! A review read finds the sessions that hold one bearer, by its digest, in
//! one read-only autocommit statement with explicit parameter types and no
//! prepare, and touches none of them. It answers from that first snapshot
//! alone, counting live holders before opening any row, as the in-memory index
//! does: missing, ambiguous, or the one session whose entry and session are
//! both live and whose seal holds the bearer. The index proves nothing by
//! itself: an entry whose session does not hold the bearer, as its review
//! grant's token or an earlier review bearer before its expiry, answers
//! missing and is logged. Only when that snapshot names sessions that are
//! over, whether or not their entries have expired, it ends those exact keys
//! in a separate `DELETE ... RETURNING` inside an explicit transaction that
//! rechecks the over rule on the database's clock, reads and opens every
//! removed row before committing, and on a commit that fails still hands back
//! the sessions it ended, so their tokens are never dropped.

use std::time::{Duration, SystemTime};

use time::OffsetDateTime;
use tokio::time::Instant;
use tokio_postgres::types::Type;
use tokio_postgres::{Client, Transaction};

use super::sessions::{
    emit_unreadable_session_read, idle_micros, opened_session, read_session_from_row,
    remove_over_sessions, ReadSession, SessionSweepError, SweptSession,
};
use super::{by, end_statements_by};
use crate::store_seal::SealingKeys;

/// The pair was not remembered: the database could not be asked, or the
/// session is not stored. Carries no value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ReviewIndexUnavailable;

/// Remembers that the session `session_key` holds the bearer whose digest is
/// `bearer_digest` until `expires_at`, an absolute time on the database's
/// clock, inside the caller's `transaction`. The same pair remembered again
/// takes the later call's expiry. Nothing commits here.
pub(crate) async fn remember_review_bearer(
    transaction: &Transaction<'_>,
    bearer_digest: &[u8; 32],
    session_key: &[u8; 32],
    expires_at: OffsetDateTime,
) -> Result<(), ReviewIndexUnavailable> {
    transaction
        .execute(
            "INSERT INTO review_tokens (bearer_digest, session_key, expires_at) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (bearer_digest, session_key) \
             DO UPDATE SET expires_at = EXCLUDED.expires_at",
            &[
                &bearer_digest.as_slice(),
                &session_key.as_slice(),
                &SystemTime::from(expires_at),
            ],
        )
        .await
        .map(|_| ())
        .map_err(|_| ReviewIndexUnavailable)
}

/// Deletes up to `limit` entries whose expiry has passed on the database's
/// clock, by their composite key, and answers how many it deleted. Entries
/// another transaction holds are skipped for the next sweep. Live entries
/// and `sessions` rows are never touched, so a bearer another session still
/// holds, or a session's earlier bearer still valid, stays. One statement,
/// in an explicit transaction.
///
/// The client waits for nothing past `deadline`. Each statement carries a
/// `statement_timeout` of the time left when the transaction set it, counted
/// by the database from that statement's own start, so a statement waiting
/// on a lock ends on the server too. A sweep that runs out of time is
/// unavailable, and its caller closes the connection.
pub(crate) async fn sweep_review_bearers(
    client: &mut Client,
    limit: u32,
    deadline: Instant,
) -> Result<u64, ReviewIndexUnavailable> {
    let transaction = by(deadline, client.transaction())
        .await
        .ok_or(ReviewIndexUnavailable)?;
    end_statements_by(&transaction, deadline)
        .await
        .ok_or(ReviewIndexUnavailable)?;
    let deleted = by(
        deadline,
        transaction.execute(
            "DELETE FROM review_tokens WHERE (bearer_digest, session_key) IN ( \
                 SELECT bearer_digest, session_key FROM review_tokens \
                 WHERE expires_at <= statement_timestamp() \
                 LIMIT $1 FOR UPDATE SKIP LOCKED)",
            &[&i64::from(limit)],
        ),
    )
    .await
    .ok_or(ReviewIndexUnavailable)?;
    by(deadline, transaction.commit())
        .await
        .ok_or(ReviewIndexUnavailable)?;
    Ok(deleted)
}

/// Which sessions hold a bearer, by the in-memory index's rules.
#[derive(Debug)]
pub(crate) enum ReviewFound {
    /// No live session holds it with a live entry, or the one that does
    /// did not open or its seal does not hold the bearer.
    Missing,
    /// Two or more live sessions hold it with live entries.
    Ambiguous,
    One(Box<ReadSession>),
}

/// What one review read answered. Every session it names as ended is gone.
#[derive(Debug)]
pub(crate) struct ReviewRead {
    pub(crate) found: ReviewFound,
    /// The sessions found over and ended, whose refresh tokens are still to
    /// be revoked.
    pub(crate) ended: Vec<SweptSession>,
    /// How many rows the read took or found that did not open or decode.
    /// Nothing else of them is kept. The read logs them itself.
    #[cfg_attr(not(all(test, feature = "postgres-test")), allow(dead_code))]
    pub(crate) unreadable: usize,
}

/// What the read-only snapshot of one bearer found, before any over sessions
/// are removed.
struct ReviewSnapshot {
    found: ReviewFound,
    over: Vec<[u8; 32]>,
    unreadable: usize,
}

/// Reads the sessions that hold the bearer whose digest is `bearer_digest`,
/// on the database's clock: an entry is live until its expiry, and a session
/// is over by the rule `ended_among` answers with, `idle_lifetime` plus the
/// touch allowance. One read-only autocommit statement with explicit
/// parameter types and no prepare, through the index on the bearer's digest.
/// It answers from that first snapshot alone, counting live holders before
/// opening any row, and writes no `last_seen`. Only when that snapshot names
/// sessions that are over does it end those exact keys in a separate
/// `DELETE ... RETURNING` inside an explicit transaction that rechecks the
/// over rule and commits after the removed rows are read and opened: a
/// connection lost before the commit leaves them for the next attempt.
pub(crate) async fn review_read(
    client: &mut Client,
    keys: &SealingKeys,
    bearer_digest: &[u8; 32],
    review_audience: Option<&str>,
    idle_lifetime: Duration,
) -> Result<ReviewRead, SessionSweepError> {
    let idle_micros = idle_micros(idle_lifetime).ok_or_else(|| SessionSweepError {
        sessions: Vec::new(),
    })?;
    let snapshot =
        read_review_snapshot(client, keys, bearer_digest, review_audience, idle_micros).await?;
    let mut ended = Vec::new();
    let mut unreadable = snapshot.unreadable;
    if !snapshot.over.is_empty() {
        let removed = remove_over_sessions(client, keys, &snapshot.over, idle_micros).await?;
        ended = removed.sessions;
        unreadable += removed.unreadable;
    }
    if unreadable > 0 {
        emit_unreadable_session_read();
    }
    Ok(ReviewRead {
        found: snapshot.found,
        ended,
        unreadable,
    })
}

/// Reads every session holding `bearer_digest` in one read-only autocommit
/// statement with explicit parameter types and no prepare. Answers from this
/// snapshot alone, counting live holders before opening any row, and names
/// any over sessions for the separate removal step.
async fn read_review_snapshot(
    client: &Client,
    keys: &SealingKeys,
    bearer_digest: &[u8; 32],
    review_audience: Option<&str>,
    idle_micros: i64,
) -> Result<ReviewSnapshot, SessionSweepError> {
    let unavailable = || SessionSweepError {
        sessions: Vec::new(),
    };
    let rows = client
        .query_typed(
            "SELECT sessions.deadline <= statement_timestamp() \
                    OR sessions.last_seen + $2::bigint * interval '1 microsecond' \
                       <= statement_timestamp(), \
                    review_tokens.expires_at > statement_timestamp(), \
                    sessions.session_key, \
                    sessions.key_version, \
                    sessions.nonce, \
                    sessions.sealed, \
                    sessions.renew_retry_at, \
                    statement_timestamp() \
             FROM review_tokens \
             JOIN sessions ON sessions.session_key = review_tokens.session_key \
             WHERE review_tokens.bearer_digest = $1",
            &[
                (&bearer_digest.as_slice(), Type::BYTEA),
                (&idle_micros, Type::INT8),
            ],
        )
        .await
        .map_err(|_| unavailable())?;
    let arrived = std::time::Instant::now();
    let mut over = Vec::new();
    let mut live = Vec::new();
    for row in &rows {
        let is_over = row.try_get::<_, bool>(0).map_err(|_| unavailable())?;
        let entry_live = row.try_get::<_, bool>(1).map_err(|_| unavailable())?;
        if is_over {
            let key = row
                .try_get::<_, &[u8]>(2)
                .ok()
                .and_then(|key| <[u8; 32]>::try_from(key).ok())
                .ok_or_else(unavailable)?;
            over.push(key);
        } else if entry_live {
            live.push(row);
        }
    }
    let mut unreadable = 0;
    let found = match live.as_slice() {
        [] => ReviewFound::Missing,
        [row] => match opened_session(keys, row, 2) {
            None => {
                unreadable += 1;
                ReviewFound::Missing
            }
            Some(SweptSession { key, payload }) => {
                let Some(session) = read_session_from_row(key, payload, row, arrived, 6) else {
                    return Err(unavailable());
                };
                let held = review_audience.is_some_and(|audience| {
                    session
                        .payload
                        .holds_review_bearer(bearer_digest, audience, session.read.now)
                });
                if session.past_sealed_deadline() {
                    ReviewFound::Missing
                } else if held {
                    ReviewFound::One(Box::new(session))
                } else {
                    tracing::warn!("a review entry did not match its session and was ignored");
                    ReviewFound::Missing
                }
            }
        },
        _ => ReviewFound::Ambiguous,
    };
    Ok(ReviewSnapshot {
        found,
        over,
        unreadable,
    })
}

#[cfg(all(test, feature = "postgres-test"))]
pub(super) mod tests {
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::store_postgres::sessions::tests::{
        add_sealed_session, add_sealed_session_with_keys, change, lost_connection, refresh_token,
        reseal, rows as session_rows, seal_review_bearer, swept_names, IDLE, REVIEW_AUDIENCE,
    };
    use crate::store_postgres::tests::{
        assert_unreadable_read_log, capture_store_logs, guarded, keys, ok, refuse_commits,
        rotating_keys, v2_only_keys, Named, Scratch,
    };

    /// A scratch schema migrated with the baseline store schema.
    async fn review_schema() -> Scratch {
        Scratch::migrated("session_review").await
    }

    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_765_000_000 + seconds)
    }

    async fn add_session(client: &Client, key: &[u8; 32]) {
        add_sealed_session(client, key, "session", 3_600, 0).await;
    }

    /// Remembers one pair in a transaction of its own and commits it.
    pub(in crate::store_postgres) async fn remember(
        client: &mut Client,
        bearer_digest: &[u8; 32],
        session_key: &[u8; 32],
        expires_at: OffsetDateTime,
    ) {
        let transaction = ok(
            guarded(client.transaction(), "open a transaction in time").await,
            "open a transaction",
        );
        ok(
            guarded(
                remember_review_bearer(&transaction, bearer_digest, session_key, expires_at),
                "remember in time",
            )
            .await,
            "remember the pair",
        );
        ok(
            guarded(transaction.commit(), "commit in time").await,
            "commit",
        );
    }

    /// Every row, by name, in a fixed order.
    async fn rows(
        client: &Client,
        named: &Named,
    ) -> Vec<(&'static str, &'static str, OffsetDateTime)> {
        let rows = ok(
            guarded(
                client.query(
                    "SELECT bearer_digest, session_key, expires_at FROM review_tokens",
                    &[],
                ),
                "read the rows in time",
            )
            .await,
            "read the rows",
        );
        let mut rows: Vec<_> = rows
            .iter()
            .map(|row| {
                let bearer: Vec<u8> = row.get(0);
                let session: Vec<u8> = row.get(1);
                let expires: SystemTime = row.get(2);
                (
                    named.name(&bearer),
                    named.name(&session),
                    OffsetDateTime::from(expires),
                )
            })
            .collect();
        rows.sort();
        rows
    }

    #[tokio::test]
    async fn one_bearer_held_by_two_sessions_is_two_rows() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["bearer", "first", "second"]);
        add_session(&client, &named.get("first")).await;
        add_session(&client, &named.get("second")).await;

        remember(
            &mut client,
            &named.get("bearer"),
            &named.get("first"),
            at(60),
        )
        .await;
        remember(
            &mut client,
            &named.get("bearer"),
            &named.get("second"),
            at(120),
        )
        .await;

        assert_eq!(
            rows(&client, &named).await,
            [("bearer", "first", at(60)), ("bearer", "second", at(120))]
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_session_keeps_its_earlier_bearer_beside_a_later_one() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["earlier", "later", "session"]);
        add_session(&client, &named.get("session")).await;

        remember(
            &mut client,
            &named.get("earlier"),
            &named.get("session"),
            at(60),
        )
        .await;
        remember(
            &mut client,
            &named.get("later"),
            &named.get("session"),
            at(600),
        )
        .await;

        assert_eq!(
            rows(&client, &named).await,
            [
                ("earlier", "session", at(60)),
                ("later", "session", at(600))
            ]
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn the_same_pair_remembered_again_moves_its_expiry() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["bearer", "session"]);
        add_session(&client, &named.get("session")).await;

        remember(
            &mut client,
            &named.get("bearer"),
            &named.get("session"),
            at(600),
        )
        .await;
        remember(
            &mut client,
            &named.get("bearer"),
            &named.get("session"),
            at(1_200),
        )
        .await;
        assert_eq!(
            rows(&client, &named).await,
            [("bearer", "session", at(1_200))]
        );

        remember(
            &mut client,
            &named.get("bearer"),
            &named.get("session"),
            at(300),
        )
        .await;
        assert_eq!(
            rows(&client, &named).await,
            [("bearer", "session", at(300))]
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_rolled_back_transaction_remembers_nothing() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["bearer", "kept", "session"]);
        add_session(&client, &named.get("session")).await;
        remember(
            &mut client,
            &named.get("kept"),
            &named.get("session"),
            at(60),
        )
        .await;

        let transaction = ok(
            guarded(client.transaction(), "open a transaction in time").await,
            "open a transaction",
        );
        ok(
            guarded(
                remember_review_bearer(
                    &transaction,
                    &named.get("bearer"),
                    &named.get("session"),
                    at(600),
                ),
                "remember in time",
            )
            .await,
            "remember the pair",
        );
        ok(
            guarded(
                remember_review_bearer(
                    &transaction,
                    &named.get("kept"),
                    &named.get("session"),
                    at(900),
                ),
                "remember again in time",
            )
            .await,
            "remember the kept pair again",
        );
        ok(
            guarded(transaction.rollback(), "roll back in time").await,
            "roll back",
        );

        assert_eq!(rows(&client, &named).await, [("kept", "session", at(60))]);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_deleted_session_takes_only_its_own_rows() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["shared", "own", "ended", "staying"]);
        add_session(&client, &named.get("ended")).await;
        add_session(&client, &named.get("staying")).await;
        remember(
            &mut client,
            &named.get("shared"),
            &named.get("ended"),
            at(60),
        )
        .await;
        remember(&mut client, &named.get("own"), &named.get("ended"), at(60)).await;
        remember(
            &mut client,
            &named.get("shared"),
            &named.get("staying"),
            at(120),
        )
        .await;

        let deleted = ok(
            guarded(
                client.execute(
                    "DELETE FROM sessions WHERE session_key = $1",
                    &[&named.get("ended").as_slice()],
                ),
                "delete the session in time",
            )
            .await,
            "delete the session",
        );
        assert_eq!(deleted, 1);

        assert_eq!(
            rows(&client, &named).await,
            [("shared", "staying", at(120))]
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_bearer_for_a_session_that_is_not_stored_is_refused() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["bearer", "absent"]);

        let transaction = ok(
            guarded(client.transaction(), "open a transaction in time").await,
            "open a transaction",
        );
        let remembered = guarded(
            remember_review_bearer(
                &transaction,
                &named.get("bearer"),
                &named.get("absent"),
                at(60),
            ),
            "remember in time",
        )
        .await;
        assert_eq!(remembered, Err(ReviewIndexUnavailable));
        ok(
            guarded(transaction.rollback(), "roll back in time").await,
            "roll back",
        );

        assert_eq!(rows(&client, &named).await, []);
        schema.drop().await;
    }

    /// The database's clock moved by `seconds`, so expiry never depends on
    /// the test machine's clock.
    pub(in crate::store_postgres) async fn from_database_now(
        client: &Client,
        seconds: i64,
    ) -> OffsetDateTime {
        let now: SystemTime = ok(
            guarded(
                client.query_one("SELECT now()", &[]),
                "read the database clock in time",
            )
            .await,
            "read the database clock",
        )
        .get(0);
        OffsetDateTime::from(now) + time::Duration::seconds(seconds)
    }

    /// Every remaining pair, by name, without its expiry.
    pub(in crate::store_postgres) async fn pairs(
        client: &Client,
        named: &Named,
    ) -> Vec<(&'static str, &'static str)> {
        rows(client, named)
            .await
            .into_iter()
            .map(|(bearer, session, _)| (bearer, session))
            .collect()
    }

    async fn session_count(client: &Client) -> i64 {
        ok(
            guarded(
                client.query_one("SELECT count(*) FROM sessions", &[]),
                "count the sessions in time",
            )
            .await,
            "count the sessions",
        )
        .get(0)
    }

    async fn sweep(client: &mut Client, limit: u32) -> Result<u64, ReviewIndexUnavailable> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        guarded(
            sweep_review_bearers(client, limit, deadline),
            "the sweep answers in time",
        )
        .await
    }

    #[tokio::test]
    async fn a_sweep_clears_a_bounded_batch_of_expired_entries_and_keeps_live_ones() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&[
            "old", "earlier", "later", "shared", "gone", "stale", "first", "second", "third",
        ]);
        for session in ["first", "second", "third"] {
            add_session(&client, &named.get(session)).await;
        }
        for (bearer, session, seconds) in [
            ("old", "first", -60),
            ("earlier", "first", 600),
            ("later", "first", 1_200),
            ("shared", "first", -30),
            ("shared", "second", 600),
            ("gone", "second", -90),
            ("stale", "third", -10),
        ] {
            let expires_at = from_database_now(&client, seconds).await;
            remember(
                &mut client,
                &named.get(bearer),
                &named.get(session),
                expires_at,
            )
            .await;
        }

        // Four expired entries: a batch of three, then one, then nothing.
        assert_eq!(sweep(&mut client, 3).await, Ok(3));
        assert_eq!(rows(&client, &named).await.len(), 4);
        assert_eq!(sweep(&mut client, 3).await, Ok(1));
        assert_eq!(sweep(&mut client, 3).await, Ok(0));

        // Live entries stay, a shared bearer's live holder and a session's
        // earlier bearer still valid among them, and every session stays.
        assert_eq!(
            pairs(&client, &named).await,
            [
                ("earlier", "first"),
                ("later", "first"),
                ("shared", "second")
            ]
        );
        assert_eq!(session_count(&client).await, 3);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_sweep_skips_a_locked_entry_and_clears_it_after_release() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let mut holder = schema.connect().await;
        let named = Named::new(&["held", "free", "session"]);
        add_session(&client, &named.get("session")).await;
        for bearer in ["held", "free"] {
            let expires_at = from_database_now(&client, -5).await;
            remember(
                &mut client,
                &named.get(bearer),
                &named.get("session"),
                expires_at,
            )
            .await;
        }

        let holding = ok(
            guarded(holder.transaction(), "open the holding transaction in time").await,
            "open the holding transaction",
        );
        ok(
            guarded(
                holding.execute(
                    "SELECT 1 FROM review_tokens \
                     WHERE bearer_digest = $1 AND session_key = $2 FOR UPDATE",
                    &[
                        &named.get("held").as_slice(),
                        &named.get("session").as_slice(),
                    ],
                ),
                "hold the entry in time",
            )
            .await,
            "hold the entry",
        );
        assert_eq!(sweep(&mut client, 10).await, Ok(1));
        assert_eq!(pairs(&client, &named).await, [("held", "session")]);

        ok(
            guarded(holding.commit(), "release the entry in time").await,
            "release the entry",
        );
        assert_eq!(sweep(&mut client, 10).await, Ok(1));
        assert_eq!(pairs(&client, &named).await, []);
        assert_eq!(session_count(&client).await, 1);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_sweep_on_a_lost_connection_is_unavailable_and_leaves_the_entry() {
        let schema = review_schema().await;
        let (mut other, mut lost) = (schema.connect().await, schema.connect().await);
        let named = Named::new(&["bearer", "session"]);
        add_session(&other, &named.get("session")).await;
        let expires_at = from_database_now(&other, -5).await;
        remember(
            &mut other,
            &named.get("bearer"),
            &named.get("session"),
            expires_at,
        )
        .await;
        let pid: i32 = ok(
            guarded(
                lost.query_one("SELECT pg_backend_pid()", &[]),
                "a pid in time",
            )
            .await,
            "a pid",
        )
        .get(0);
        let ended = ok(
            guarded(
                other.query_one("SELECT pg_terminate_backend($1, 5000)", &[&pid]),
                "end the other connection in time",
            )
            .await,
            "end the other connection",
        );
        assert!(ended.get::<_, bool>(0));

        assert_eq!(sweep(&mut lost, 10).await, Err(ReviewIndexUnavailable));
        assert_eq!(pairs(&other, &named).await, [("bearer", "session")]);
        schema.drop().await;
    }

    async fn read_with_keys(
        client: &mut Client,
        sealing_keys: &SealingKeys,
        bearer_digest: &[u8; 32],
    ) -> Result<ReviewRead, SessionSweepError> {
        guarded(
            review_read(
                client,
                sealing_keys,
                bearer_digest,
                Some(REVIEW_AUDIENCE),
                IDLE,
            ),
            "the review read answers in time",
        )
        .await
    }

    async fn read(
        client: &mut Client,
        bearer_digest: &[u8; 32],
    ) -> Result<ReviewRead, SessionSweepError> {
        read_with_keys(client, &keys(), bearer_digest).await
    }

    /// Makes `session` hold `bearer` until `seconds` from the database's
    /// `now()`, in its seal and in the index.
    async fn hold(client: &mut Client, named: &Named, bearer: &str, session: &str, seconds: i64) {
        let expires_at = from_database_now(client, seconds).await;
        seal_review_bearer(client, &named.get(session), &named.get(bearer), expires_at).await;
        remember(client, &named.get(bearer), &named.get(session), expires_at).await;
    }

    /// What a read found, by name: `missing`, `ambiguous`, or the name of the
    /// one session after asserting it carries the subject and refresh token
    /// its name tagged. A failure names the session, never a value.
    fn found_name(named: &Named, found: &ReviewFound) -> &'static str {
        match found {
            ReviewFound::Missing => "missing",
            ReviewFound::Ambiguous => "ambiguous",
            ReviewFound::One(session) => {
                let name = named.name(&session.key);
                assert!(
                    session.payload.subject == format!("synthetic-subject-{name}")
                        && refresh_token(&session.payload)
                            == Some(format!("synthetic-refresh-{name}").as_str()),
                    "the {name} session carries its own values"
                );
                name
            }
        }
    }

    /// A read that committed, by name: what it found, the sessions it ended
    /// and how many rows did not open.
    fn read_names(
        named: &Named,
        read: Result<ReviewRead, SessionSweepError>,
    ) -> (&'static str, Vec<&'static str>, usize) {
        let read = ok(read, "the review read commits");
        (
            found_name(named, &read.found),
            swept_names(named, &read.ended),
            read.unreadable,
        )
    }

    #[tokio::test]
    async fn a_bearer_no_session_holds_is_missing_and_changes_nothing() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["bearer", "other", "live", "over"]);
        add_sealed_session(&client, &named.get("live"), "live", 3_600, -120).await;
        add_sealed_session(&client, &named.get("over"), "over", -60, 0).await;
        hold(&mut client, &named, "other", "live", 600).await;
        hold(&mut client, &named, "other", "over", 600).await;
        let before = session_rows(&client, &named).await;

        let (outcome, _, events) =
            capture_store_logs(read(&mut client, &named.get("bearer"))).await;
        assert_eq!(read_names(&named, outcome), ("missing", vec![], 0));
        assert!(events.is_empty());
        // A session over under another bearer is left to its own reads and
        // the sweep.
        assert_eq!(session_rows(&client, &named).await, before);
        schema.drop().await;
    }

    #[tokio::test]
    async fn one_live_session_is_read_with_its_retry_and_read_time_and_is_not_touched() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["bearer", "one"]);
        // Last seen two minutes ago, so a touch would move it.
        add_sealed_session(&client, &named.get("one"), "one", 3_600, -120).await;
        change(
            &client,
            &named.get("one"),
            "renew_retry_at = now() + interval '30 seconds'",
            None,
        )
        .await;
        hold(&mut client, &named, "bearer", "one", 600).await;
        let before = session_rows(&client, &named).await;

        let (found, _, events) = capture_store_logs(read(&mut client, &named.get("bearer"))).await;
        let found = ok(found, "the review read commits");
        assert_eq!(found_name(&named, &found.found), "one");
        assert!(found.ended.is_empty());
        assert_eq!(found.unreadable, 0);
        assert!(events.is_empty());
        let ReviewFound::One(session) = found.found else {
            panic!("one session is found");
        };
        let retry_at = ok(session.renew_retry_at.ok_or(()), "the retry time is read");
        let wait = retry_at - session.read.now;
        assert!(
            wait > time::Duration::seconds(20) && wait <= time::Duration::seconds(30),
            "the retry is due {wait} after the read"
        );
        let party = ok(session.payload.acting_for.as_ref().ok_or(()), "the party");
        assert!(party.party == "synthetic-party-one", "the party is read");

        // Neither `last_seen` nor any other column is written.
        assert_eq!(session_rows(&client, &named).await, before);
        schema.drop().await;
    }

    /// `events` is the one warning a review read logs when the entry it
    /// found names a session that does not hold the bearer.
    fn assert_ignored_entry_log(events: &[serde_json::Value]) {
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(
            events[0].get("level").and_then(serde_json::Value::as_str),
            Some("WARN")
        );
        let fields = ok(
            events[0]
                .get("fields")
                .and_then(serde_json::Value::as_object)
                .ok_or(()),
            "captured warning fields",
        );
        assert_eq!(fields.len(), 1);
        assert_eq!(
            fields.get("message").and_then(serde_json::Value::as_str),
            Some("a review entry did not match its session and was ignored")
        );
    }

    #[tokio::test]
    async fn a_bearer_its_session_does_not_hold_is_missing() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["one"]);
        add_sealed_session(&client, &named.get("one"), "one", 3_600, -120).await;
        // An index entry for a bearer the session's seal never held.
        let bearer: [u8; 32] = Sha256::digest(b"synthetic-review-access-unheld").into();
        let expires_at = from_database_now(&client, 600).await;
        remember(&mut client, &bearer, &named.get("one"), expires_at).await;
        let before = session_rows(&client, &named).await;

        let (outcome, _, events) = capture_store_logs(read(&mut client, &bearer)).await;
        assert_eq!(read_names(&named, outcome), ("missing", vec![], 0));
        assert_ignored_entry_log(&events);
        assert_eq!(session_rows(&client, &named).await, before);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_bearer_whose_entry_names_another_session_is_missing() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["bearer", "holder", "other"]);
        add_sealed_session(&client, &named.get("holder"), "holder", 3_600, -120).await;
        add_sealed_session(&client, &named.get("other"), "other", 3_600, -120).await;
        hold(&mut client, &named, "bearer", "holder", 600).await;
        let (held, _, _) = capture_store_logs(read(&mut client, &named.get("bearer"))).await;
        assert_eq!(read_names(&named, held), ("holder", vec![], 0));

        let moved = ok(
            guarded(
                client.execute(
                    "UPDATE review_tokens SET session_key = $2 WHERE session_key = $1",
                    &[
                        &named.get("holder").as_slice(),
                        &named.get("other").as_slice(),
                    ],
                ),
                "move the entry in time",
            )
            .await,
            "move the entry",
        );
        assert_eq!(moved, 1);
        let (outcome, _, events) =
            capture_store_logs(read(&mut client, &named.get("bearer"))).await;
        assert_eq!(read_names(&named, outcome), ("missing", vec![], 0));
        assert_ignored_entry_log(&events);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_holder_past_its_sealed_deadline_is_missing_whatever_its_row_says() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["bearer", "one"]);
        add_sealed_session(&client, &named.get("one"), "one", 3_600, -120).await;
        hold(&mut client, &named, "bearer", "one", 600).await;
        let sealed_deadline = from_database_now(&client, -1).await;
        reseal(&client, &named.get("one"), |payload| {
            payload.deadline = sealed_deadline;
        })
        .await;

        let (outcome, _, _) = capture_store_logs(read(&mut client, &named.get("bearer"))).await;
        let (found, _, unreadable) = read_names(&named, outcome);
        assert_eq!((found, unreadable), ("missing", 0));
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_bearer_held_by_two_live_sessions_is_ambiguous() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["bearer", "first", "second"]);
        for session in ["first", "second"] {
            add_sealed_session(&client, &named.get(session), session, 3_600, -120).await;
            hold(&mut client, &named, "bearer", session, 600).await;
        }
        let before = session_rows(&client, &named).await;

        let (outcome, _, events) =
            capture_store_logs(read(&mut client, &named.get("bearer"))).await;
        assert_eq!(read_names(&named, outcome), ("ambiguous", vec![], 0));
        assert!(events.is_empty());
        assert_eq!(session_rows(&client, &named).await, before);
        schema.drop().await;
    }

    #[tokio::test]
    async fn an_expired_bearer_matches_nothing_and_leaves_its_live_session() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["shared", "old", "stale", "fresh"]);
        for session in ["stale", "fresh"] {
            add_sealed_session(&client, &named.get(session), session, 3_600, -120).await;
        }
        hold(&mut client, &named, "shared", "stale", -5).await;
        hold(&mut client, &named, "shared", "fresh", 600).await;
        hold(&mut client, &named, "old", "stale", -5).await;
        let before = session_rows(&client, &named).await;

        // The stale holder's expired entry does not make the bearer
        // ambiguous.
        let shared = ok(
            read(&mut client, &named.get("shared")).await,
            "the review read commits",
        );
        assert_eq!(found_name(&named, &shared.found), "fresh");
        let ReviewFound::One(session) = shared.found else {
            panic!("one session is found");
        };
        assert!(session.renew_retry_at.is_none());
        assert_eq!(
            read_names(&named, read(&mut client, &named.get("old")).await),
            ("missing", vec![], 0)
        );
        assert_eq!(session_rows(&client, &named).await, before);
        schema.drop().await;
    }

    #[tokio::test]
    async fn sessions_over_are_ended_and_handed_back_and_a_live_one_is_read() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&[
            "bearer",
            "other",
            "within allowance",
            "past deadline",
            "idle",
            "beyond allowance",
            "over with an expired bearer",
            "over elsewhere",
        ]);
        let idle = i64::try_from(IDLE.as_secs()).unwrap_or(i64::MAX);
        // Thirty seconds either side of the 60 second allowance, so the time
        // between the insert and the read never decides the answer.
        for (session, deadline, last_seen, bearer) in [
            ("within allowance", 3_600, -idle - 30, 600),
            ("past deadline", -60, 0, 600),
            ("idle", 3_600, -idle - 600, 600),
            ("beyond allowance", 3_600, -idle - 90, 600),
            ("over with an expired bearer", -60, 0, -5),
        ] {
            add_sealed_session(&client, &named.get(session), session, deadline, last_seen).await;
            hold(&mut client, &named, "bearer", session, bearer).await;
        }
        add_sealed_session(
            &client,
            &named.get("over elsewhere"),
            "over elsewhere",
            -60,
            0,
        )
        .await;
        hold(&mut client, &named, "other", "over elsewhere", 600).await;
        let before = session_rows(&client, &named).await;

        let (outcome, _, events) =
            capture_store_logs(read(&mut client, &named.get("bearer"))).await;
        assert_eq!(
            read_names(&named, outcome),
            (
                "within allowance",
                vec![
                    "beyond allowance",
                    "idle",
                    "over with an expired bearer",
                    "past deadline"
                ],
                0
            )
        );
        assert!(events.is_empty());
        // The ended sessions and their index entries are gone. The live one
        // is untouched, and a session over under another bearer stays.
        let after = session_rows(&client, &named).await;
        assert_eq!(
            after.keys().copied().collect::<Vec<_>>(),
            ["over elsewhere", "within allowance"]
        );
        for name in ["over elsewhere", "within allowance"] {
            assert_eq!(after[name], before[name], "the {name} row is unchanged");
        }
        assert_eq!(
            pairs(&client, &named).await,
            [("bearer", "within allowance"), ("other", "over elsewhere")]
        );
        let (outcome, _, events) =
            capture_store_logs(read(&mut client, &named.get("bearer"))).await;
        assert_eq!(read_names(&named, outcome), ("within allowance", vec![], 0));
        assert!(events.is_empty());
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_row_that_does_not_open_is_counted_and_never_read() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&[
            "live bearer",
            "over bearer",
            "both bearer",
            "mixed bearer",
            "live",
            "live readable",
            "over",
            "over two",
            "over three",
        ]);
        add_sealed_session(&client, &named.get("live"), "live", 3_600, -120).await;
        add_sealed_session(
            &client,
            &named.get("live readable"),
            "live readable",
            3_600,
            -120,
        )
        .await;
        for name in ["over", "over two", "over three"] {
            add_sealed_session(&client, &named.get(name), name, -60, 0).await;
        }
        hold(&mut client, &named, "live bearer", "live", 600).await;
        hold(&mut client, &named, "over bearer", "over", 600).await;
        hold(&mut client, &named, "both bearer", "live", 600).await;
        hold(&mut client, &named, "both bearer", "over two", 600).await;
        hold(&mut client, &named, "mixed bearer", "live readable", 600).await;
        hold(&mut client, &named, "mixed bearer", "over three", 600).await;
        for name in ["live", "over", "over two", "over three"] {
            change(&client, &named.get(name), "key_version = 8", None).await;
        }
        let before = session_rows(&client, &named).await;

        let (outcome, _, events) =
            capture_store_logs(read(&mut client, &named.get("live bearer"))).await;
        assert_eq!(read_names(&named, outcome), ("missing", vec![], 1));
        assert_unreadable_read_log(&events);

        let (outcome, _, events) =
            capture_store_logs(read(&mut client, &named.get("over bearer"))).await;
        assert_eq!(read_names(&named, outcome), ("missing", vec![], 1));
        assert_unreadable_read_log(&events);

        // Meeting both a live unreadable holder and an unreadable over holder
        // still emits one error line.
        let (outcome, _, events) =
            capture_store_logs(read(&mut client, &named.get("both bearer"))).await;
        assert_eq!(read_names(&named, outcome), ("missing", vec![], 2));
        assert_unreadable_read_log(&events);

        // Lazy removal of an unreadable over holder beside a readable live
        // holder emits one error line and still returns the live session.
        let (outcome, _, events) =
            capture_store_logs(read(&mut client, &named.get("mixed bearer"))).await;
        assert_eq!(read_names(&named, outcome), ("live readable", vec![], 1));
        assert_unreadable_read_log(&events);

        // The live rows stay as they were. The over rows are ended without
        // their contents.
        let after = session_rows(&client, &named).await;
        assert_eq!(
            after.keys().copied().collect::<Vec<_>>(),
            ["live", "live readable"]
        );
        for name in ["live", "live readable"] {
            assert_eq!(after[name], before[name], "the {name} row is unchanged");
        }
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_read_on_a_lost_connection_is_unavailable_and_changes_nothing() {
        let schema = review_schema().await;
        let mut other = schema.connect().await;
        let named = Named::new(&["bearer", "live", "over"]);
        add_sealed_session(&other, &named.get("live"), "live", 3_600, -120).await;
        add_sealed_session(&other, &named.get("over"), "over", -60, 0).await;
        for session in ["live", "over"] {
            hold(&mut other, &named, "bearer", session, 600).await;
        }
        let before = session_rows(&other, &named).await;
        let mut lost = lost_connection(&schema).await;

        let (outcome, _, events) = capture_store_logs(read(&mut lost, &named.get("bearer"))).await;
        match outcome {
            Err(SessionSweepError { sessions }) => assert!(sessions.is_empty()),
            Ok(_) => panic!("a lost connection is unavailable"),
        }
        assert!(events.is_empty());
        assert_eq!(session_rows(&other, &named).await, before);
        assert_eq!(
            pairs(&other, &named).await,
            [("bearer", "live"), ("bearer", "over")]
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_refused_commit_is_unavailable_keeps_the_ended_payloads_and_the_rows() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        // A deferred trigger refuses every delete at commit, after the read
        // has taken and decoded the rows.
        refuse_commits(&client, &schema, "sessions").await;
        let named = Named::new(&["bearer", "live", "over", "unreadable over"]);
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
        for session in ["live", "over", "unreadable over"] {
            hold(&mut client, &named, "bearer", session, 600).await;
        }
        change(
            &client,
            &named.get("unreadable over"),
            "key_version = 8",
            None,
        )
        .await;
        let before = session_rows(&client, &named).await;

        let (outcome, _, events) =
            capture_store_logs(read(&mut client, &named.get("bearer"))).await;
        match outcome {
            Err(SessionSweepError { sessions }) => {
                assert_eq!(swept_names(&named, &sessions), ["over"]);
            }
            Ok(_) => panic!("a refused commit is unavailable"),
        }
        assert!(events.is_empty());
        // The rows stay, unchanged, for the next read or sweep.
        assert_eq!(session_rows(&client, &named).await, before);
        assert_eq!(
            pairs(&client, &named).await,
            [
                ("bearer", "live"),
                ("bearer", "over"),
                ("bearer", "unreadable over")
            ]
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_live_review_read_works_on_a_read_only_connection() {
        let schema = review_schema().await;
        let mut writer = schema.connect().await;
        let mut reader = schema.connect().await;
        let named = Named::new(&["bearer", "one"]);
        add_sealed_session(&writer, &named.get("one"), "one", 3_600, -120).await;
        hold(&mut writer, &named, "bearer", "one", 600).await;
        let before = session_rows(&writer, &named).await;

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

        assert_eq!(
            read_names(&named, read(&mut reader, &named.get("bearer")).await),
            ("one", vec![], 0)
        );
        let prepared: i64 = ok(
            guarded(
                reader.query_typed_one("SELECT count(*) FROM pg_prepared_statements", &[]),
                "count prepared statements in time",
            )
            .await,
            "count prepared statements",
        )
        .get(0);
        assert_eq!(prepared, 0);
        assert_eq!(session_rows(&writer, &named).await, before);
        schema.drop().await;
    }

    #[tokio::test]
    async fn two_live_holders_with_one_unreadable_are_ambiguous() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let named = Named::new(&["bearer", "readable", "unreadable"]);
        for session in ["readable", "unreadable"] {
            add_sealed_session(&client, &named.get(session), session, 3_600, -120).await;
            hold(&mut client, &named, "bearer", session, 600).await;
        }
        change(&client, &named.get("unreadable"), "key_version = 8", None).await;
        let before = session_rows(&client, &named).await;

        // Live holders are counted before any row is opened, so an unreadable
        // holder still withholds the credential as ambiguous with no log.
        let (outcome, _, events) =
            capture_store_logs(read(&mut client, &named.get("bearer"))).await;
        assert_eq!(read_names(&named, outcome), ("ambiguous", vec![], 0));
        assert!(events.is_empty());
        assert_eq!(session_rows(&client, &named).await, before);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_touched_or_gone_session_between_read_and_removal_returns_no_ended_payloads() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let other = schema.connect().await;
        let named = Named::new(&["bearer", "other", "touched", "gone", "over elsewhere"]);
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
        add_sealed_session(
            &client,
            &named.get("over elsewhere"),
            "over elsewhere",
            -60,
            0,
        )
        .await;
        hold(&mut client, &named, "bearer", "touched", 600).await;
        hold(&mut client, &named, "bearer", "gone", 600).await;
        hold(&mut client, &named, "other", "over elsewhere", 600).await;

        let idle_micros = ok(idle_micros(IDLE).ok_or(()), "idle micros fit");
        let snapshot = ok(
            guarded(
                read_review_snapshot(
                    &client,
                    &keys(),
                    &named.get("bearer"),
                    Some(REVIEW_AUDIENCE),
                    idle_micros,
                ),
                "read the review snapshot in time",
            )
            .await,
            "read the review snapshot",
        );
        assert_eq!(found_name(&named, &snapshot.found), "missing");
        assert_eq!(named.names(&snapshot.over), ["gone", "touched"]);
        assert_eq!(snapshot.unreadable, 0);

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
        let after_race = session_rows(&other, &named).await;

        let removed = ok(
            guarded(
                remove_over_sessions(&mut client, &keys(), &snapshot.over, idle_micros),
                "remove the over sessions in time",
            )
            .await,
            "remove the over sessions",
        );
        assert!(removed.sessions.is_empty());
        assert_eq!(removed.unreadable, 0);
        assert_eq!(session_rows(&other, &named).await, after_race);
        assert_eq!(
            pairs(&other, &named).await,
            [("bearer", "touched"), ("other", "over elsewhere")]
        );
        assert_eq!(
            read_names(&named, read(&mut client, &named.get("bearer")).await),
            ("touched", vec![], 0)
        );
        schema.drop().await;
    }

    /// Seeds each `(session, keys, deadline, last_seen, bearer)` row with a
    /// 600-second review hold and returns the `Named` map covering every
    /// session and bearer named.
    async fn seed_review_holders(
        client: &mut Client,
        holders: &[(&'static str, &SealingKeys, i64, i64, &'static str)],
    ) -> Named {
        let mut names = Vec::new();
        for &(session, _, _, _, bearer) in holders {
            for name in [bearer, session] {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        let named = Named::new(&names);
        for &(session, seed_keys, deadline, last_seen, bearer) in holders {
            add_sealed_session_with_keys(
                client,
                seed_keys,
                &named.get(session),
                session,
                deadline,
                last_seen,
            )
            .await;
            hold(client, &named, bearer, session, 600).await;
        }
        named
    }

    #[tokio::test]
    async fn previous_key_sessions_are_read_and_ended_through_review_tokens_during_rotation() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let (v1, rotating) = (keys(), rotating_keys());
        let named = seed_review_holders(
            &mut client,
            &[
                ("live v1", &v1, 3_600, -120, "v1 bearer"),
                ("live v2", &rotating, 3_600, -120, "v2 bearer"),
                ("mixed live v1", &v1, 3_600, -120, "mixed bearer"),
                ("mixed over v1", &v1, -60, 0, "mixed bearer"),
                ("shared v1", &v1, 3_600, -120, "shared bearer"),
                ("shared v2", &rotating, 3_600, -120, "shared bearer"),
            ],
        )
        .await;
        let before = session_rows(&client, &named).await;

        for (bearer, expected_found, expected_ended) in [
            ("v1 bearer", "live v1", vec![]),
            ("v2 bearer", "live v2", vec![]),
            ("mixed bearer", "mixed live v1", vec!["mixed over v1"]),
            ("shared bearer", "ambiguous", vec![]),
        ] {
            let (outcome, _, events) =
                capture_store_logs(read_with_keys(&mut client, &rotating, &named.get(bearer)))
                    .await;
            assert_eq!(
                read_names(&named, outcome),
                (expected_found, expected_ended, 0)
            );
            assert!(events.is_empty());
        }

        let after = session_rows(&client, &named).await;
        let kept = [
            "live v1",
            "live v2",
            "mixed live v1",
            "shared v1",
            "shared v2",
        ];
        assert_eq!(after.keys().copied().collect::<Vec<_>>(), kept);
        for name in kept {
            assert_eq!(after[name], before[name], "the {name} row is unchanged");
        }
        assert_eq!(
            pairs(&client, &named).await,
            [
                ("mixed bearer", "mixed live v1"),
                ("shared bearer", "shared v1"),
                ("shared bearer", "shared v2"),
                ("v1 bearer", "live v1"),
                ("v2 bearer", "live v2"),
            ]
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn dropping_previous_key_keeps_live_v1_review_holders_and_removes_over_ones() {
        let schema = review_schema().await;
        let mut client = schema.connect().await;
        let (v1, rotating, v2_only) = (keys(), rotating_keys(), v2_only_keys());
        let named = seed_review_holders(
            &mut client,
            &[
                ("solo v1", &v1, 3_600, -120, "solo v1 bearer"),
                ("live v2", &rotating, 3_600, -120, "v2 bearer"),
                ("shared v1", &v1, 3_600, -120, "shared bearer"),
                ("shared v2", &rotating, 3_600, -120, "shared bearer"),
                ("over v1", &v1, -60, 0, "over v1 bearer"),
            ],
        )
        .await;
        let before = session_rows(&client, &named).await;

        for (bearer, expected_found, expected_unreadable, expects_log) in [
            ("solo v1 bearer", "missing", 1, true),
            ("v2 bearer", "live v2", 0, false),
            ("shared bearer", "ambiguous", 0, false),
            ("over v1 bearer", "missing", 1, true),
        ] {
            let (outcome, _, events) =
                capture_store_logs(read_with_keys(&mut client, &v2_only, &named.get(bearer))).await;
            assert_eq!(
                read_names(&named, outcome),
                (expected_found, vec![], expected_unreadable)
            );
            if expects_log {
                assert_unreadable_read_log(&events);
            } else {
                assert!(events.is_empty());
            }
        }

        // Live rows stay untouched (v1 included), while the over v1 row and its
        // review entry are removed.
        let after = session_rows(&client, &named).await;
        let kept = ["live v2", "shared v1", "shared v2", "solo v1"];
        assert_eq!(after.keys().copied().collect::<Vec<_>>(), kept);
        for name in kept {
            assert_eq!(after[name], before[name], "the {name} row is unchanged");
        }
        assert_eq!(
            pairs(&client, &named).await,
            [
                ("shared bearer", "shared v1"),
                ("shared bearer", "shared v2"),
                ("solo v1 bearer", "solo v1"),
                ("v2 bearer", "live v2"),
            ]
        );

        // Restoring v1 as previous recovers the kept live v1 review holder.
        let (recovered, _, events) = capture_store_logs(read_with_keys(
            &mut client,
            &rotating,
            &named.get("solo v1 bearer"),
        ))
        .await;
        assert_eq!(read_names(&named, recovered), ("solo v1", vec![], 0));
        assert!(events.is_empty());
        schema.drop().await;
    }
}

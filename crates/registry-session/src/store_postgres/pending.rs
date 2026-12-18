// SPDX-License-Identifier: Apache-2.0

//! Sign-ins in progress in the PostgreSQL backend.
//!
//! A `pending_sign_ins` row is keyed by the SHA-256 of the flow cookie, its
//! `flow_key`. Its payload is sealed for that row of that table, and its
//! deadline is the database's `statement_timestamp()` plus the sign-in
//! lifetime.
//!
//! The limit on sign-ins in progress is checked by the insert itself, against
//! the rows whose deadline has not passed. Two replicas inserting at the same
//! instant can pass it by one each: it bounds abuse and is not an
//! authorization rule. An expired row does not count, and the insert never
//! removes or replaces one.
//!
//! A callback takes its row once, live or expired, and the commit comes after
//! the row is read. A take whose commit fails still hands back what it read,
//! so the tokens of the finished hops are never dropped.
//!
//! A sweep deletes one bounded batch of expired rows, skipping rows another
//! transaction holds, so each expired row's tokens are handed to exactly one
//! sweep. It keeps the same order of read, open, then commit, and counts the
//! rows that do not open without keeping anything of them.

use std::time::Duration;

use tokio::time::Instant;
use tokio_postgres::{Client, GenericClient, Row};

use super::{by, end_statements_by, opened_row};
use crate::store_payload::PendingSignInPayload;
use crate::store_seal::{seal, SealingKeys, Table};

/// Why a sign-in in progress was not stored. Neither carries a value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PendingInsertError {
    /// As many sign-ins as the limit allows are in progress.
    Full,
    /// The row was not stored: the database could not be asked, the flow key
    /// is already stored, or the payload could not be sealed.
    Unavailable,
}

/// Stores the sign-in in progress `payload` under `flow_key`, sealed with the
/// current key, until `lifetime` after the database's `statement_timestamp()`,
/// unless `maximum` sign-ins are already in progress. One statement, so the
/// count and the insert see the same rows.
pub(crate) async fn insert_pending_sign_in(
    client: &impl GenericClient,
    keys: &SealingKeys,
    flow_key: &[u8; 32],
    payload: &PendingSignInPayload,
    lifetime: Duration,
    maximum: u32,
) -> Result<(), PendingInsertError> {
    let lifetime_micros =
        i64::try_from(lifetime.as_micros()).map_err(|_| PendingInsertError::Unavailable)?;
    let plaintext = payload
        .encode()
        .map_err(|_| PendingInsertError::Unavailable)?;
    let sealed = seal(keys, Table::PendingSignIns, flow_key, &plaintext)
        .map_err(|_| PendingInsertError::Unavailable)?;
    let inserted = client
        .execute(
            "INSERT INTO pending_sign_ins (flow_key, deadline, key_version, nonce, sealed) \
             SELECT $1, statement_timestamp() + $2::bigint * interval '1 microsecond', $3, $4, $5 \
             WHERE (SELECT count(*) FROM pending_sign_ins \
                    WHERE deadline > statement_timestamp()) < $6",
            &[
                &flow_key.as_slice(),
                &lifetime_micros,
                &i64::from(sealed.key_version),
                &sealed.nonce,
                &sealed.sealed,
                &i64::from(maximum),
            ],
        )
        .await
        .map_err(|_| PendingInsertError::Unavailable)?;
    if inserted == 1 {
        Ok(())
    } else {
        Err(PendingInsertError::Full)
    }
}

/// What a callback found under its flow key. The row is gone in every case.
#[derive(Debug)]
pub(crate) enum PendingTake {
    /// No row: never stored, or already taken by another callback.
    Missing,
    /// The sign-in in progress, before its deadline.
    Live(PendingSignInPayload),
    /// The sign-in in progress, past its deadline. Its finished hops' tokens
    /// are still to be revoked.
    Expired(PendingSignInPayload),
    /// A row that did not open or decode: malformed, sealed under a key that
    /// is not configured, or changed. Nothing of it is returned.
    Unreadable,
}

/// The take did not commit, or its result is unknown. Carries the payload it
/// had already read, so the finished hops' tokens can still be revoked.
#[derive(Debug)]
pub(crate) struct PendingTakeError {
    pub(crate) payload: Option<PendingSignInPayload>,
}

/// Takes the row `flow_key` whether or not its deadline has passed, so a
/// callback replayed on any replica finds nothing. One `DELETE ... RETURNING`
/// in an explicit transaction, read and opened before the commit: a
/// connection lost before the commit leaves the row for the next attempt.
pub(crate) async fn take_pending_sign_in(
    client: &mut Client,
    keys: &SealingKeys,
    flow_key: &[u8; 32],
) -> Result<PendingTake, PendingTakeError> {
    let unavailable = |payload| PendingTakeError { payload };
    let transaction = client.transaction().await.map_err(|_| unavailable(None))?;
    let row = transaction
        .query_opt(
            "DELETE FROM pending_sign_ins WHERE flow_key = $1 \
             RETURNING deadline > statement_timestamp(), key_version, nonce, sealed",
            &[&flow_key.as_slice()],
        )
        .await
        .map_err(|_| unavailable(None))?;
    let taken = match row {
        None => PendingTake::Missing,
        Some(row) => match opened(keys, flow_key, &row) {
            None => PendingTake::Unreadable,
            Some(payload) if row.get::<_, bool>(0) => PendingTake::Live(payload),
            Some(payload) => PendingTake::Expired(payload),
        },
    };
    match transaction.commit().await {
        Ok(()) => Ok(taken),
        Err(_) => Err(unavailable(match taken {
            PendingTake::Live(payload) | PendingTake::Expired(payload) => Some(payload),
            PendingTake::Missing | PendingTake::Unreadable => None,
        })),
    }
}

/// What one sweep took. Every row it names is gone.
#[derive(Debug)]
pub(crate) struct PendingSweep {
    /// The expired sign-ins read, whose finished hops' tokens are still to be
    /// revoked.
    pub(crate) payloads: Vec<PendingSignInPayload>,
    /// How many expired rows did not open or decode. Nothing else of them is
    /// kept.
    pub(crate) unreadable: usize,
}

/// The sweep did not commit, or its result is unknown. Carries the payloads it
/// had already read, so their finished hops' tokens can still be revoked.
#[derive(Debug)]
pub(crate) struct PendingSweepError {
    pub(crate) payloads: Vec<PendingSignInPayload>,
}

/// Deletes up to `limit` rows whose deadline has passed on the database's
/// clock. Rows another transaction holds are skipped, so two replicas
/// sweeping at once each take a row at most once between them. One
/// `DELETE ... RETURNING` in an explicit transaction, read and opened before
/// the commit: a connection lost before the commit leaves the rows for the
/// next sweep.
///
/// The client waits for nothing past `deadline`. Each statement carries a
/// `statement_timeout` of the time left when the transaction set it, counted
/// by the database from that statement's own start, so a statement waiting
/// on a lock ends on the server too. A sweep that runs out of time is
/// unavailable, and its caller closes the connection.
pub(crate) async fn sweep_pending_sign_ins(
    client: &mut Client,
    keys: &SealingKeys,
    limit: u32,
    deadline: Instant,
) -> Result<PendingSweep, PendingSweepError> {
    let unavailable = |payloads| PendingSweepError { payloads };
    let transaction = by(deadline, client.transaction())
        .await
        .ok_or_else(|| unavailable(Vec::new()))?;
    end_statements_by(&transaction, deadline)
        .await
        .ok_or_else(|| unavailable(Vec::new()))?;
    let rows = by(
        deadline,
        transaction.query(
            "DELETE FROM pending_sign_ins WHERE flow_key IN ( \
                 SELECT flow_key FROM pending_sign_ins \
                 WHERE deadline <= statement_timestamp() \
                 LIMIT $1 FOR UPDATE SKIP LOCKED) \
             RETURNING flow_key, key_version, nonce, sealed",
            &[&i64::from(limit)],
        ),
    )
    .await
    .ok_or_else(|| unavailable(Vec::new()))?;
    let mut swept = PendingSweep {
        payloads: Vec::with_capacity(rows.len()),
        unreadable: 0,
    };
    for row in &rows {
        let flow_key = row
            .try_get::<_, &[u8]>(0)
            .ok()
            .and_then(|flow_key| <[u8; 32]>::try_from(flow_key).ok());
        match flow_key.and_then(|flow_key| opened(keys, &flow_key, row)) {
            Some(payload) => swept.payloads.push(payload),
            None => swept.unreadable += 1,
        }
    }
    match by(deadline, transaction.commit()).await {
        Some(()) => {
            if swept.unreadable > 0 {
                tracing::error!(
                    count = swept.unreadable,
                    "sign-ins that were over could not be opened and were removed without revoking their tokens"
                );
            }
            Ok(swept)
        }
        None => Err(unavailable(swept.payloads)),
    }
}

/// The payload sealed in a taken `row`, or `None` if it does not open or
/// decode. Which of the two failed is not told. The row holds the key
/// version, nonce and sealed bytes in its columns 1 to 3.
fn opened(keys: &SealingKeys, flow_key: &[u8; 32], row: &Row) -> Option<PendingSignInPayload> {
    let plaintext = opened_row(keys, Table::PendingSignIns, flow_key, row, 1)?;
    PendingSignInPayload::decode(&plaintext).ok()
}

#[cfg(all(test, feature = "postgres-test"))]
pub(super) mod tests {
    use std::time::Duration;

    use tokio_postgres::{Client, Transaction};
    use zeroize::Zeroizing;

    use super::*;
    use crate::store_payload::{GrantPayload, PendingSignInPayload, PersonPayload};
    use crate::store_postgres::tests::{
        assert_sweep_log, capture_store_logs, fresh_key, guarded, keys, ok, refuse_commits,
        rotating_keys, v2_only_keys, Scratch, UNREADABLE_SIGN_IN_SWEEP_MESSAGE, V1_KEY_VERSION,
        V2_KEY_VERSION,
    };
    use crate::store_seal::{open, SealError, Sealed, SealingKeys, Table};

    /// A scratch schema migrated with the baseline store schema.
    async fn pending_schema() -> Scratch {
        Scratch::migrated("session_pending").await
    }

    pub(in crate::store_postgres) const LIFETIME: Duration = Duration::from_millis(600_250);

    fn secret(value: &str) -> Zeroizing<String> {
        Zeroizing::new(value.to_owned())
    }

    pub(in crate::store_postgres) fn payload(tag: &str) -> PendingSignInPayload {
        let at = time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_765_000_000);
        PendingSignInPayload {
            kind: "officer".to_owned(),
            return_to: format!("/synthetic-return-{tag}"),
            audiences: vec!["zulu-registry".to_owned(), "alpha-casework".to_owned()],
            hop: 1,
            state: secret(&format!("synthetic-state-{tag}")),
            nonce: secret(&format!("synthetic-nonce-{tag}")),
            verifier: secret(&format!("synthetic-verifier-{tag}")),
            person: Some(PersonPayload {
                subject: format!("synthetic-subject-{tag}"),
                claims: serde_json::Map::new(),
            }),
            grants: vec![GrantPayload {
                audience: "zulu-registry".to_owned(),
                access_token: secret(&format!("synthetic-access-{tag}")),
                expires_at: at + time::Duration::hours(1),
                issued_at: at,
                refresh_token: Some(secret(&format!("synthetic-refresh-{tag}"))),
            }],
        }
    }

    async fn insert_with_keys(
        client: &Client,
        keys: &SealingKeys,
        flow_key: &[u8; 32],
        pending: &PendingSignInPayload,
        maximum: u32,
    ) -> Result<(), PendingInsertError> {
        guarded(
            insert_pending_sign_in(client, keys, flow_key, pending, LIFETIME, maximum),
            "the insert answers in time",
        )
        .await
    }

    async fn insert(
        client: &Client,
        flow_key: &[u8; 32],
        tag: &str,
        maximum: u32,
    ) -> Result<(), PendingInsertError> {
        insert_with_keys(client, &keys(), flow_key, &payload(tag), maximum).await
    }

    /// The stored sealed part of the row `flow_key`.
    async fn stored(client: &Client, flow_key: &[u8; 32]) -> Sealed {
        let row = ok(
            client
                .query_one(
                    "SELECT key_version, nonce, sealed FROM pending_sign_ins WHERE flow_key = $1",
                    &[&flow_key.as_slice()],
                )
                .await,
            "read the row",
        );
        Sealed {
            key_version: ok(u32::try_from(row.get::<_, i64>(0)), "a key version"),
            nonce: row.get(1),
            sealed: row.get(2),
        }
    }

    /// The `return_to` of the payload sealed in the row `flow_key`, which
    /// names the payload's tag.
    async fn opened_return_to_with_keys(
        client: &Client,
        keys: &SealingKeys,
        flow_key: &[u8; 32],
    ) -> String {
        let sealed = stored(client, flow_key).await;
        let opened = ok(
            open(keys, Table::PendingSignIns, flow_key, &sealed),
            "the row opens",
        );
        ok(PendingSignInPayload::decode(&opened), "the payload decodes").return_to
    }

    async fn opened_return_to(client: &Client, flow_key: &[u8; 32]) -> String {
        opened_return_to_with_keys(client, &keys(), flow_key).await
    }

    async fn count(client: &Client) -> i64 {
        ok(
            client
                .query_one("SELECT count(*) FROM pending_sign_ins", &[])
                .await,
            "count the rows",
        )
        .get(0)
    }

    async fn expire(client: &Client, flow_key: &[u8; 32]) {
        let moved = ok(
            client
                .execute(
                    "UPDATE pending_sign_ins SET deadline = now() - interval '1 second' \
                     WHERE flow_key = $1",
                    &[&flow_key.as_slice()],
                )
                .await,
            "move the row's deadline into the past",
        );
        assert_eq!(moved, 1);
    }

    fn contains(haystack: &[u8], needle: &str) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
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

    #[tokio::test]
    async fn a_pending_sign_in_is_sealed_for_its_row_with_its_deadline() {
        let schema = pending_schema().await;
        let mut client = schema.connect().await;
        let flow_key = fresh_key();

        // A test-only column captures the `INSERT`'s own
        // `statement_timestamp()`, so the deadline is checked exactly against
        // statement time, not `now()`.
        ok(
            guarded(
                client.execute(
                    "ALTER TABLE pending_sign_ins \
                     ADD COLUMN inserted_at timestamptz NOT NULL DEFAULT statement_timestamp()",
                    &[],
                ),
                "add the test-only insert timestamp column in time",
            )
            .await,
            "add the test-only insert timestamp column",
        );

        let transaction = ok(client.transaction().await, "open a transaction");
        advance_past_transaction_start(&transaction).await;
        assert_eq!(
            guarded(
                insert_pending_sign_in(
                    &transaction,
                    &keys(),
                    &flow_key,
                    &payload("a"),
                    LIFETIME,
                    5
                ),
                "the insert answers in time",
            )
            .await,
            Ok(())
        );
        // `inserted_at` carries the `INSERT`'s own `statement_timestamp()`,
        // which has moved past the transaction's `now()`.
        let row = ok(
            transaction
                .query_one(
                    "SELECT deadline = inserted_at + interval '600.25 seconds', \
                            inserted_at > now() \
                     FROM pending_sign_ins WHERE flow_key = $1",
                    &[&flow_key.as_slice()],
                )
                .await,
            "read the deadline",
        );
        assert!(
            row.get::<_, bool>(0),
            "the deadline is statement_timestamp() plus the lifetime"
        );
        assert!(
            row.get::<_, bool>(1),
            "the insert ran after the transaction started"
        );
        ok(transaction.commit().await, "commit the transaction");

        let sealed = stored(&client, &flow_key).await;
        assert_eq!(sealed.key_version, 7);
        assert_eq!(sealed.nonce.len(), crate::store_seal::NONCE_BYTES);
        for clear in [
            "synthetic-state-a",
            "synthetic-nonce-a",
            "synthetic-verifier-a",
            "synthetic-return-a",
            "synthetic-subject-a",
            "synthetic-access-a",
            "synthetic-refresh-a",
            "zulu-registry",
            "officer",
        ] {
            assert!(
                !contains(&sealed.sealed, clear),
                "a value is stored in clear"
            );
        }

        let opened = ok(
            open(&keys(), Table::PendingSignIns, &flow_key, &sealed),
            "the row opens",
        );
        let decoded = ok(PendingSignInPayload::decode(&opened), "the payload decodes");
        let expected = payload("a");
        assert_eq!(decoded.kind, expected.kind);
        assert_eq!(decoded.return_to, expected.return_to);
        assert_eq!(decoded.audiences, expected.audiences);
        assert_eq!(decoded.hop, expected.hop);
        assert_eq!(decoded.state.as_str(), expected.state.as_str());
        assert_eq!(decoded.nonce.as_str(), expected.nonce.as_str());
        assert_eq!(decoded.verifier.as_str(), expected.verifier.as_str());
        let person = ok(decoded.person.ok_or(()), "the person is sealed");
        assert_eq!(person.subject, "synthetic-subject-a");
        assert_eq!(decoded.grants.len(), 1);
        let grant = &decoded.grants[0];
        assert_eq!(grant.audience, expected.grants[0].audience);
        assert_eq!(
            grant.access_token.as_str(),
            expected.grants[0].access_token.as_str()
        );
        assert_eq!(grant.expires_at, expected.grants[0].expires_at);
        assert_eq!(grant.issued_at, expected.grants[0].issued_at);
        assert_eq!(
            grant.refresh_token.as_deref().map(String::as_str),
            Some("synthetic-refresh-a")
        );

        // Bound to its row and its table.
        assert_eq!(
            open(&keys(), Table::PendingSignIns, &fresh_key(), &sealed).err(),
            Some(SealError::DoesNotOpen)
        );
        assert_eq!(
            open(&keys(), Table::Sessions, &flow_key, &sealed).err(),
            Some(SealError::DoesNotOpen)
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn the_limit_counts_live_rows_and_leaves_expired_rows_in_place() {
        let schema = pending_schema().await;
        let client = schema.connect().await;
        let (first, second, third) = (fresh_key(), fresh_key(), fresh_key());

        assert_eq!(insert(&client, &first, "first", 2).await, Ok(()));
        assert_eq!(insert(&client, &second, "second", 2).await, Ok(()));
        assert_eq!(
            insert(&client, &third, "third", 2).await,
            Err(PendingInsertError::Full)
        );
        assert_eq!(count(&client).await, 2);

        expire(&client, &first).await;
        assert_eq!(insert(&client, &third, "third", 2).await, Ok(()));
        assert_eq!(count(&client).await, 3);
        assert_eq!(
            opened_return_to(&client, &first).await,
            "/synthetic-return-first"
        );
        assert_eq!(
            insert(&client, &fresh_key(), "fourth", 2).await,
            Err(PendingInsertError::Full)
        );
        assert_eq!(count(&client).await, 3);
        schema.drop().await;
    }

    #[tokio::test]
    async fn the_limit_checks_deadlines_against_statement_time_not_transaction_start() {
        let schema = pending_schema().await;
        let mut client = schema.connect().await;
        let (first, second) = (fresh_key(), fresh_key());
        assert_eq!(insert(&client, &first, "first", 1).await, Ok(()));

        let transaction = ok(client.transaction().await, "open a transaction");
        advance_past_transaction_start(&transaction).await;
        // Set `first`'s deadline strictly after `now()`, then let the
        // statement clock pass it. Under `now()` the row still looks live and
        // fills the limit of 1; under `statement_timestamp()` it has expired.
        let after_start: bool = ok(
            guarded(
                transaction.query_one(
                    "UPDATE pending_sign_ins SET deadline = statement_timestamp() \
                     WHERE flow_key = $1 RETURNING deadline > now()",
                    &[&first.as_slice()],
                ),
                "pin the deadline after transaction start in time",
            )
            .await,
            "pin the deadline after transaction start",
        )
        .get(0);
        assert!(after_start, "the deadline is after transaction start");

        guarded(
            async {
                loop {
                    let expired: bool = ok(
                        transaction
                            .query_one(
                                "SELECT deadline < statement_timestamp() \
                                 FROM pending_sign_ins WHERE flow_key = $1",
                                &[&first.as_slice()],
                            )
                            .await,
                        "compare the deadline with statement_timestamp()",
                    )
                    .get(0);
                    if expired {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            },
            "statement_timestamp() passes the deadline in time",
        )
        .await;

        assert_eq!(
            guarded(
                insert_pending_sign_in(
                    &transaction,
                    &keys(),
                    &second,
                    &payload("second"),
                    LIFETIME,
                    1,
                ),
                "the insert answers in time",
            )
            .await,
            Ok(())
        );
        ok(transaction.commit().await, "commit the transaction");
        assert_eq!(count(&client).await, 2);
        schema.drop().await;
    }

    #[tokio::test]
    async fn an_existing_flow_key_is_never_overwritten() {
        let schema = pending_schema().await;
        let client = schema.connect().await;
        let flow_key = fresh_key();

        assert_eq!(insert(&client, &flow_key, "kept", 5).await, Ok(()));
        assert_eq!(
            insert(&client, &flow_key, "other", 5).await,
            Err(PendingInsertError::Unavailable)
        );
        expire(&client, &flow_key).await;
        assert_eq!(
            insert(&client, &flow_key, "other", 5).await,
            Err(PendingInsertError::Unavailable)
        );
        assert_eq!(count(&client).await, 1);
        assert_eq!(
            opened_return_to(&client, &flow_key).await,
            "/synthetic-return-kept"
        );
        schema.drop().await;
    }

    async fn take_with_keys(
        client: &mut Client,
        keys: &SealingKeys,
        flow_key: &[u8; 32],
    ) -> Result<PendingTake, PendingTakeError> {
        guarded(
            take_pending_sign_in(client, keys, flow_key),
            "the take answers in time",
        )
        .await
    }

    async fn take(
        client: &mut Client,
        flow_key: &[u8; 32],
    ) -> Result<PendingTake, PendingTakeError> {
        take_with_keys(client, &keys(), flow_key).await
    }

    pub(in crate::store_postgres) fn refresh_token(payload: &PendingSignInPayload) -> Option<&str> {
        payload
            .grants
            .first()
            .and_then(|grant| grant.refresh_token.as_deref())
            .map(String::as_str)
    }

    /// Changes the stored row `flow_key` with `assignment`, a `SET` list.
    async fn change(client: &Client, flow_key: &[u8; 32], assignment: &str) {
        let changed = ok(
            client
                .execute(
                    &format!("UPDATE pending_sign_ins SET {assignment} WHERE flow_key = $1"),
                    &[&flow_key.as_slice()],
                )
                .await,
            "change the stored row",
        );
        assert_eq!(changed, 1);
    }

    #[tokio::test]
    async fn a_live_callback_is_taken_with_its_payload_and_a_replay_finds_nothing() {
        let schema = pending_schema().await;
        let mut client = schema.connect().await;
        let flow_key = fresh_key();
        assert_eq!(insert(&client, &flow_key, "live", 5).await, Ok(()));

        match take(&mut client, &flow_key).await {
            Ok(PendingTake::Live(payload)) => {
                assert_eq!(payload.return_to, "/synthetic-return-live");
                assert_eq!(payload.state.as_str(), "synthetic-state-live");
                assert_eq!(refresh_token(&payload), Some("synthetic-refresh-live"));
            }
            other => panic!("a live row is taken as live, not {other:?}"),
        }
        assert_eq!(count(&client).await, 0);
        assert!(matches!(
            take(&mut client, &flow_key).await,
            Ok(PendingTake::Missing)
        ));
        assert!(matches!(
            take(&mut client, &fresh_key()).await,
            Ok(PendingTake::Missing)
        ));
        schema.drop().await;
    }

    #[tokio::test]
    async fn an_expired_callback_is_taken_with_its_tokens_and_a_replay_finds_nothing() {
        let schema = pending_schema().await;
        let mut client = schema.connect().await;
        let flow_key = fresh_key();
        assert_eq!(insert(&client, &flow_key, "expired", 5).await, Ok(()));
        expire(&client, &flow_key).await;

        match take(&mut client, &flow_key).await {
            Ok(PendingTake::Expired(payload)) => {
                assert_eq!(refresh_token(&payload), Some("synthetic-refresh-expired"));
            }
            other => panic!("an expired row is taken as expired, not {other:?}"),
        }
        assert_eq!(count(&client).await, 0);
        assert!(matches!(
            take(&mut client, &flow_key).await,
            Ok(PendingTake::Missing)
        ));
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_callback_is_taken_once_by_two_connections() {
        let schema = pending_schema().await;
        let mut holder = schema.connect().await;
        let (mut first, mut second) = (schema.connect().await, schema.connect().await);
        let flow_key = fresh_key();
        assert_eq!(insert(&holder, &flow_key, "once", 5).await, Ok(()));

        // A third connection holds the row, so both takes reach its lock
        // before either can delete it.
        let holding = ok(holder.transaction().await, "open the holding transaction");
        ok(
            holding
                .execute(
                    "SELECT 1 FROM pending_sign_ins WHERE flow_key = $1 FOR UPDATE",
                    &[&flow_key.as_slice()],
                )
                .await,
            "hold the row",
        );
        let mut takers = Vec::new();
        for taker in [&first, &second] {
            let pid: i32 = ok(
                taker.query_one("SELECT pg_backend_pid()", &[]).await,
                "a pid",
            )
            .get(0);
            takers.push(pid);
        }
        let watcher = schema.connect().await;
        let takes =
            async { tokio::join!(take(&mut first, &flow_key), take(&mut second, &flow_key)) };
        let release = async {
            guarded(
                async {
                    loop {
                        let waiting: i64 = ok(
                            watcher
                                .query_one(
                                    "SELECT count(*) FROM pg_stat_activity \
                                     WHERE pid = ANY($1) AND wait_event_type = 'Lock'",
                                    &[&takers],
                                )
                                .await,
                            "count the waiting takes",
                        )
                        .get(0);
                        if waiting == 2 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                },
                "both takes wait for the row in time",
            )
            .await;
            ok(holding.commit().await, "release the row");
        };
        let ((first, second), ()) = tokio::join!(takes, release);

        let results = [first, second];
        let live = results
            .iter()
            .filter(|taken| matches!(taken, Ok(PendingTake::Live(_))))
            .count();
        let missing = results
            .iter()
            .filter(|taken| matches!(taken, Ok(PendingTake::Missing)))
            .count();
        assert_eq!((live, missing), (1, 1), "one take finds the row");
        assert_eq!(count(&watcher).await, 0);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_sign_in_in_progress_survives_a_restart_between_two_hops() {
        let schema = pending_schema().await;
        let (first_hop, second_hop) = (fresh_key(), fresh_key());

        // The replica that starts the sign-in stores the first hop and stops.
        let mut first = payload("hops");
        first.hop = 0;
        first.person = None;
        first.grants.clear();
        let starting = schema.connect().await;
        assert_eq!(
            guarded(
                insert_pending_sign_in(&starting, &keys(), &first_hop, &first, LIFETIME, 5),
                "the first hop is stored in time",
            )
            .await,
            Ok(())
        );
        drop(starting);

        // Another connection takes the first hop and stores the second.
        let mut middle = schema.connect().await;
        match take(&mut middle, &first_hop).await {
            Ok(PendingTake::Live(taken)) => {
                assert_eq!(taken.hop, 0);
                assert!(taken.person.is_none());
                assert!(taken.grants.is_empty());
                assert_eq!(taken.audiences, first.audiences);
                assert_eq!(taken.verifier.as_str(), "synthetic-verifier-hops");
            }
            other => panic!("the first hop is taken as live, not {other:?}"),
        }
        assert_eq!(insert(&middle, &second_hop, "hops", 5).await, Ok(()));
        drop(middle);

        // A third finishes it with the person and the first hop's tokens.
        let mut finishing = schema.connect().await;
        match take(&mut finishing, &second_hop).await {
            Ok(PendingTake::Live(taken)) => {
                assert_eq!(taken.hop, 1);
                let person = ok(taken.person.as_ref().ok_or(()), "the person is kept");
                assert_eq!(person.subject, "synthetic-subject-hops");
                assert_eq!(taken.grants.len(), 1);
                assert_eq!(taken.grants[0].audience, "zulu-registry");
                assert_eq!(
                    taken.grants[0].access_token.as_str(),
                    "synthetic-access-hops"
                );
                assert_eq!(refresh_token(&taken), Some("synthetic-refresh-hops"));
            }
            other => panic!("the second hop is taken as live, not {other:?}"),
        }
        assert_eq!(count(&finishing).await, 0);
        schema.drop().await;
    }

    #[tokio::test]
    async fn an_unreadable_row_is_deleted_and_counted_without_its_contents() {
        let schema = pending_schema().await;
        let mut client = schema.connect().await;

        let tampered = fresh_key();
        assert_eq!(insert(&client, &tampered, "tampered", 10).await, Ok(()));
        change(
            &client,
            &tampered,
            "sealed = set_byte(sealed, 0, get_byte(sealed, 0) # 1)",
        )
        .await;

        let unknown = fresh_key();
        assert_eq!(insert(&client, &unknown, "unknown", 10).await, Ok(()));
        change(&client, &unknown, "key_version = 8").await;

        let moved = fresh_key();
        assert_eq!(insert(&client, &moved, "moved", 10).await, Ok(()));
        let other = fresh_key();
        assert_eq!(insert(&client, &other, "other", 10).await, Ok(()));
        let sealed = stored(&client, &other).await;
        change(
            &client,
            &moved,
            &format!(
                "nonce = decode('{}', 'hex'), sealed = decode('{}', 'hex')",
                hex(&sealed.nonce),
                hex(&sealed.sealed)
            ),
        )
        .await;

        // Opens under the right key and row, but is not a pending payload.
        let undecodable = fresh_key();
        let garbage = ok(
            seal(
                &keys(),
                Table::PendingSignIns,
                &undecodable,
                b"not a payload",
            ),
            "seal bytes that do not decode",
        );
        ok(
            client
                .execute(
                    "INSERT INTO pending_sign_ins (flow_key, deadline, key_version, nonce, sealed) \
                     VALUES ($1, now() + interval '1 minute', $2, $3, $4)",
                    &[
                        &undecodable.as_slice(),
                        &i64::from(garbage.key_version),
                        &garbage.nonce,
                        &garbage.sealed,
                    ],
                )
                .await,
            "store a row that does not decode",
        );

        for flow_key in [&tampered, &unknown, &moved, &undecodable] {
            let taken = take(&mut client, flow_key).await;
            assert!(
                matches!(taken, Ok(PendingTake::Unreadable)),
                "an unreadable row is taken as unreadable, not {taken:?}"
            );
        }
        // Only the untouched row is left.
        assert_eq!(count(&client).await, 1);
        assert_eq!(
            opened_return_to(&client, &other).await,
            "/synthetic-return-other"
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_pending_row_with_malformed_key_version_or_short_nonce_is_deleted_without_its_contents(
    ) {
        let schema = pending_schema().await;
        // Baseline checks refuse negative key versions and short nonces;
        // relax only those two checks in this disposable schema to keep
        // defense-in-depth decoding coverage for rows that violate them.
        schema
            .relax_checks(
                "pending_sign_ins",
                &[
                    "pending_sign_ins_key_version_check",
                    "pending_sign_ins_nonce_check",
                ],
            )
            .await;
        let mut client = schema.connect().await;

        let out_of_range = fresh_key();
        assert_eq!(insert(&client, &out_of_range, "range", 10).await, Ok(()));
        change(&client, &out_of_range, "key_version = -1").await;

        let short_nonce = fresh_key();
        assert_eq!(insert(&client, &short_nonce, "nonce", 10).await, Ok(()));
        change(&client, &short_nonce, "nonce = substring(nonce from 2)").await;

        let other = fresh_key();
        assert_eq!(insert(&client, &other, "other", 10).await, Ok(()));

        for flow_key in [&out_of_range, &short_nonce] {
            let taken = take(&mut client, flow_key).await;
            assert!(
                matches!(taken, Ok(PendingTake::Unreadable)),
                "an unreadable row is taken as unreadable, not {taken:?}"
            );
        }
        // Only the untouched row is left.
        assert_eq!(count(&client).await, 1);
        assert_eq!(
            opened_return_to(&client, &other).await,
            "/synthetic-return-other"
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_take_on_a_lost_connection_is_unavailable_and_leaves_the_row() {
        let schema = pending_schema().await;
        let (mut lost, other) = (schema.connect().await, schema.connect().await);
        let flow_key = fresh_key();
        assert_eq!(insert(&other, &flow_key, "kept", 5).await, Ok(()));
        let pid: i32 = ok(
            lost.query_one("SELECT pg_backend_pid()", &[]).await,
            "a pid",
        )
        .get(0);
        let ended = ok(
            other
                .query_one("SELECT pg_terminate_backend($1, 5000)", &[&pid])
                .await,
            "end the other connection",
        );
        assert!(ended.get::<_, bool>(0));

        match take(&mut lost, &flow_key).await {
            Err(PendingTakeError { payload: None }) => {}
            other => panic!("a lost connection is unavailable with nothing read, not {other:?}"),
        }
        assert_eq!(
            opened_return_to(&other, &flow_key).await,
            "/synthetic-return-kept"
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_failed_commit_is_unavailable_and_keeps_the_payload_it_read() {
        let schema = pending_schema().await;
        let mut client = schema.connect().await;
        // A deferred trigger refuses every delete at commit, after the take
        // has read and decoded the row.
        refuse_commits(&client, &schema, "pending_sign_ins").await;

        let (live, expired) = (fresh_key(), fresh_key());
        assert_eq!(insert(&client, &live, "live", 5).await, Ok(()));
        assert_eq!(insert(&client, &expired, "expired", 5).await, Ok(()));
        expire(&client, &expired).await;

        for (flow_key, tag) in [(&live, "live"), (&expired, "expired")] {
            match take(&mut client, flow_key).await {
                Err(PendingTakeError {
                    payload: Some(payload),
                }) => {
                    assert_eq!(
                        refresh_token(&payload),
                        Some(format!("synthetic-refresh-{tag}").as_str())
                    );
                }
                other => panic!("a failed commit keeps the payload it read, not {other:?}"),
            }
        }
        // The rows stay for the next attempt.
        assert_eq!(count(&client).await, 2);
        schema.drop().await;
    }

    async fn sweep_with_keys(
        client: &mut Client,
        keys: &SealingKeys,
        limit: u32,
    ) -> Result<PendingSweep, PendingSweepError> {
        guarded(
            sweep_pending_sign_ins(
                client,
                keys,
                limit,
                Instant::now() + Duration::from_secs(10),
            ),
            "the sweep answers in time",
        )
        .await
    }

    async fn sweep(client: &mut Client, limit: u32) -> Result<PendingSweep, PendingSweepError> {
        sweep_with_keys(client, &keys(), limit).await
    }

    /// The return paths of `payloads`, which name their tags, sorted.
    fn return_paths(payloads: &[PendingSignInPayload]) -> Vec<String> {
        let mut paths: Vec<String> = payloads
            .iter()
            .map(|payload| payload.return_to.clone())
            .collect();
        paths.sort();
        paths
    }

    /// Asserts each of `payloads` carries the refresh token of the tag its
    /// return path names, in whatever order they came back. A failure names
    /// the path, never a token.
    fn assert_tokens_match_return_paths(payloads: &[PendingSignInPayload]) {
        for payload in payloads {
            let tag = payload.return_to.trim_start_matches("/synthetic-return-");
            assert!(
                refresh_token(payload) == Some(format!("synthetic-refresh-{tag}").as_str()),
                "the payload returning to {} carries its own token",
                payload.return_to
            );
        }
    }

    #[test]
    fn returned_payloads_keep_their_own_tokens_in_either_order() {
        assert_tokens_match_return_paths(&[payload("one"), payload("two")]);
        assert_tokens_match_return_paths(&[payload("two"), payload("one")]);
    }

    #[tokio::test]
    async fn a_sweep_takes_a_bounded_batch_of_expired_rows_and_keeps_live_ones() {
        let schema = pending_schema().await;
        let mut client = schema.connect().await;

        let (live, live_unreadable) = (fresh_key(), fresh_key());
        assert_eq!(insert(&client, &live, "live", 10).await, Ok(()));
        assert_eq!(
            insert(&client, &live_unreadable, "live-bad", 10).await,
            Ok(())
        );
        change(&client, &live_unreadable, "key_version = 8").await;

        for tag in ["one", "two", "three"] {
            let flow_key = fresh_key();
            assert_eq!(insert(&client, &flow_key, tag, 10).await, Ok(()));
            expire(&client, &flow_key).await;
        }
        let unknown = fresh_key();
        assert_eq!(insert(&client, &unknown, "unknown", 10).await, Ok(()));
        change(&client, &unknown, "key_version = 8").await;
        expire(&client, &unknown).await;
        // Sealed for another row: opens only if bound to the wrong flow key.
        let (moved, source) = (fresh_key(), fresh_key());
        assert_eq!(insert(&client, &moved, "moved", 10).await, Ok(()));
        assert_eq!(insert(&client, &source, "source", 10).await, Ok(()));
        let sealed = stored(&client, &source).await;
        change(
            &client,
            &moved,
            &format!(
                "nonce = decode('{}', 'hex'), sealed = decode('{}', 'hex')",
                hex(&sealed.nonce),
                hex(&sealed.sealed)
            ),
        )
        .await;
        expire(&client, &moved).await;
        expire(&client, &source).await;
        assert_eq!(count(&client).await, 8);

        // Six expired rows: two batches of four and two, then nothing. A batch
        // that removed unreadable rows logs how many, and nothing else.
        let (first, _, first_events) = capture_store_logs(sweep(&mut client, 4)).await;
        let first = ok(first, "the first sweep commits");
        assert_eq!(first.payloads.len() + first.unreadable, 4);
        assert_eq!(count(&client).await, 4);
        let (second, _, second_events) = capture_store_logs(sweep(&mut client, 4)).await;
        let second = ok(second, "the second sweep commits");
        assert_eq!(second.payloads.len() + second.unreadable, 2);
        for (swept, events) in [(&first, &first_events), (&second, &second_events)] {
            if swept.unreadable == 0 {
                assert!(events.is_empty());
            } else {
                assert_sweep_log(events, UNREADABLE_SIGN_IN_SWEEP_MESSAGE, swept.unreadable);
            }
        }
        let third = ok(sweep(&mut client, 4).await, "the third sweep commits");
        assert!(third.payloads.is_empty());
        assert_eq!(third.unreadable, 0);

        let mut payloads = first.payloads;
        payloads.extend(second.payloads);
        assert_eq!(
            return_paths(&payloads),
            [
                "/synthetic-return-one",
                "/synthetic-return-source",
                "/synthetic-return-three",
                "/synthetic-return-two",
            ]
        );
        assert_tokens_match_return_paths(&payloads);
        assert_eq!(first.unreadable + second.unreadable, 2);

        // Live rows stay, readable or not.
        assert_eq!(count(&client).await, 2);
        assert_eq!(
            opened_return_to(&client, &live).await,
            "/synthetic-return-live"
        );
        assert_eq!(stored(&client, &live_unreadable).await.key_version, 8);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_sweep_skips_a_locked_row_and_takes_it_after_release() {
        let schema = pending_schema().await;
        let mut client = schema.connect().await;
        let mut holder = schema.connect().await;
        let (held, free) = (fresh_key(), fresh_key());
        for (flow_key, tag) in [(&held, "held"), (&free, "free")] {
            assert_eq!(insert(&client, flow_key, tag, 5).await, Ok(()));
            expire(&client, flow_key).await;
        }

        let holding = ok(holder.transaction().await, "open the holding transaction");
        ok(
            holding
                .execute(
                    "SELECT 1 FROM pending_sign_ins WHERE flow_key = $1 FOR UPDATE",
                    &[&held.as_slice()],
                )
                .await,
            "hold the row",
        );
        let swept = ok(sweep(&mut client, 10).await, "the sweep commits");
        assert_eq!(return_paths(&swept.payloads), ["/synthetic-return-free"]);
        assert_eq!(swept.unreadable, 0);
        assert_eq!(count(&client).await, 1);

        ok(holding.commit().await, "release the row");
        let swept = ok(sweep(&mut client, 10).await, "the sweep commits");
        assert_eq!(return_paths(&swept.payloads), ["/synthetic-return-held"]);
        assert_eq!(count(&client).await, 0);
        schema.drop().await;
    }

    #[tokio::test]
    async fn expired_rows_are_swept_once_by_two_connections() {
        let schema = pending_schema().await;
        let (mut first, mut second) = (schema.connect().await, schema.connect().await);
        let tags = ["a", "b", "c", "d", "e", "f", "g", "h"];
        for tag in tags {
            let flow_key = fresh_key();
            assert_eq!(insert(&first, &flow_key, tag, 10).await, Ok(()));
            expire(&first, &flow_key).await;
        }

        let mut payloads = Vec::new();
        loop {
            let (one, two) = tokio::join!(sweep(&mut first, 3), sweep(&mut second, 3));
            let (one, two) = (
                ok(one, "the first connection's sweep commits"),
                ok(two, "the second connection's sweep commits"),
            );
            assert_eq!(one.unreadable + two.unreadable, 0);
            if one.payloads.is_empty() && two.payloads.is_empty() {
                break;
            }
            payloads.extend(one.payloads);
            payloads.extend(two.payloads);
        }
        let expected: Vec<String> = tags
            .iter()
            .map(|tag| format!("/synthetic-return-{tag}"))
            .collect();
        assert_eq!(return_paths(&payloads), expected);
        assert_eq!(count(&first).await, 0);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_failed_sweep_commit_is_unavailable_and_keeps_the_payloads_it_read() {
        let schema = pending_schema().await;
        let mut client = schema.connect().await;
        refuse_commits(&client, &schema, "pending_sign_ins").await;

        assert_eq!(insert(&client, &fresh_key(), "live", 5).await, Ok(()));
        for tag in ["one", "two"] {
            let flow_key = fresh_key();
            assert_eq!(insert(&client, &flow_key, tag, 5).await, Ok(()));
            expire(&client, &flow_key).await;
        }

        match sweep(&mut client, 10).await {
            Err(PendingSweepError { payloads }) => {
                assert_eq!(
                    return_paths(&payloads),
                    ["/synthetic-return-one", "/synthetic-return-two"]
                );
                assert_tokens_match_return_paths(&payloads);
            }
            Ok(swept) => panic!(
                "a failed commit is unavailable, not a sweep of {} rows",
                swept.payloads.len() + swept.unreadable
            ),
        }
        // The rows stay for the next sweep.
        assert_eq!(count(&client).await, 3);
        schema.drop().await;
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[tokio::test]
    async fn a_lost_connection_is_unavailable_not_full() {
        let schema = pending_schema().await;
        let (lost, other) = (schema.connect().await, schema.connect().await);
        let pid: i32 = ok(
            lost.query_one("SELECT pg_backend_pid()", &[]).await,
            "a pid",
        )
        .get(0);
        let ended = ok(
            other
                .query_one("SELECT pg_terminate_backend($1, 5000)", &[&pid])
                .await,
            "end the other connection",
        );
        assert!(ended.get::<_, bool>(0));

        assert_eq!(
            insert(&lost, &fresh_key(), "lost", 5).await,
            Err(PendingInsertError::Unavailable)
        );
        assert_eq!(count(&other).await, 0);
        schema.drop().await;
    }

    /// Asserts none of the labelled secret values in `pending` appear in
    /// `haystack`. A failure names only `context` and the label, never the
    /// secret or output.
    fn assert_payload_hidden(haystack: &[u8], pending: &PendingSignInPayload, context: &str) {
        let check = |label, value: &str| {
            assert!(
                !contains(haystack, value),
                "{context} must not expose {label}"
            );
        };
        for (label, value) in [
            ("state", pending.state.as_str()),
            ("nonce", pending.nonce.as_str()),
            ("verifier", pending.verifier.as_str()),
            ("return path", pending.return_to.trim_start_matches('/')),
        ] {
            check(label, value);
        }
        if let Some(person) = &pending.person {
            check("subject", &person.subject);
            for value in person.claims.values().filter_map(serde_json::Value::as_str) {
                check("claim", value);
            }
        }
        for grant in &pending.grants {
            check("access token", &grant.access_token);
            if let Some(refresh) = grant.refresh_token.as_deref() {
                check("refresh token", refresh);
            }
        }
    }

    /// Asserts every field of `actual` matches `expected`. A failure names only
    /// the return path, never a secret, subject, claim, or token.
    fn assert_payload_eq(actual: &PendingSignInPayload, expected: &PendingSignInPayload) {
        let path = &expected.return_to;
        assert_eq!(actual.kind, expected.kind);
        assert_eq!(actual.return_to, expected.return_to);
        assert_eq!(actual.audiences, expected.audiences);
        assert_eq!(actual.hop, expected.hop);
        assert!(
            actual.state == expected.state
                && actual.nonce == expected.nonce
                && actual.verifier == expected.verifier,
            "{path} keeps its state, nonce, and verifier"
        );
        match (&actual.person, &expected.person) {
            (None, None) => {}
            (Some(a), Some(e)) => assert!(
                a.subject == e.subject && a.claims == e.claims,
                "{path} keeps its subject and claims"
            ),
            _ => panic!("{path} keeps its person presence"),
        }
        assert_eq!(actual.grants.len(), expected.grants.len());
        for (a, e) in actual.grants.iter().zip(&expected.grants) {
            assert_eq!(
                (&a.audience, a.expires_at, a.issued_at),
                (&e.audience, e.expires_at, e.issued_at)
            );
            assert!(
                a.access_token == e.access_token && a.refresh_token == e.refresh_token,
                "{path} keeps its grant tokens"
            );
        }
    }

    fn assert_sealed_unchanged(before: &Sealed, after: &Sealed, label: &str) {
        assert_eq!(before.key_version, after.key_version, "{label} key version");
        assert!(before.nonce == after.nonce, "{label} nonce");
        assert!(before.sealed == after.sealed, "{label} sealed bytes");
    }

    async fn seed_row(
        client: &Client,
        keys: &SealingKeys,
        pending: &PendingSignInPayload,
        expected_version: u32,
        expired: bool,
    ) -> ([u8; 32], Sealed) {
        let flow_key = fresh_key();
        assert_eq!(
            insert_with_keys(client, keys, &flow_key, pending, 10).await,
            Ok(())
        );
        let row = stored(client, &flow_key).await;
        assert_eq!(row.key_version, expected_version);
        if expired {
            expire(client, &flow_key).await;
        }
        (flow_key, row)
    }

    async fn insert_checked_hop(
        client: &Client,
        keys: &SealingKeys,
        wrong_keys: &SealingKeys,
        pending: &PendingSignInPayload,
        expected_version: u32,
    ) -> [u8; 32] {
        let (flow_key, row) = seed_row(client, keys, pending, expected_version, false).await;
        assert_eq!(
            open(wrong_keys, Table::PendingSignIns, &flow_key, &row).err(),
            Some(SealError::UnknownKeyVersion)
        );
        assert_payload_hidden(&row.sealed, pending, "sealed bytes");
        flow_key
    }

    struct RotationRows {
        v1: SealingKeys,
        rotating: SealingKeys,
        v2: SealingKeys,
        expired: [[u8; 32]; 2],
        live: [([u8; 32], Sealed); 2],
    }

    async fn seed_rotation_rows(client: &Client, tags: [&str; 4]) -> RotationRows {
        let (v1, rotating, v2) = (keys(), rotating_keys(), v2_only_keys());
        let (exp_v1, _) = seed_row(client, &v1, &payload(tags[0]), V1_KEY_VERSION, true).await;
        let (exp_v2, _) =
            seed_row(client, &rotating, &payload(tags[1]), V2_KEY_VERSION, true).await;
        let live_v1 = seed_row(client, &v1, &payload(tags[2]), V1_KEY_VERSION, false).await;
        let live_v2 = seed_row(client, &rotating, &payload(tags[3]), V2_KEY_VERSION, false).await;
        RotationRows {
            v1,
            rotating,
            v2,
            expired: [exp_v1, exp_v2],
            live: [live_v1, live_v2],
        }
    }

    async fn assert_take_missing(client: &mut Client, keys: &SealingKeys, flow_keys: &[[u8; 32]]) {
        for flow_key in flow_keys {
            assert!(matches!(
                take_with_keys(client, keys, flow_key).await,
                Ok(PendingTake::Missing)
            ));
        }
    }

    async fn take_live_once(
        client: &mut Client,
        keys: &SealingKeys,
        flow_key: &[u8; 32],
        expected: &PendingSignInPayload,
        label: &str,
    ) -> PendingSignInPayload {
        let taken = take_with_keys(client, keys, flow_key).await;
        assert_payload_hidden(format!("{taken:?}").as_bytes(), expected, "debug output");
        let payload = match taken {
            Ok(PendingTake::Live(payload)) => payload,
            other => panic!("{label} is taken as live, not {other:?}"),
        };
        assert_payload_eq(&payload, expected);
        assert_take_missing(client, keys, &[*flow_key]).await;
        payload
    }

    #[tokio::test]
    async fn a_multi_hop_sign_in_crosses_key_rotation() {
        let schema = pending_schema().await;
        let (v1, rotating, v2) = (keys(), rotating_keys(), v2_only_keys());

        // Hop 0 is inserted by a replica sealing under v1.
        let mut hop0 = payload("rotate");
        hop0.hop = 0;
        hop0.person = None;
        hop0.grants.clear();
        let v1_client = schema.connect().await;
        let first_hop = insert_checked_hop(&v1_client, &v1, &v2, &hop0, V1_KEY_VERSION).await;
        drop(v1_client);

        // A rotating replica (v2 current + v1 previous) takes hop 0 once.
        let mut rotating_client = schema.connect().await;
        let taken_hop0 = take_live_once(
            &mut rotating_client,
            &rotating,
            &first_hop,
            &hop0,
            "hop 0 sealed under v1",
        )
        .await;
        assert_eq!(count(&rotating_client).await, 0);

        // The rotating replica stores hop 1 with completed identity and grants
        // under current key v2.
        let mut completed = payload("rotate");
        if let Some(person) = completed.person.as_mut() {
            person.claims.insert(
                "department".to_owned(),
                serde_json::Value::String("synthetic-dept-rotate".to_owned()),
            );
        }
        let hop1 = PendingSignInPayload {
            kind: taken_hop0.kind,
            return_to: taken_hop0.return_to,
            audiences: taken_hop0.audiences,
            hop: taken_hop0.hop + 1,
            state: secret("synthetic-state-rotate-hop1"),
            nonce: secret("synthetic-nonce-rotate-hop1"),
            verifier: secret("synthetic-verifier-rotate-hop1"),
            person: completed.person,
            grants: completed.grants,
        };
        let second_hop =
            insert_checked_hop(&rotating_client, &rotating, &v1, &hop1, V2_KEY_VERSION).await;
        drop(rotating_client);

        // After v1 is retired, a v2-only replica takes hop 1 once with its
        // completed identity and grants.
        let mut v2_client = schema.connect().await;
        take_live_once(
            &mut v2_client,
            &v2,
            &second_hop,
            &hop1,
            "hop 1 sealed under v2",
        )
        .await;
        assert_eq!(count(&v2_client).await, 0);
        schema.drop().await;
    }

    #[tokio::test]
    async fn a_sweep_during_key_rotation_recovers_expired_payloads_under_both_keys_and_keeps_live_rows(
    ) {
        let schema = pending_schema().await;
        let mut client = schema.connect().await;
        let rows =
            seed_rotation_rows(&client, ["expired-v1", "expired-v2", "live-v1", "live-v2"]).await;

        let swept = ok(
            sweep_with_keys(&mut client, &rows.rotating, 10).await,
            "the rotation sweep commits",
        );
        let rendered = format!("{swept:?}");
        for tag in ["expired-v1", "expired-v2"] {
            assert_payload_hidden(rendered.as_bytes(), &payload(tag), "debug output");
        }
        assert_eq!(swept.unreadable, 0);
        assert_eq!(
            return_paths(&swept.payloads),
            [
                "/synthetic-return-expired-v1",
                "/synthetic-return-expired-v2"
            ]
        );
        for recovered in &swept.payloads {
            let tag = recovered.return_to.trim_start_matches("/synthetic-return-");
            assert_payload_eq(recovered, &payload(tag));
        }

        // Expired rows were deleted once: neither a repeat sweep nor takes find
        // them.
        let repeat = ok(
            sweep_with_keys(&mut client, &rows.rotating, 10).await,
            "a follow-up sweep commits",
        );
        assert!(repeat.payloads.is_empty());
        assert_eq!(repeat.unreadable, 0);
        assert_take_missing(&mut client, &rows.rotating, &rows.expired).await;

        // Unrelated live sign-ins under both keys remain unchanged.
        assert_eq!(count(&client).await, 2);
        for ((flow_key, before), read_keys, tag, label) in [
            (&rows.live[0], &rows.rotating, "live-v1", "live v1 row"),
            (&rows.live[1], &rows.v2, "live-v2", "live v2 row"),
        ] {
            assert_sealed_unchanged(before, &stored(&client, flow_key).await, label);
            take_live_once(&mut client, read_keys, flow_key, &payload(tag), label).await;
        }
        assert_eq!(count(&client).await, 0);
        schema.drop().await;
    }

    #[tokio::test]
    async fn removing_previous_key_early_marks_v1_pending_rows_unreadable_without_changing_unrelated_live_rows(
    ) {
        let schema = pending_schema().await;
        let mut client = schema.connect().await;
        let rows = seed_rotation_rows(
            &client,
            [
                "early-exp-v1",
                "early-exp-v2",
                "early-live-v1",
                "early-live-v2",
            ],
        )
        .await;
        let (live_v1_taken, _) = seed_row(
            &client,
            &rows.v1,
            &payload("early-take"),
            V1_KEY_VERSION,
            false,
        )
        .await;

        // Taking a v1 row after retiring v1 deletes it once as Unreadable; a
        // replay is Missing.
        assert!(matches!(
            take_with_keys(&mut client, &rows.v2, &live_v1_taken).await,
            Ok(PendingTake::Unreadable)
        ));
        assert_take_missing(&mut client, &rows.v2, &[live_v1_taken]).await;

        // Sweeping with v2 only counts the expired v1 row as unreadable while
        // still recovering the expired v2 payload.
        let swept = ok(
            sweep_with_keys(&mut client, &rows.v2, 10).await,
            "the post-rotation sweep commits",
        );
        let rendered = format!("{swept:?}");
        for tag in ["early-exp-v1", "early-exp-v2"] {
            assert_payload_hidden(rendered.as_bytes(), &payload(tag), "debug output");
        }
        assert_eq!(swept.unreadable, 1);
        assert_eq!(
            return_paths(&swept.payloads),
            ["/synthetic-return-early-exp-v2"]
        );
        assert_payload_eq(&swept.payloads[0], &payload("early-exp-v2"));
        assert_take_missing(&mut client, &rows.v2, &rows.expired).await;

        // Unrelated live rows under both keys stay untouched, and restoring
        // previous makes the live v1 row readable again.
        assert_eq!(count(&client).await, 2);
        for ((flow_key, before), read_keys, tag, label) in [
            (
                &rows.live[0],
                &rows.rotating,
                "early-live-v1",
                "live v1 row",
            ),
            (&rows.live[1], &rows.v2, "early-live-v2", "live v2 row"),
        ] {
            assert_sealed_unchanged(before, &stored(&client, flow_key).await, label);
            assert_eq!(
                opened_return_to_with_keys(&client, read_keys, flow_key).await,
                format!("/synthetic-return-{tag}")
            );
        }
        schema.drop().await;
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Session admission in the PostgreSQL session store.
//!
//! Both the per-person limit (`MAXIMUM_SESSIONS_PER_PERSON`) and the store's
//! `maximum_sessions` cap count only live rows on the database's
//! `statement_timestamp()` clock (before `deadline`, and `last_seen` within
//! `idle_lifetime` plus the 60-second touch allowance). Over rows are left in
//! place for the sweep.
//!
//! Admission runs in one explicit transaction serialized by a per-schema
//! two-argument transaction advisory lock (`ADMISSION_LOCK_CLASS`), disjoint
//! from the one-argument renewal lock space as well as the migration and grant
//! lock classes:
//! 1. Acquire the per-schema admission advisory lock so concurrent sign-ins
//!    cannot observe stale counts and exceed either `MAXIMUM_SESSIONS_PER_PERSON`
//!    or `maximum_sessions`.
//! 2. Match the person's live rows under both configured sealing keys, order
//!    by `admitted`, and delete the oldest ones so at most
//!    `MAXIMUM_SESSIONS_PER_PERSON - 1` remain (`DELETE ... RETURNING`).
//! 3. Insert the new row sealed under the current key with the current
//!    `person_digest` and `last_seen = statement_timestamp()` only if an
//!    external session's deadline has not passed and the table's live rows
//!    after step 2 number fewer than `maximum_sessions`.
//! 4. On refusal, roll back so no live session is ended and return `Full`.
//! 5. On admission, open all evicted rows, remember the review bearer inside
//!    the same transaction when present, and commit. A failed commit still
//!    hands back the already-read replaced payloads so their refresh tokens
//!    are never dropped.

use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::Type;
use tokio_postgres::{Client, IsolationLevel};

use super::{idle_micros, opened_session, SweptSession};
use crate::store::MAXIMUM_SESSIONS_PER_PERSON;
use crate::store_payload::SessionPayload;
use crate::store_postgres::review;
use crate::store_seal::{seal, SealingKeys, Table};

/// Advisory lock class for session admission, in PostgreSQL's two-argument
/// advisory lock space (`pg_locks.objsubid = 2`), disjoint from the
/// one-argument renewal lock space as well as the migration and grant lock
/// classes. The second key is `pg_catalog.hashtext(pg_catalog.current_schema())`,
/// so schemas serialize independently.
const ADMISSION_LOCK_CLASS: i32 = 0x7365_7361; // "sesa"

/// Bounded wait for the per-schema admission advisory lock so a sign-in burst
/// or stalled admission cannot starve gateway check connections on the shared
/// 16-connection pool.
const ADMISSION_LOCK_TIMEOUT: &str = "3000ms";

const _: () = assert!(ADMISSION_LOCK_CLASS != 0x7365_736d); // "sesm" (MIGRATION_LOCK_CLASS)
const _: () = assert!(ADMISSION_LOCK_CLASS != 0x7365_7367); // "sesg" (GRANT_LOCK_CLASS)

/// One new session to admit into `sessions`, with its absolute deadline on the
/// database's clock.
pub(crate) struct NewSession<'a> {
    pub(crate) key: &'a [u8; 32],
    pub(crate) payload: &'a SessionPayload,
    pub(crate) deadline: OffsetDateTime,
}

impl std::fmt::Debug for NewSession<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NewSession")
            .field("payload", &self.payload)
            .finish_non_exhaustive()
    }
}

/// What admitting a new session answered.
#[derive(Debug)]
pub(crate) enum SessionInsert {
    /// The session is stored. Any live sessions of the same person ended to
    /// stay within `MAXIMUM_SESSIONS_PER_PERSON` are handed back so their
    /// refresh tokens can be revoked and their passes ended.
    Admitted {
        replaced: Vec<SweptSession>,
        /// How many evicted rows did not open or decode. Nothing else of them
        /// is kept.
        #[cfg_attr(not(all(test, feature = "postgres-test")), allow(dead_code))]
        unreadable: usize,
    },
    /// The session was not admitted: the store holds `maximum_sessions` live
    /// sessions even after making the person's own room, an external session's
    /// deadline had already passed, or the per-schema admission lock wait timed
    /// out. The transaction rolled back and no existing session was ended.
    Full,
}

/// Admitting a session failed or its commit result is unknown. Carries any
/// replaced sessions already read before a failed commit, so their refresh
/// tokens can still be revoked.
#[derive(Debug)]
pub(crate) struct SessionInsertError {
    pub(crate) replaced: Vec<SweptSession>,
}

/// Admits `session` into `sessions` in one explicit transaction using the
/// database's `statement_timestamp()` clock.
pub(crate) async fn insert_session(
    client: &mut Client,
    keys: &SealingKeys,
    session: NewSession<'_>,
    idle_lifetime: Duration,
    maximum_sessions: u32,
    review_audience: Option<&str>,
) -> Result<SessionInsert, SessionInsertError> {
    const _: () = assert!(MAXIMUM_SESSIONS_PER_PERSON >= 1);
    let unavailable = |replaced| SessionInsertError { replaced };
    let idle_micros = idle_micros(idle_lifetime).ok_or_else(|| unavailable(Vec::new()))?;
    let keep_per_person =
        i64::try_from(MAXIMUM_SESSIONS_PER_PERSON - 1).map_err(|_| unavailable(Vec::new()))?;
    let digests = keys
        .person_digests(&session.payload.issuer, &session.payload.subject)
        .map_err(|_| unavailable(Vec::new()))?;
    let plaintext = session
        .payload
        .encode()
        .map_err(|_| unavailable(Vec::new()))?;
    let sealed = seal(keys, Table::Sessions, session.key, &plaintext)
        .map_err(|_| unavailable(Vec::new()))?;
    let mut match_digests = Vec::with_capacity(2);
    match_digests.push(digests.current.as_slice());
    if let Some(previous) = &digests.previous {
        match_digests.push(previous.as_slice());
    }
    let review_bearer = review_audience.and_then(|audience| {
        session
            .payload
            .grants
            .iter()
            .find(|grant| grant.audience == audience)
            .map(|grant| {
                let digest: [u8; 32] = Sha256::digest(grant.access_token.as_bytes()).into();
                (digest, grant.expires_at)
            })
    });
    let deadline = SystemTime::from(session.deadline);

    // Pin READ COMMITTED so the admission count and eviction after the
    // advisory lock always observe rows committed by the previous holder, even
    // if a role or database defaults to REPEATABLE READ.
    let transaction = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .await
        .map_err(|_| unavailable(Vec::new()))?;
    // Bound the advisory-lock wait so a sign-in burst cannot exhaust the
    // shared pool, and serialize admission within this schema so concurrent
    // sign-ins cannot exceed either the per-person or global cap. Both calls
    // use typed execution so no named prepared statement is created.
    transaction
        .execute_typed(
            "SELECT set_config('lock_timeout', $1, true)",
            &[(&ADMISSION_LOCK_TIMEOUT, Type::TEXT)],
        )
        .await
        .map_err(|_| unavailable(Vec::new()))?;
    if let Err(error) = transaction
        .query_typed(
            "SELECT pg_catalog.pg_advisory_xact_lock( \
                 $1, COALESCE(pg_catalog.hashtext(pg_catalog.current_schema()), 0) \
             )",
            &[(&ADMISSION_LOCK_CLASS, Type::INT4)],
        )
        .await
    {
        if error.code() == Some(&SqlState::LOCK_NOT_AVAILABLE) {
            transaction
                .rollback()
                .await
                .map_err(|_| unavailable(Vec::new()))?;
            return Ok(SessionInsert::Full);
        }
        return Err(unavailable(Vec::new()));
    }
    let evicted_rows = transaction
        .query(
            "DELETE FROM sessions \
             WHERE session_key IN ( \
                 SELECT session_key \
                 FROM sessions \
                 WHERE (NOT $4 OR $5 > statement_timestamp()) \
                   AND person_digest = ANY($1::bytea[]) \
                   AND deadline > statement_timestamp() \
                   AND last_seen + $2::bigint * interval '1 microsecond' \
                       > statement_timestamp() \
                 ORDER BY admitted DESC \
                 OFFSET $3 \
             ) \
             RETURNING session_key, key_version, nonce, sealed",
            &[
                &match_digests,
                &idle_micros,
                &keep_per_person,
                &session.payload.external,
                &deadline,
            ],
        )
        .await
        .map_err(|_| unavailable(Vec::new()))?;

    let inserted = transaction
        .execute(
            "INSERT INTO sessions \
                 (session_key, person_digest, deadline, last_seen, \
                  key_version, nonce, sealed) \
             SELECT $1, $2, $3, statement_timestamp(), $4, $5, $6 \
             WHERE (NOT $7 OR $3 > statement_timestamp()) \
               AND (SELECT count(*) FROM sessions \
                    WHERE deadline > statement_timestamp() \
                      AND last_seen + $8::bigint * interval '1 microsecond' \
                          > statement_timestamp()) < $9",
            &[
                &session.key.as_slice(),
                &digests.current.as_slice(),
                &deadline,
                &i64::from(sealed.key_version),
                &sealed.nonce,
                &sealed.sealed,
                &session.payload.external,
                &idle_micros,
                &i64::from(maximum_sessions),
            ],
        )
        .await
        .map_err(|_| unavailable(Vec::new()))?;
    if inserted == 0 {
        transaction
            .rollback()
            .await
            .map_err(|_| unavailable(Vec::new()))?;
        return Ok(SessionInsert::Full);
    }
    if inserted != 1 {
        return Err(unavailable(Vec::new()));
    }

    let mut replaced = Vec::with_capacity(evicted_rows.len());
    let mut unreadable = 0;
    for row in &evicted_rows {
        match opened_session(keys, row, 0) {
            Some(evicted) => replaced.push(evicted),
            None => unreadable += 1,
        }
    }
    if let Some((bearer_digest, expires_at)) = review_bearer {
        review::remember_review_bearer(&transaction, &bearer_digest, session.key, expires_at)
            .await
            .map_err(|_| unavailable(Vec::new()))?;
    }
    match transaction.commit().await {
        Ok(()) => Ok(SessionInsert::Admitted {
            replaced,
            unreadable,
        }),
        Err(_) => Err(unavailable(replaced)),
    }
}

#[cfg(all(test, feature = "postgres-test"))]
pub(in crate::store_postgres) mod tests {
    use std::time::SystemTime;

    use sha2::{Digest, Sha256};
    use time::OffsetDateTime;
    use tokio_postgres::Client;
    use zeroize::Zeroizing;

    use super::super::tests::{
        change, lost_connection, payload, refresh_token, rows, secret, sessions_schema,
        store_payload, v1_v2_rotation_keys, IDLE,
    };
    use super::super::{
        insert_session, read_session, NewSession, ReadSession, SessionInsert, SessionInsertError,
        SweptSession,
    };
    use crate::store::MAXIMUM_SESSIONS_PER_PERSON;
    use crate::store_payload::{GrantPayload, SessionPayload};
    use crate::store_postgres::absolute_time;
    use crate::store_postgres::review::{self, ReviewFound};
    use crate::store_postgres::tests::{
        assert_unreadable_read_log, capture_store_logs, guarded, hold_renewal_lock, is_free, keys,
        ok, refuse_commits, Named, Scratch,
    };
    use crate::store_seal::{SealingKey, SealingKeys, NONCE_BYTES};

    pub(in crate::store_postgres) const ISSUER: &str = "https://issuer.example";
    pub(in crate::store_postgres) const REVIEW_AUDIENCE: &str = "alpha-casework";

    fn person_payload(issuer: &str, subject: &str, tag: &str) -> SessionPayload {
        let mut session = payload(tag);
        session.issuer = issuer.to_owned();
        session.subject = subject.to_owned();
        session.acting_for = None;
        session
    }

    pub(in crate::store_postgres) fn person_payload_with_review(
        issuer: &str,
        subject: &str,
        tag: &str,
        review_expires_at: OffsetDateTime,
    ) -> SessionPayload {
        let mut session = person_payload(issuer, subject, tag);
        session.grants.push(GrantPayload {
            audience: REVIEW_AUDIENCE.to_owned(),
            access_token: secret(&format!("synthetic-review-access-{tag}")),
            expires_at: review_expires_at,
            issued_at: review_expires_at - time::Duration::hours(1),
            refresh_token: Some(secret(&format!("synthetic-review-refresh-{tag}"))),
        });
        session
    }

    pub(in crate::store_postgres) fn bearer_digest(token: &str) -> [u8; 32] {
        Sha256::digest(token.as_bytes()).into()
    }

    fn contains(haystack: &[u8], needle: &str) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
    }

    fn max_per_person_u32() -> u32 {
        ok(
            u32::try_from(MAXIMUM_SESSIONS_PER_PERSON),
            "MAXIMUM_SESSIONS_PER_PERSON fits u32",
        )
    }

    async fn db_statement_time(client: &Client) -> OffsetDateTime {
        let row = ok(
            guarded(
                client.query_one("SELECT statement_timestamp()", &[]),
                "read statement_timestamp in time",
            )
            .await,
            "read statement_timestamp",
        );
        let at: SystemTime = row.get(0);
        ok(absolute_time(at), "statement_timestamp is in range")
    }

    struct Fixture {
        schema: Scratch,
        client: Client,
        keys: SealingKeys,
        named: Named,
        deadline: OffsetDateTime,
        cap: u32,
    }

    impl Fixture {
        async fn new(names: &[&'static str], cap: u32) -> Self {
            Self::with_keys(names, keys(), cap).await
        }

        async fn with_keys(names: &[&'static str], keys: SealingKeys, cap: u32) -> Self {
            let schema = sessions_schema().await;
            let client = schema.connect().await;
            let deadline = review::tests::from_database_now(&client, 3_600).await;
            Self {
                schema,
                client,
                keys,
                named: Named::new(names),
                deadline,
                cap,
            }
        }

        async fn drop(self) {
            self.schema.drop().await;
        }

        async fn seed_person(&self, subject: &str, tag: &str, deadline: i64, last_seen: i64) {
            let p = person_payload(ISSUER, subject, tag);
            store_payload(
                &self.client,
                &self.keys,
                &self.named.get(tag),
                &p,
                deadline,
                last_seen,
            )
            .await;
        }

        async fn admit_at(
            &mut self,
            tag: &str,
            session_payload: &SessionPayload,
            deadline: OffsetDateTime,
            review_audience: Option<&str>,
        ) -> Result<SessionInsert, SessionInsertError> {
            let key = self.named.get(tag);
            let (answer, _, events) = capture_store_logs(guarded(
                insert_session(
                    &mut self.client,
                    &self.keys,
                    NewSession {
                        key: &key,
                        payload: session_payload,
                        deadline,
                    },
                    IDLE,
                    self.cap,
                    review_audience,
                ),
                "insert session in time",
            ))
            .await;
            assert!(events.is_empty(), "admission must not emit store logs");
            answer
        }

        fn assert_admitted(
            &self,
            answer: Result<SessionInsert, SessionInsertError>,
            expected: &[&str],
        ) {
            match ok(answer, "session admitted") {
                SessionInsert::Admitted {
                    replaced,
                    unreadable,
                } => {
                    assert_eq!(unreadable, 0);
                    let mut names: Vec<_> = replaced
                        .iter()
                        .map(|session| {
                            let name = self.named.name(&session.key);
                            assert_eq!(
                                refresh_token(&session.payload),
                                Some(format!("synthetic-refresh-{name}").as_str()),
                                "replaced session {name} carries its refresh token"
                            );
                            name
                        })
                        .collect();
                    names.sort_unstable();
                    let mut expected_sorted = expected.to_vec();
                    expected_sorted.sort_unstable();
                    assert_eq!(names, expected_sorted);
                }
                SessionInsert::Full => panic!("expected Admitted, got Full"),
            }
        }

        async fn admit_payload(
            &mut self,
            tag: &str,
            session_payload: &SessionPayload,
            review_audience: Option<&str>,
            expected_replaced: &[&str],
        ) {
            let answer = self
                .admit_at(tag, session_payload, self.deadline, review_audience)
                .await;
            self.assert_admitted(answer, expected_replaced);
        }

        async fn admit_person(&mut self, subject: &str, tag: &str, expected_replaced: &[&str]) {
            let p = person_payload(ISSUER, subject, tag);
            self.admit_payload(tag, &p, None, expected_replaced).await;
        }

        async fn admit_person_full(&mut self, subject: &str, tag: &str) {
            let p = person_payload(ISSUER, subject, tag);
            assert!(matches!(
                self.admit_at(tag, &p, self.deadline, None).await,
                Ok(SessionInsert::Full)
            ));
        }

        async fn read_live(&mut self, tag: &str) -> ReadSession {
            let key = self.named.get(tag);
            let read_back = ok(
                guarded(
                    read_session(&mut self.client, &self.keys, &key, IDLE, false),
                    "read session in time",
                )
                .await,
                "read session",
            );
            *ok(read_back.session.ok_or(()), "session is live")
        }

        async fn assert_live(&mut self, tags: &[&str]) {
            for tag in tags {
                let session = self.read_live(tag).await;
                assert_eq!(
                    refresh_token(&session.payload),
                    Some(format!("synthetic-refresh-{tag}").as_str())
                );
            }
        }

        async fn review_found(&mut self, token: &str) -> ReviewFound {
            ok(
                guarded(
                    review::review_read(
                        &mut self.client,
                        &self.keys,
                        &bearer_digest(token),
                        Some(REVIEW_AUDIENCE),
                        IDLE,
                    ),
                    "review_read in time",
                )
                .await,
                "review_read",
            )
            .found
        }

        async fn admitted_id(&self, tag: &str) -> i64 {
            let key = self.named.get(tag);
            ok(
                guarded(
                    self.client.query_one(
                        "SELECT admitted FROM sessions WHERE session_key = $1",
                        &[&key.as_slice()],
                    ),
                    "read admitted identity in time",
                )
                .await,
                "read admitted identity",
            )
            .get(0)
        }
    }

    #[test]
    fn admission_types_redact_secrets_and_keys_in_debug() {
        let key = [0xcd; 32];
        let session_payload = payload("debug");
        let new_session = NewSession {
            key: &key,
            payload: &session_payload,
            deadline: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_765_003_600),
        };
        let admitted = SessionInsert::Admitted {
            replaced: vec![SweptSession {
                key: [0xab; 32],
                payload: payload("debug"),
            }],
            unreadable: 0,
        };
        let full = SessionInsert::Full;
        let failed = SessionInsertError {
            replaced: vec![SweptSession {
                key: [0xef; 32],
                payload: payload("debug"),
            }],
        };
        for rendered in [
            format!("{new_session:?}"),
            format!("{admitted:?}"),
            format!("{full:?}"),
            format!("{failed:?}"),
        ] {
            for forbidden in [
                "synthetic-access-debug",
                "synthetic-refresh-debug",
                "synthetic-subject-debug",
                "synthetic-issuer-debug",
                "synthetic-register-debug",
                "synthetic-party-debug",
                "171, 171",
                "205, 205",
                "239, 239",
            ] {
                assert!(
                    !rendered.contains(forbidden),
                    "admission Debug output must not contain {forbidden}: {rendered}"
                );
            }
        }
    }

    #[tokio::test]
    async fn basic_admission_round_trips_seal_columns_and_review_bearer() {
        let mut f = Fixture::new(&["first", "second"], 5).await;
        let first_key = f.named.get("first");
        let second_key = f.named.get("second");
        let review_exp = review::tests::from_database_now(&f.client, 1_200).await;

        let mut first_payload = person_payload_with_review(ISSUER, "alice", "first", review_exp);
        first_payload.claims.insert(
            "role".to_owned(),
            serde_json::Value::String("synthetic-claim-first".to_owned()),
        );

        let before_db = db_statement_time(&f.client).await;
        f.admit_payload("first", &first_payload, Some(REVIEW_AUDIENCE), &[])
            .await;
        let after_db = db_statement_time(&f.client).await;

        let row = ok(
            guarded(
                f.client.query_one(
                    "SELECT person_digest, admitted, deadline, last_seen, \
                            renew_failures, renew_retry_at, key_version, nonce, sealed \
                     FROM sessions WHERE session_key = $1",
                    &[&first_key.as_slice()],
                ),
                "read admitted row in time",
            )
            .await,
            "read admitted row",
        );
        let stored_digest: Vec<u8> = row.get(0);
        let first_admitted: i64 = row.get(1);
        let stored_deadline = ok(
            absolute_time(row.get::<_, SystemTime>(2)),
            "stored deadline in range",
        );
        let stored_last_seen = ok(
            absolute_time(row.get::<_, SystemTime>(3)),
            "stored last_seen in range",
        );
        let renew_failures: i32 = row.get(4);
        let renew_retry_at: Option<SystemTime> = row.get(5);
        let key_version: i64 = row.get(6);
        let nonce: Vec<u8> = row.get(7);
        let sealed: Vec<u8> = row.get(8);

        let expected_digest = ok(
            f.keys
                .person_digests(&first_payload.issuer, &first_payload.subject),
            "compute expected digest",
        )
        .current;
        assert_eq!(stored_digest.as_slice(), expected_digest.as_slice());
        assert!(first_admitted > 0);
        assert_eq!(stored_deadline, f.deadline);
        assert!(stored_last_seen >= before_db && stored_last_seen <= after_db);
        assert_eq!(renew_failures, 0);
        assert!(renew_retry_at.is_none());
        assert_eq!(key_version, 7);
        assert_eq!(nonce.len(), NONCE_BYTES);
        for clear in [
            ISSUER,
            "alice",
            "synthetic-access-first",
            "synthetic-refresh-first",
            "synthetic-review-access-first",
            "synthetic-review-refresh-first",
            "synthetic-claim-first",
        ] {
            assert!(!contains(&sealed, clear), "stored seal leaked {clear}");
        }

        // Round-trip through read_session and review_read.
        let session = f.read_live("first").await;
        assert_eq!(session.payload.kind, first_payload.kind);
        assert_eq!(session.payload.issuer, first_payload.issuer);
        assert_eq!(session.payload.subject, first_payload.subject);
        assert_eq!(session.payload.external, first_payload.external);
        assert_eq!(session.payload.claims, first_payload.claims);
        assert_eq!(session.payload.grants.len(), 2);
        assert_eq!(
            refresh_token(&session.payload),
            Some("synthetic-refresh-first")
        );

        assert!(matches!(
            f.review_found("synthetic-review-access-first").await,
            ReviewFound::One(found) if found.key == first_key
        ));

        // A session without a review grant writes no review_tokens row and gets
        // a strictly greater `admitted` identity value.
        let second_payload = person_payload(ISSUER, "bob", "second");
        f.admit_payload("second", &second_payload, Some(REVIEW_AUDIENCE), &[])
            .await;
        let second_admitted: i64 = ok(
            guarded(
                f.client.query_one(
                    "SELECT admitted FROM sessions WHERE session_key = $1",
                    &[&second_key.as_slice()],
                ),
                "read second admitted in time",
            )
            .await,
            "read second admitted",
        )
        .get(0);
        assert!(second_admitted > first_admitted);
        let review_count: i64 = ok(
            guarded(
                f.client.query_one(
                    "SELECT count(*) FROM review_tokens WHERE session_key = $1",
                    &[&second_key.as_slice()],
                ),
                "count second review tokens in time",
            )
            .await,
            "count second review tokens",
        )
        .get(0);
        assert_eq!(review_count, 0);
        f.drop().await;
    }

    #[tokio::test]
    async fn fourth_sign_in_replaces_oldest_live_session_including_on_a_full_store() {
        let mut f = Fixture::new(
            &["a0", "a1", "a2", "a3", "a4", "b0", "c0"],
            max_per_person_u32() + 1,
        )
        .await;
        let review_exp = review::tests::from_database_now(&f.client, 1_200).await;

        // Fill Alice's share (3) with a review bearer on a0, plus Bob (1),
        // filling the store to 4/4.
        let a0 = person_payload_with_review(ISSUER, "alice", "a0", review_exp);
        f.admit_payload("a0", &a0, Some(REVIEW_AUDIENCE), &[]).await;
        for tag in ["a1", "a2"] {
            let p = person_payload(ISSUER, "alice", tag);
            f.admit_payload(tag, &p, Some(REVIEW_AUDIENCE), &[]).await;
        }
        f.admit_person("bob", "b0", &[]).await;

        // A third person is refused at full store without affecting live rows.
        f.admit_person_full("charlie", "c0").await;

        // Alice's 4th sign-in still succeeds at full store while another
        // connection holds `a0`'s renewal advisory lock, replacing her oldest
        // live session (`a0`) and cascading its `review_tokens` row without
        // waiting on the lock.
        let mut lock_holder = f.schema.connect().await;
        let a0_key = f.named.get("a0");
        let held = hold_renewal_lock(&mut lock_holder, &f.client, &a0_key).await;

        f.admit_person("alice", "a3", &["a0"]).await;
        assert!(
            !is_free(&f.client, &a0_key).await,
            "renewal advisory lock stays held after oldest-session eviction"
        );
        assert_eq!(
            rows(&f.client, &f.named)
                .await
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec!["a1", "a2", "a3", "b0"]
        );
        assert!(matches!(
            f.review_found("synthetic-review-access-a0").await,
            ReviewFound::Missing
        ));

        ok(
            guarded(held.commit(), "release renewal lock in time").await,
            "release renewal lock",
        );
        assert!(
            is_free(&f.client, &a0_key).await,
            "renewal advisory lock is released"
        );

        // Alice's 5th sign-in replaces `a1` (next oldest by `admitted`).
        f.admit_person("alice", "a4", &["a1"]).await;
        f.assert_live(&["a2", "a3", "a4", "b0"]).await;
        f.drop().await;
    }

    #[tokio::test]
    async fn refused_full_store_rolls_back_without_evicting_or_returning_replaced() {
        let mut f = Fixture::new(
            &["a0", "a1", "a2", "a3", "b0", "c0"],
            max_per_person_u32() + 1,
        )
        .await;
        let review_exp = review::tests::from_database_now(&f.client, 1_200).await;

        // Seed 3 live sessions for Alice (with a review bearer on a0) plus 1
        // for Bob = 4 live rows total.
        let a0 = person_payload_with_review(ISSUER, "alice", "a0", review_exp);
        store_payload(&f.client, &f.keys, &f.named.get("a0"), &a0, 3_600, -10).await;
        review::tests::remember(
            &mut f.client,
            &bearer_digest("synthetic-review-access-a0"),
            &f.named.get("a0"),
            review_exp,
        )
        .await;
        for (subject, tag) in [("alice", "a1"), ("alice", "a2"), ("bob", "b0")] {
            f.seed_person(subject, tag, 3_600, -10).await;
        }
        let before = rows(&f.client, &f.named).await;

        // Another person signing into a full store (4/4) is refused and
        // changes nothing.
        f.admit_person_full("charlie", "c0").await;
        assert_eq!(rows(&f.client, &f.named).await, before);

        // Alice at her share (3) signing into an over-full store (4 live rows
        // with cap 3, so even removing a0 leaves 3 >= 3) rolls back step 1:
        // answers Full with no replaced sessions returned and leaves a0 and
        // its review_tokens row untouched.
        f.cap = max_per_person_u32();
        f.admit_person_full("alice", "a3").await;
        assert_eq!(rows(&f.client, &f.named).await, before);
        f.assert_live(&["a0"]).await;
        assert!(matches!(
            f.review_found("synthetic-review-access-a0").await,
            ReviewFound::One(found) if found.key == f.named.get("a0")
        ));
        f.drop().await;
    }

    #[tokio::test]
    async fn expired_and_idle_rows_make_room_without_being_removed() {
        let mut f = Fixture::new(
            &[
                "a_expired",
                "a_idle_over",
                "a_live_1",
                "a_live_allowance",
                "a_live_3",
                "a_live_4",
                "b_expired",
                "b_idle_over",
                "b_new",
            ],
            max_per_person_u32(),
        )
        .await;
        let idle = i64::try_from(IDLE.as_secs()).unwrap_or(i64::MAX);

        // Seed over rows (expired by deadline and idle beyond IDLE + 60s) for
        // Alice and Bob, plus 2 live rows for Alice (one past IDLE but within
        // the 60s touch allowance, so still live).
        for (tag, subject, row_deadline, last_seen) in [
            ("a_expired", "alice", -60, 0),
            ("a_idle_over", "alice", 3_600, -idle - 90),
            ("a_live_1", "alice", 3_600, -30),
            ("a_live_allowance", "alice", 3_600, -idle - 30),
            ("b_expired", "bob", -60, 0),
            ("b_idle_over", "bob", 3_600, -idle - 90),
        ] {
            f.seed_person(subject, tag, row_deadline, last_seen).await;
        }
        let before = rows(&f.client, &f.named).await;

        // With maximum_sessions = 3, there are 6 total rows but only 2 live
        // rows: Alice's 3rd live session is admitted with no eviction, and all
        // 4 over rows remain untouched in place for the sweep.
        f.admit_person("alice", "a_live_3", &[]).await;
        let after_third = rows(&f.client, &f.named).await;
        for kept in [
            "a_expired",
            "a_idle_over",
            "a_live_1",
            "a_live_allowance",
            "b_expired",
            "b_idle_over",
        ] {
            assert_eq!(after_third[kept], before[kept], "{kept} stayed untouched");
        }
        assert!(after_third.contains_key("a_live_3"));

        // Now 3 live rows fill the cap of 3 (including `a_live_allowance`), so
        // Bob is refused while all over rows stay untouched.
        f.admit_person_full("bob", "b_new").await;

        // Alice's 4th live session evicts her oldest live row (`a_live_1`),
        // leaving all 4 over rows untouched.
        f.admit_person("alice", "a_live_4", &["a_live_1"]).await;
        let after_fourth = rows(&f.client, &f.named).await;
        assert!(!after_fourth.contains_key("a_live_1"));
        for over in ["a_expired", "a_idle_over", "b_expired", "b_idle_over"] {
            assert_eq!(after_fourth[over], before[over], "{over} stayed in place");
        }
        f.assert_live(&["a_live_allowance", "a_live_3", "a_live_4"])
            .await;
        f.drop().await;
    }

    #[tokio::test]
    async fn separate_people_by_subject_or_issuer_have_independent_shares() {
        let mut f = Fixture::new(
            &["a0", "a1", "a2", "other_issuer", "other_subject"],
            max_per_person_u32() * 3,
        )
        .await;

        for (issuer, subject, tag) in [
            ("https://one.example", "alice", "a0"),
            ("https://one.example", "alice", "a1"),
            ("https://one.example", "alice", "a2"),
            // Same subject at another issuer is a distinct person.
            ("https://two.example", "alice", "other_issuer"),
            // Different subject at the same issuer is a distinct person.
            ("https://one.example", "bob", "other_subject"),
        ] {
            let p = person_payload(issuer, subject, tag);
            f.admit_payload(tag, &p, None, &[]).await;
        }

        f.assert_live(&["a0", "a1", "a2", "other_issuer", "other_subject"])
            .await;
        f.drop().await;
    }

    #[tokio::test]
    async fn external_session_past_db_deadline_is_refused_without_evicting() {
        let mut f = Fixture::new(&["a0", "a1", "a2", "ext_expired", "ext_live"], 10).await;

        for tag in ["a0", "a1", "a2"] {
            f.seed_person("alice", tag, 3_600, -10).await;
        }
        let before = rows(&f.client, &f.named).await;

        let mut ext_expired = person_payload(ISSUER, "alice", "ext_expired");
        ext_expired.external = true;
        let past_deadline = review::tests::from_database_now(&f.client, -1).await;
        assert!(matches!(
            f.admit_at("ext_expired", &ext_expired, past_deadline, None)
                .await,
            Ok(SessionInsert::Full)
        ));
        assert_eq!(rows(&f.client, &f.named).await, before);

        let mut ext_live = person_payload(ISSUER, "alice", "ext_live");
        ext_live.external = true;
        let future_deadline = review::tests::from_database_now(&f.client, 600).await;
        let answer = f
            .admit_at("ext_live", &ext_live, future_deadline, None)
            .await;
        f.assert_admitted(answer, &["a0"]);
        let session = f.read_live("ext_live").await;
        assert!(session.payload.external);
        f.drop().await;
    }

    #[tokio::test]
    async fn the_per_person_limit_counts_sessions_sealed_under_both_keys() {
        let (v1_only, rotated, _) = v1_v2_rotation_keys();
        let mut f = Fixture::with_keys(&["a0_v1", "a1_v1", "a2_v2", "a3_v2"], rotated, 10).await;

        for tag in ["a0_v1", "a1_v1"] {
            let p = person_payload(ISSUER, "alice", tag);
            store_payload(&f.client, &v1_only, &f.named.get(tag), &p, 3_600, -10).await;
        }

        // Third session under rotated keys is admitted with v2 seal and v2 digest.
        f.admit_person("alice", "a2_v2", &[]).await;
        let row = ok(
            guarded(
                f.client.query_one(
                    "SELECT person_digest, key_version FROM sessions WHERE session_key = $1",
                    &[&f.named.get("a2_v2").as_slice()],
                ),
                "read v2 metadata in time",
            )
            .await,
            "read v2 metadata",
        );
        let expected_v2_digest =
            ok(f.keys.person_digests(ISSUER, "alice"), "compute v2 digest").current;
        assert_eq!(
            row.get::<_, Vec<u8>>(0).as_slice(),
            expected_v2_digest.as_slice()
        );
        assert_eq!(row.get::<_, i64>(1), 2);

        // Fourth session counts both v1 and v2 rows together and evicts the
        // oldest (`a0_v1`), returning its opened payload.
        f.admit_person("alice", "a3_v2", &["a0_v1"]).await;
        assert_eq!(
            rows(&f.client, &f.named)
                .await
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec!["a1_v1", "a2_v2", "a3_v2"]
        );
        f.assert_live(&["a1_v1", "a2_v2", "a3_v2"]).await;
        f.drop().await;
    }

    #[tokio::test]
    async fn commit_failure_after_eviction_returns_replaced_payloads_for_revocation() {
        let mut f = Fixture::new(&["a0", "a1", "a2", "a3"], 10).await;

        for tag in ["a0", "a1", "a2"] {
            f.seed_person("alice", tag, 3_600, -10).await;
        }
        let before = rows(&f.client, &f.named).await;
        refuse_commits(&f.client, &f.schema, "sessions").await;

        let a3 = person_payload(ISSUER, "alice", "a3");
        match f.admit_at("a3", &a3, f.deadline, None).await {
            Err(SessionInsertError { replaced }) => {
                assert_eq!(replaced.len(), 1);
                assert_eq!(f.named.name(&replaced[0].key), "a0");
                assert_eq!(
                    refresh_token(&replaced[0].payload),
                    Some("synthetic-refresh-a0")
                );
            }
            Ok(other) => panic!("expected Err(SessionInsertError), got {other:?}"),
        }
        assert_eq!(rows(&f.client, &f.named).await, before);
        f.drop().await;
    }

    #[tokio::test]
    async fn live_unreadable_row_counts_against_store_cap() {
        let mut f = Fixture::new(
            &[
                "retired_key",
                "tampered",
                "alice_new",
                "bob_new",
                "charlie_new",
            ],
            2,
        )
        .await;
        let retired = ok(
            SealingKeys::new(SealingKey::new(99, Zeroizing::new([0x99; 32])), None),
            "retired key",
        );

        // Seed two live unreadable rows: one sealed under an unconfigured key
        // version (as after removing `previous` too early) and one whose seal
        // bytes do not authenticate.
        let retired_payload = person_payload(ISSUER, "alice", "retired_key");
        store_payload(
            &f.client,
            &retired,
            &f.named.get("retired_key"),
            &retired_payload,
            3_600,
            -10,
        )
        .await;
        f.seed_person("bob", "tampered", 3_600, -10).await;
        change(
            &f.client,
            &f.named.get("tampered"),
            "sealed = set_byte(sealed, 0, get_byte(sealed, 0) # 1)",
            None,
        )
        .await;
        let before = rows(&f.client, &f.named).await;

        // Both rows are treated as absent on read and kept in place (A2).
        for tag in ["retired_key", "tampered"] {
            let key = f.named.get(tag);
            let (read_back, _, events) = capture_store_logs(guarded(
                read_session(&mut f.client, &f.keys, &key, IDLE, false),
                "read unreadable session in time",
            ))
            .await;
            let read_back = ok(read_back, "read unreadable session");
            assert!(read_back.session.is_none());
            assert!(read_back.ended.is_none());
            assert_eq!(read_back.unreadable, 1);
            assert_unreadable_read_log(&events);
        }

        // Both live unreadable rows count against `maximum_sessions = 2`, so
        // new sign-ins are refused as Full and both rows stay untouched.
        f.admit_person_full("alice", "alice_new").await;
        f.admit_person_full("bob", "bob_new").await;
        assert_eq!(rows(&f.client, &f.named).await, before);

        // Once one unreadable row is over, only the remaining live unreadable
        // row counts: one new sign-in fits, and the next hits the cap again.
        change(
            &f.client,
            &f.named.get("retired_key"),
            "deadline = now() - interval '60 seconds'",
            None,
        )
        .await;
        f.admit_person("bob", "bob_new", &[]).await;
        f.admit_person_full("charlie", "charlie_new").await;

        let after = rows(&f.client, &f.named).await;
        assert_eq!(
            after.keys().copied().collect::<Vec<_>>(),
            vec!["bob_new", "retired_key", "tampered"]
        );
        assert_eq!(after["tampered"], before["tampered"]);
        f.assert_live(&["bob_new"]).await;
        f.drop().await;
    }

    #[tokio::test]
    async fn lost_connection_returns_error_not_full() {
        let mut f = Fixture::new(&["a0", "a1", "a2", "a3"], max_per_person_u32()).await;
        for tag in ["a0", "a1", "a2"] {
            f.seed_person("alice", tag, 3_600, -10).await;
        }
        let before = rows(&f.client, &f.named).await;

        let lost = lost_connection(&f.schema).await;
        let healthy = std::mem::replace(&mut f.client, lost);
        let a3 = person_payload(ISSUER, "alice", "a3");
        let answer = f.admit_at("a3", &a3, f.deadline, None).await;
        f.client = healthy;

        match answer {
            Err(SessionInsertError { replaced }) => assert!(replaced.is_empty()),
            Ok(other) => panic!("expected Err(SessionInsertError), got {other:?}"),
        }
        assert_eq!(rows(&f.client, &f.named).await, before);
        f.drop().await;
    }

    #[tokio::test]
    async fn review_write_failure_after_eviction_rolls_back_and_later_sign_in_evicts_oldest_across_gap(
    ) {
        let mut f = Fixture::new(
            &["a0", "a1", "a2", "a3_fail", "a4", "a5"],
            max_per_person_u32(),
        )
        .await;
        let review_exp = review::tests::from_database_now(&f.client, 1_200).await;

        let a0 = person_payload_with_review(ISSUER, "alice", "a0", review_exp);
        f.admit_payload("a0", &a0, Some(REVIEW_AUDIENCE), &[]).await;
        f.admit_person("alice", "a1", &[]).await;
        f.admit_person("alice", "a2", &[]).await;

        let a2_admitted = f.admitted_id("a2").await;
        let before = rows(&f.client, &f.named).await;

        // Fail `review_tokens` writes inside the admission transaction, after
        // step 1 evicts `a0` and step 2 inserts `a3_fail` (allocating an
        // `admitted` identity value that rollback does not reclaim).
        ok(
            guarded(
                f.client.batch_execute(&format!(
                    "CREATE FUNCTION {name}.refuse_review_insert() RETURNS trigger \
                     LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic review refusal'; END $$; \
                     CREATE TRIGGER refuse_review_insert BEFORE INSERT ON {name}.review_tokens \
                     FOR EACH ROW EXECUTE FUNCTION {name}.refuse_review_insert()",
                    name = f.schema.name
                )),
                "install review insert refusal trigger in time",
            )
            .await,
            "install review insert refusal trigger",
        );

        let a3_fail = person_payload_with_review(ISSUER, "alice", "a3_fail", review_exp);
        match f
            .admit_at("a3_fail", &a3_fail, f.deadline, Some(REVIEW_AUDIENCE))
            .await
        {
            Err(SessionInsertError { replaced }) => assert!(replaced.is_empty()),
            Ok(other) => panic!("expected Err(SessionInsertError), got {other:?}"),
        }

        // The whole admission rolled back: no replacements were handed back,
        // former sessions and `a0`'s review entry are unchanged, and `a3_fail`
        // left neither a session nor a review entry.
        assert_eq!(rows(&f.client, &f.named).await, before);
        f.assert_live(&["a0", "a1", "a2"]).await;
        assert!(matches!(
            f.review_found("synthetic-review-access-a0").await,
            ReviewFound::One(found) if found.key == f.named.get("a0")
        ));
        assert!(matches!(
            f.review_found("synthetic-review-access-a3_fail").await,
            ReviewFound::Missing
        ));

        ok(
            guarded(
                f.client.batch_execute(&format!(
                    "DROP TRIGGER refuse_review_insert ON {name}.review_tokens",
                    name = f.schema.name
                )),
                "drop review insert refusal trigger in time",
            )
            .await,
            "drop review insert refusal trigger",
        );

        // The rolled-back insert left a real `admitted` identity gap; later
        // sign-ins still evict oldest-first (`a0`, then `a1`) across the gap.
        let a4 = person_payload_with_review(ISSUER, "alice", "a4", review_exp);
        f.admit_payload("a4", &a4, Some(REVIEW_AUDIENCE), &["a0"])
            .await;
        let a4_admitted = f.admitted_id("a4").await;
        assert!(
            a4_admitted > a2_admitted + 1,
            "rolled-back insert must leave a real admitted identity gap"
        );
        assert!(matches!(
            f.review_found("synthetic-review-access-a0").await,
            ReviewFound::Missing
        ));
        assert!(matches!(
            f.review_found("synthetic-review-access-a4").await,
            ReviewFound::One(found) if found.key == f.named.get("a4")
        ));

        f.admit_person("alice", "a5", &["a1"]).await;
        assert_eq!(
            rows(&f.client, &f.named)
                .await
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec!["a2", "a4", "a5"]
        );
        f.assert_live(&["a2", "a4", "a5"]).await;
        f.drop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_same_person_sign_ins_never_exceed_per_person_cap() {
        use std::collections::BTreeSet;
        use std::sync::Arc;
        use tokio::sync::Barrier;

        const CONCURRENT: usize = 6;
        const ROUNDS: usize = 6;

        for round in 0..ROUNDS {
            let schema = sessions_schema().await;
            let verifier = schema.connect().await;
            let deadline = review::tests::from_database_now(&verifier, 3_600).await;
            let cap = max_per_person_u32() * 4;
            let start = Arc::new(Barrier::new(CONCURRENT));
            let mut tasks = Vec::with_capacity(CONCURRENT);
            let mut all_keys = BTreeSet::new();

            for index in 0..CONCURRENT {
                let mut client = schema.connect().await;
                let key = crate::store_postgres::tests::fresh_key();
                all_keys.insert(key);
                let session_payload =
                    person_payload(ISSUER, "alice", &format!("r{round}-s{index}"));
                let start = Arc::clone(&start);
                tasks.push(tokio::spawn(async move {
                    let keys = keys();
                    start.wait().await;
                    guarded(
                        insert_session(
                            &mut client,
                            &keys,
                            NewSession {
                                key: &key,
                                payload: &session_payload,
                                deadline,
                            },
                            IDLE,
                            cap,
                            None,
                        ),
                        "concurrent per-person admission completes in time",
                    )
                    .await
                }));
            }

            let mut evicted_keys = Vec::new();
            for task in tasks {
                let outcome = ok(
                    ok(task.await, "join concurrent per-person admission"),
                    "per-person admission succeeds",
                );
                match outcome {
                    SessionInsert::Admitted {
                        replaced,
                        unreadable,
                    } => {
                        assert_eq!(unreadable, 0);
                        for session in replaced {
                            evicted_keys.push(session.key);
                        }
                    }
                    SessionInsert::Full => {
                        panic!("round {round}: unexpected Full under generous global cap");
                    }
                }
            }

            let stored_rows = ok(
                guarded(
                    verifier.query("SELECT session_key FROM sessions", &[]),
                    "list sessions after concurrent per-person sign-ins",
                )
                .await,
                "list sessions",
            );
            let stored_keys: BTreeSet<[u8; 32]> = stored_rows
                .iter()
                .map(|row| {
                    let bytes: &[u8] = row.get(0);
                    ok(<[u8; 32]>::try_from(bytes), "32-byte session_key")
                })
                .collect();
            let unique_evicted: BTreeSet<[u8; 32]> = evicted_keys.iter().copied().collect();

            assert_eq!(
                stored_keys.len(),
                MAXIMUM_SESSIONS_PER_PERSON,
                "round {round}: concurrent sign-ins must never exceed MAXIMUM_SESSIONS_PER_PERSON"
            );
            assert_eq!(
                evicted_keys.len(),
                CONCURRENT - MAXIMUM_SESSIONS_PER_PERSON,
                "round {round}: every excess session must be evicted exactly once"
            );
            assert_eq!(
                unique_evicted.len(),
                evicted_keys.len(),
                "round {round}: evicted session keys must be distinct"
            );
            assert!(
                stored_keys.is_disjoint(&unique_evicted),
                "round {round}: evicted sessions must no longer be stored"
            );
            assert_eq!(
                stored_keys.len() + unique_evicted.len(),
                all_keys.len(),
                "round {round}: every admitted key is either retained or returned as replaced"
            );

            schema.drop().await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_distinct_person_sign_ins_never_exceed_global_cap() {
        use std::sync::Arc;
        use tokio::sync::Barrier;

        const CAP: u32 = 3;
        const CONCURRENT: usize = 6;
        const ROUNDS: usize = 6;

        for round in 0..ROUNDS {
            let schema = sessions_schema().await;
            let verifier = schema.connect().await;
            let deadline = review::tests::from_database_now(&verifier, 3_600).await;
            let start = Arc::new(Barrier::new(CONCURRENT));
            let mut tasks = Vec::with_capacity(CONCURRENT);

            for index in 0..CONCURRENT {
                let mut client = schema.connect().await;
                let key = crate::store_postgres::tests::fresh_key();
                let session_payload = person_payload(
                    ISSUER,
                    &format!("person-{index}"),
                    &format!("r{round}-p{index}"),
                );
                let start = Arc::clone(&start);
                tasks.push(tokio::spawn(async move {
                    let keys = keys();
                    start.wait().await;
                    guarded(
                        insert_session(
                            &mut client,
                            &keys,
                            NewSession {
                                key: &key,
                                payload: &session_payload,
                                deadline,
                            },
                            IDLE,
                            CAP,
                            None,
                        ),
                        "concurrent global-cap admission completes in time",
                    )
                    .await
                }));
            }

            let mut admitted = 0usize;
            let mut full = 0usize;
            for task in tasks {
                let outcome = ok(
                    ok(task.await, "join concurrent global-cap admission"),
                    "global-cap admission succeeds",
                );
                match outcome {
                    SessionInsert::Admitted {
                        replaced,
                        unreadable,
                    } => {
                        assert!(replaced.is_empty());
                        assert_eq!(unreadable, 0);
                        admitted += 1;
                    }
                    SessionInsert::Full => full += 1,
                }
            }

            let row = ok(
                guarded(
                    verifier.query_one("SELECT count(*) FROM sessions", &[]),
                    "count sessions after concurrent global-cap sign-ins",
                )
                .await,
                "count sessions",
            );
            let stored_count: i64 = row.get(0);

            assert_eq!(
                admitted, CAP as usize,
                "round {round}: exactly maximum_sessions sign-ins must be admitted"
            );
            assert_eq!(
                full,
                CONCURRENT - CAP as usize,
                "round {round}: remaining sign-ins must answer Full"
            );
            assert_eq!(
                stored_count,
                i64::from(CAP),
                "round {round}: stored rows must never exceed maximum_sessions"
            );

            schema.drop().await;
        }
    }

    #[tokio::test]
    async fn admission_lock_timeout_returns_full_without_exceeding_caps_or_losing_sessions() {
        let mut f = Fixture::new(&["a0", "a1"], max_per_person_u32()).await;
        f.admit_person("alice", "a0", &[]).await;
        let before = rows(&f.client, &f.named).await;

        let mut lock_holder = f.schema.connect().await;
        let held = ok(
            guarded(lock_holder.transaction(), "open lock holder tx in time").await,
            "open lock holder tx",
        );
        ok(
            guarded(
                held.query_typed(
                    "SELECT pg_catalog.pg_advisory_xact_lock( \
                         $1, COALESCE(pg_catalog.hashtext(pg_catalog.current_schema()), 0) \
                     )",
                    &[(
                        &super::ADMISSION_LOCK_CLASS,
                        tokio_postgres::types::Type::INT4,
                    )],
                ),
                "acquire admission lock in time",
            )
            .await,
            "acquire admission lock",
        );

        f.admit_person_full("alice", "a1").await;
        assert_eq!(rows(&f.client, &f.named).await, before);
        f.assert_live(&["a0"]).await;

        ok(
            guarded(held.commit(), "release admission lock in time").await,
            "release admission lock",
        );

        // After rollback and lock release, the same connection admits cleanly.
        f.admit_person("alice", "a1", &[]).await;
        f.assert_live(&["a0", "a1"]).await;
        f.drop().await;
    }

    #[tokio::test]
    async fn eviction_lock_timeout_returns_unavailable_not_full() {
        let mut f = Fixture::new(&["a0", "a1", "a2", "a3"], max_per_person_u32() + 1).await;
        for tag in ["a0", "a1", "a2"] {
            f.admit_person("alice", tag, &[]).await;
        }
        let before = rows(&f.client, &f.named).await;

        // Hold a row lock on Alice's oldest session without holding the
        // admission advisory lock, so eviction DELETE hits SQLSTATE 55P03.
        let mut row_locker = f.schema.connect().await;
        let held = ok(
            guarded(row_locker.transaction(), "open row locker tx in time").await,
            "open row locker tx",
        );
        let a0_key = f.named.get("a0");
        ok(
            guarded(
                held.query_one(
                    "SELECT session_key FROM sessions WHERE session_key = $1 FOR UPDATE",
                    &[&a0_key.as_slice()],
                ),
                "lock oldest session row in time",
            )
            .await,
            "lock oldest session row",
        );

        let a3 = person_payload(ISSUER, "alice", "a3");
        match f.admit_at("a3", &a3, f.deadline, None).await {
            Err(SessionInsertError { replaced }) => assert!(replaced.is_empty()),
            Ok(other) => panic!("expected Err(SessionInsertError), got {other:?}"),
        }
        assert_eq!(rows(&f.client, &f.named).await, before);

        ok(
            guarded(held.commit(), "release row lock in time").await,
            "release row lock",
        );
        f.drop().await;
    }
}

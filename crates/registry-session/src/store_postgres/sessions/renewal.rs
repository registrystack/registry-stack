// SPDX-License-Identifier: Apache-2.0

//! Grant renewal in the PostgreSQL session store.
//!
//! `apply_renewed` goes through the backend's single sealed-row rewrite step:
//! lock the session row (`SELECT ... FOR UPDATE`), open its seal, replace the
//! target audience's grant with the renewed tokens and `statement_timestamp()`
//! `issued_at` (preserving its existing refresh token when the issuer did not
//! rotate), reseal under the current key with a fresh nonce, update
//! `person_digest` and clear renewal backoff columns on the same `UPDATE`,
//! remember the renewed bearer in `review_tokens` inside the same transaction
//! when renewing the review audience, and commit without touching `last_seen`.
//! A renewal of the review audience that brings a different token keeps the
//! replaced one in the seal as an earlier review bearer until its expiry, so
//! the review read still finds the session by it.
//!
//! When the row is over, it rolls back the rewrite lock and ends the session
//! through `remove_over_sessions` with a rechecked over predicate, handing
//! back both the renewal and any ended session payload. On any missing,
//! unreadable, unknown-audience, or database/commit failure it hands back the
//! renewal so any rotated refresh token is never dropped.

use std::time::Duration;

use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio_postgres::Client;
use zeroize::Zeroizing;

use super::{
    emit_unreadable_session_read, idle_micros, remove_over_sessions, rewrite_session,
    RewriteDecision, RewriteEffects, RewriteOutcome, SessionSweepError, SessionsUnavailable,
    SweptSession,
};
use crate::store_seal::SealingKeys;

/// Replacement token material obtained from the issuer for one audience, with
/// its expiry on the database's clock.
pub(crate) struct RenewedGrant {
    pub(crate) access_token: Zeroizing<String>,
    pub(crate) expires_at: OffsetDateTime,
    /// The rotated refresh token. Absent when the issuer did not rotate it.
    pub(crate) refresh_token: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for RenewedGrant {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RenewedGrant")
            .finish_non_exhaustive()
    }
}

/// What applying a renewal to a session answered.
#[derive(Debug)]
pub(crate) enum ApplyRenewed {
    /// The renewed grant is stored in the session's seal and renewal backoff
    /// is cleared.
    Stored,
    /// The renewal was not stored: no live readable session held `audience`.
    /// `renewed` is handed back so any rotated refresh token can be revoked;
    /// `ended` carries the session if this call ended an over row, so its
    /// tokens can be revoked too.
    Rejected {
        #[cfg_attr(not(all(test, feature = "postgres-test")), allow(dead_code))]
        renewed: RenewedGrant,
        ended: Option<Box<SweptSession>>,
        #[cfg_attr(not(all(test, feature = "postgres-test")), allow(dead_code))]
        unreadable: usize,
    },
}

/// Applying a renewal failed or its commit result is unknown. Carries the
/// renewal back so any rotated refresh token can be revoked, and any ended
/// session already read before a refused removal commit.
#[derive(Debug)]
pub(crate) struct ApplyRenewedError {
    #[cfg_attr(not(all(test, feature = "postgres-test")), allow(dead_code))]
    pub(crate) renewed: RenewedGrant,
    pub(crate) ended: Option<Box<SweptSession>>,
}

/// Stores a renewal for `audience` in the live session `key` through the
/// backend's single sealed-row rewrite step.
pub(crate) async fn apply_renewed(
    client: &mut Client,
    keys: &SealingKeys,
    key: &[u8; 32],
    idle_lifetime: Duration,
    audience: &str,
    review_audience: Option<&str>,
    renewed: RenewedGrant,
) -> Result<ApplyRenewed, ApplyRenewedError> {
    let Some(idle_micros) = idle_micros(idle_lifetime) else {
        return Err(ApplyRenewedError {
            renewed,
            ended: None,
        });
    };
    let review_bearer = (review_audience == Some(audience)).then(|| {
        let digest: [u8; 32] = Sha256::digest(renewed.access_token.as_bytes()).into();
        (digest, renewed.expires_at)
    });
    let effects = RewriteEffects {
        clear_backoff: true,
        review_bearer,
    };
    let outcome = rewrite_session(
        client,
        keys,
        key,
        idle_lifetime,
        effects,
        |payload, statement_time| {
            if review_audience == Some(audience) {
                payload.keep_replaced_review_bearer(
                    audience,
                    &renewed.access_token,
                    statement_time,
                );
            }
            let Some(grant) = payload
                .grants
                .iter_mut()
                .find(|grant| grant.audience == audience)
            else {
                return RewriteDecision::Keep(false);
            };
            grant.access_token = renewed.access_token.clone();
            grant.expires_at = renewed.expires_at;
            grant.issued_at = statement_time;
            if let Some(refresh_token) = &renewed.refresh_token {
                grant.refresh_token = Some(refresh_token.clone());
            }
            RewriteDecision::Write(true)
        },
    )
    .await;
    match outcome {
        Err(SessionsUnavailable) => Err(ApplyRenewedError {
            renewed,
            ended: None,
        }),
        Ok(RewriteOutcome::Applied(true)) => Ok(ApplyRenewed::Stored),
        Ok(RewriteOutcome::Applied(false) | RewriteOutcome::Missing) => {
            Ok(ApplyRenewed::Rejected {
                renewed,
                ended: None,
                unreadable: 0,
            })
        }
        Ok(RewriteOutcome::Unreadable) => Ok(ApplyRenewed::Rejected {
            renewed,
            ended: None,
            unreadable: 1,
        }),
        Ok(RewriteOutcome::Over) => {
            match remove_over_sessions(client, keys, &[*key], idle_micros).await {
                Ok(removed) => {
                    if removed.unreadable > 0 {
                        emit_unreadable_session_read();
                    }
                    Ok(ApplyRenewed::Rejected {
                        renewed,
                        ended: removed.sessions.into_iter().next().map(Box::new),
                        unreadable: removed.unreadable,
                    })
                }
                Err(SessionSweepError { sessions }) => Err(ApplyRenewedError {
                    renewed,
                    ended: sessions.into_iter().next().map(Box::new),
                }),
            }
        }
    }
}

#[cfg(all(test, feature = "postgres-test"))]
mod tests {
    use std::time::{Duration, SystemTime};

    use sha2::{Digest, Sha256};
    use time::OffsetDateTime;
    use tokio::time::Instant;
    use tokio_postgres::{Client, Transaction};

    use super::super::tests::{
        add_sealed_session, backend_pid, change, lost_connection, payload, race_on_row, read,
        refresh_token, reseal, rows, secret, sessions_schema, store_payload, swept_names,
        v1_v2_rotation_keys, wait_for_lock, Row, IDLE,
    };
    use super::super::{
        apply_renewed, clear_acting_for, read_session, remove_session, set_acting_for,
        ApplyRenewed, ApplyRenewedError, ClearActingFor, ReadSession, RenewedGrant, SessionRemoval,
        SetActingFor, SweptSession,
    };
    use crate::store_payload::{ActingForPayload, EarlierBearer, GrantPayload, SessionPayload};
    use crate::store_postgres::review::{self, ReviewFound};
    use crate::store_postgres::tests::{
        assert_unreadable_read_log, capture_store_logs, guarded, hold_renewal_lock, is_free, keys,
        ok, refuse_commits, rotating_keys, Named, Scratch, V2_KEY_VERSION,
    };
    use crate::store_postgres::{absolute_time, wait_renewal_lock};
    use crate::store_seal::{SealingKeys, NONCE_BYTES};

    const PRIMARY_AUDIENCE: &str = "zulu-registry";
    const REVIEW_AUDIENCE: &str = "alpha-casework";
    const THIRD_AUDIENCE: &str = "mike-scheduling";

    #[derive(Debug, Eq, PartialEq)]
    struct StoredSeal {
        person_digest: Vec<u8>,
        key_version: i64,
        nonce: Vec<u8>,
        sealed: Vec<u8>,
    }

    fn at(offset_seconds: i64) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_765_000_000 + offset_seconds)
    }

    fn bearer_digest(token: &str) -> [u8; 32] {
        Sha256::digest(token.as_bytes()).into()
    }

    fn renewed_grant(
        access: &str,
        expires_at: OffsetDateTime,
        refresh: Option<&str>,
    ) -> RenewedGrant {
        RenewedGrant {
            access_token: secret(access),
            expires_at,
            refresh_token: refresh.map(secret),
        }
    }

    fn multi_grant_payload(tag: &str) -> SessionPayload {
        let mut session = payload(tag);
        session.grants.push(GrantPayload {
            audience: REVIEW_AUDIENCE.to_owned(),
            access_token: secret(&format!("synthetic-review-access-{tag}")),
            expires_at: at(3_600),
            issued_at: at(0),
            refresh_token: Some(secret(&format!("synthetic-review-refresh-{tag}"))),
        });
        session.grants.push(GrantPayload {
            audience: THIRD_AUDIENCE.to_owned(),
            access_token: secret(&format!("synthetic-third-access-{tag}")),
            expires_at: at(1_800),
            issued_at: at(0),
            refresh_token: None,
        });
        session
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

    async fn stored_seal(client: &Client, key: &[u8; 32]) -> StoredSeal {
        let row = ok(
            guarded(
                client.query_one(
                    "SELECT person_digest, key_version, nonce, sealed \
                     FROM sessions WHERE session_key = $1",
                    &[&key.as_slice()],
                ),
                "read stored seal metadata in time",
            )
            .await,
            "read stored seal metadata",
        );
        StoredSeal {
            person_digest: row.get(0),
            key_version: row.get(1),
            nonce: row.get(2),
            sealed: row.get(3),
        }
    }

    async fn review_entries(client: &Client, key: &[u8; 32]) -> Vec<([u8; 32], OffsetDateTime)> {
        let rows = ok(
            guarded(
                client.query(
                    "SELECT bearer_digest, expires_at FROM review_tokens WHERE session_key = $1",
                    &[&key.as_slice()],
                ),
                "read review_tokens in time",
            )
            .await,
            "read review_tokens",
        );
        let mut entries: Vec<_> = rows
            .iter()
            .map(|row| {
                let bytes: Vec<u8> = row.get(0);
                let digest = ok(<[u8; 32]>::try_from(bytes), "32-byte bearer digest");
                let expires_at: SystemTime = row.get(1);
                (digest, ok(absolute_time(expires_at), "expires_at in range"))
            })
            .collect();
        entries.sort();
        entries
    }

    async fn set_backoff(client: &Client, key: &[u8; 32]) {
        change(
            client,
            key,
            "renew_failures = 2, renew_retry_at = now() + interval '20 seconds'",
            None,
        )
        .await;
    }

    async fn read_live(
        client: &mut Client,
        sealing_keys: &SealingKeys,
        key: &[u8; 32],
    ) -> ReadSession {
        let read_back = ok(
            guarded(
                read_session(client, sealing_keys, key, IDLE, false),
                "read session in time",
            )
            .await,
            "read session",
        );
        *ok(read_back.session.ok_or(()), "session is live")
    }

    async fn apply_with(
        client: &mut Client,
        sealing_keys: &SealingKeys,
        key: &[u8; 32],
        idle: Duration,
        audience: &str,
        review_audience: Option<&str>,
        renewed: RenewedGrant,
    ) -> (
        Result<ApplyRenewed, ApplyRenewedError>,
        Vec<serde_json::Value>,
    ) {
        let (answer, _, events) = capture_store_logs(guarded(
            apply_renewed(
                client,
                sealing_keys,
                key,
                idle,
                audience,
                review_audience,
                renewed,
            ),
            "apply renewal in time",
        ))
        .await;
        (answer, events)
    }

    async fn apply_stored(
        client: &mut Client,
        sealing_keys: &SealingKeys,
        key: &[u8; 32],
        audience: &str,
        review_audience: Option<&str>,
        renewed: RenewedGrant,
    ) -> (OffsetDateTime, OffsetDateTime) {
        let before = db_statement_time(client).await;
        let (answer, events) = apply_with(
            client,
            sealing_keys,
            key,
            IDLE,
            audience,
            review_audience,
            renewed,
        )
        .await;
        assert!(matches!(answer, Ok(ApplyRenewed::Stored)));
        assert!(events.is_empty());
        let after = db_statement_time(client).await;
        (before, after)
    }

    async fn release_renewal_lock(held: Transaction<'_>, probe: &Client, key: &[u8; 32]) {
        ok(
            guarded(held.commit(), "release renewal lock in time").await,
            "release renewal lock",
        );
        assert!(
            is_free(probe, key).await,
            "renewal advisory lock is released"
        );
    }

    fn assert_renewed(
        actual: &RenewedGrant,
        access: &str,
        expires_at: OffsetDateTime,
        refresh: Option<&str>,
    ) {
        assert!(
            actual.access_token.as_str() == access,
            "returned renewal carries the expected access token"
        );
        assert_eq!(actual.expires_at, expires_at);
        assert!(
            actual.refresh_token.as_deref().map(String::as_str) == refresh,
            "returned renewal carries the expected refresh token"
        );
    }

    fn assert_rejected(
        answer: Result<ApplyRenewed, ApplyRenewedError>,
        access: &str,
        expires_at: OffsetDateTime,
        refresh: Option<&str>,
        expected_unreadable: usize,
    ) -> Option<SweptSession> {
        match answer {
            Ok(ApplyRenewed::Rejected {
                renewed,
                ended,
                unreadable,
            }) => {
                assert_renewed(&renewed, access, expires_at, refresh);
                assert_eq!(unreadable, expected_unreadable);
                ended.map(|session| *session)
            }
            other => panic!("expected Rejected, got {other:?}"),
        }
    }

    fn assert_unavailable(
        answer: Result<ApplyRenewed, ApplyRenewedError>,
        access: &str,
        expires_at: OffsetDateTime,
        refresh: Option<&str>,
    ) -> Option<SweptSession> {
        match answer {
            Err(ApplyRenewedError { renewed, ended }) => {
                assert_renewed(&renewed, access, expires_at, refresh);
                ended.map(|session| *session)
            }
            Ok(other) => panic!("expected Err(ApplyRenewedError), got {other:?}"),
        }
    }

    fn assert_rewritten_cleared_backoff(before: &Row, after: &Row) {
        assert_ne!(after.version, before.version);
        assert_eq!(after.deadline, before.deadline);
        assert_eq!(after.last_seen, before.last_seen);
        assert_eq!(after.renew_failures, 0);
        assert_eq!(after.renew_retry_at, None);
    }

    fn assert_resealed(
        before: &StoredSeal,
        after: &StoredSeal,
        expected_key_version: i64,
        expected_digest: &[u8],
    ) {
        assert_eq!(after.key_version, expected_key_version);
        assert_eq!(after.person_digest.as_slice(), expected_digest);
        assert_eq!(after.nonce.len(), NONCE_BYTES);
        assert_ne!(after.nonce, before.nonce);
        assert_ne!(after.sealed, before.sealed);
    }

    async fn refuse_deferred_trigger(
        client: &Client,
        schema: &Scratch,
        name: &str,
        event: &str,
        table: &str,
    ) {
        ok(
            guarded(
                client.batch_execute(&format!(
                    "CREATE FUNCTION {schema}.{name}() RETURNS trigger \
                     LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic refusal'; END $$; \
                     CREATE CONSTRAINT TRIGGER {name} AFTER {event} ON {schema}.{table} \
                     DEFERRABLE INITIALLY DEFERRED FOR EACH ROW \
                     EXECUTE FUNCTION {schema}.{name}()",
                    schema = schema.name
                )),
                "install deferred commit refusal trigger in time",
            )
            .await,
            "install deferred commit refusal trigger",
        );
    }

    #[test]
    fn renewal_types_redact_tokens_and_secrets_in_debug() {
        let grant = renewed_grant(
            "synthetic-access-secret-1",
            at(7_200),
            Some("synthetic-refresh-secret-1"),
        );
        let rejected = ApplyRenewed::Rejected {
            renewed: renewed_grant(
                "synthetic-access-secret-2",
                at(7_200),
                Some("synthetic-refresh-secret-2"),
            ),
            ended: Some(Box::new(SweptSession {
                key: [0xcd; 32],
                payload: payload("debug"),
            })),
            unreadable: 0,
        };
        let failed = ApplyRenewedError {
            renewed: renewed_grant(
                "synthetic-access-secret-3",
                at(7_200),
                Some("synthetic-refresh-secret-3"),
            ),
            ended: Some(Box::new(SweptSession {
                key: [0xab; 32],
                payload: payload("debug"),
            })),
        };
        for rendered in [
            format!("{grant:?}"),
            format!("{rejected:?}"),
            format!("{failed:?}"),
        ] {
            for forbidden in [
                "synthetic-access-secret",
                "synthetic-refresh-secret",
                "synthetic-access-debug",
                "synthetic-refresh-debug",
                "synthetic-subject-debug",
                "synthetic-issuer-debug",
                "synthetic-register-debug",
                "synthetic-party-debug",
                "171, 171",
                "205, 205",
            ] {
                assert!(
                    !rendered.contains(forbidden),
                    "renewal Debug output must not contain {forbidden}: {rendered}"
                );
            }
        }
    }

    #[tokio::test]
    async fn apply_renewed_replaces_selected_grant_sets_db_issued_at_clears_backoff_and_preserves_rest(
    ) {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let keys = keys();
        let named = Named::new(&["target", "within allowance", "other"]);
        let idle = i64::try_from(IDLE.as_secs()).unwrap_or(i64::MAX);

        let target = named.get("target");
        let allowance = named.get("within allowance");
        let initial = multi_grant_payload("target");
        store_payload(&client, &keys, &target, &initial, 3_600, -120).await;
        add_sealed_session(&client, &allowance, "within allowance", 3_600, -idle - 30).await;
        add_sealed_session(&client, &named.get("other"), "other", 3_600, -120).await;
        set_backoff(&client, &target).await;

        let before = rows(&client, &named).await;
        let before_seal = stored_seal(&client, &target).await;
        let exp1 = at(7_200);
        let (before_db, after_db) = apply_stored(
            &mut client,
            &keys,
            &target,
            PRIMARY_AUDIENCE,
            Some(REVIEW_AUDIENCE),
            renewed_grant(
                "synthetic-access-rotated-1",
                exp1,
                Some("synthetic-refresh-rotated-1"),
            ),
        )
        .await;

        let after = rows(&client, &named).await;
        let after_seal = stored_seal(&client, &target).await;
        assert_rewritten_cleared_backoff(&before["target"], &after["target"]);
        assert_eq!(after["other"], before["other"]);
        assert_resealed(&before_seal, &after_seal, 7, &before_seal.person_digest);
        assert!(review_entries(&client, &target).await.is_empty());

        let session = read_live(&mut client, &keys, &target).await;
        assert_eq!(session.renew_retry_at, None);
        assert_eq!(session.payload.grants.len(), 3);
        let g0 = &session.payload.grants[0];
        assert_eq!(g0.audience, PRIMARY_AUDIENCE);
        assert_eq!(g0.access_token.as_str(), "synthetic-access-rotated-1");
        assert_eq!(g0.expires_at, exp1);
        assert!(g0.issued_at >= before_db && g0.issued_at <= after_db);
        assert_ne!(g0.issued_at, initial.grants[0].issued_at);
        assert_eq!(
            g0.refresh_token.as_deref().map(String::as_str),
            Some("synthetic-refresh-rotated-1")
        );
        // Sibling grants and acting_for stay intact.
        assert_eq!(session.payload.grants[1].audience, REVIEW_AUDIENCE);
        assert_eq!(
            session.payload.grants[1].access_token.as_str(),
            "synthetic-review-access-target"
        );
        assert_eq!(
            session.payload.grants[1]
                .refresh_token
                .as_deref()
                .map(String::as_str),
            Some("synthetic-review-refresh-target")
        );
        assert_eq!(session.payload.grants[2].audience, THIRD_AUDIENCE);
        assert_eq!(session.payload.grants[2].refresh_token, None);
        let choice = ok(
            session.payload.acting_for.as_ref().ok_or(()),
            "choice preserved",
        );
        assert_eq!(choice.register, "synthetic-register-target");
        assert_eq!(choice.party, "synthetic-party-target");

        // Renewing without a rotated refresh token preserves the existing one;
        // a grant with None stays None.
        let exp2 = at(10_800);
        apply_stored(
            &mut client,
            &keys,
            &target,
            PRIMARY_AUDIENCE,
            None,
            renewed_grant("synthetic-access-kept-refresh", exp2, None),
        )
        .await;
        apply_stored(
            &mut client,
            &keys,
            &target,
            THIRD_AUDIENCE,
            None,
            renewed_grant("synthetic-third-no-refresh", exp2, None),
        )
        .await;
        let session = read_live(&mut client, &keys, &target).await;
        assert_eq!(
            session.payload.grants[0].access_token.as_str(),
            "synthetic-access-kept-refresh"
        );
        assert_eq!(
            session.payload.grants[0]
                .refresh_token
                .as_deref()
                .map(String::as_str),
            Some("synthetic-refresh-rotated-1")
        );
        assert_eq!(
            session.payload.grants[2].access_token.as_str(),
            "synthetic-third-no-refresh"
        );
        assert_eq!(session.payload.grants[2].refresh_token, None);

        // Idle past IDLE but within the 60s touch allowance: still live, and
        // still does not touch `last_seen`.
        apply_stored(
            &mut client,
            &keys,
            &allowance,
            PRIMARY_AUDIENCE,
            None,
            renewed_grant("synthetic-access-allowance", exp2, None),
        )
        .await;
        assert_eq!(
            rows(&client, &named).await["within allowance"].last_seen,
            before["within allowance"].last_seen
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn apply_renewed_remembers_review_bearer_in_same_tx_and_retains_older_entry() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let keys = keys();
        let named = Named::new(&["target"]);
        let target = named.get("target");
        let now = db_statement_time(&client).await;
        let older_bearer = "synthetic-review-access-target";
        let older_exp = now + time::Duration::seconds(300);
        store_payload(
            &client,
            &keys,
            &target,
            &review_payload("target", older_bearer, older_exp),
            3_600,
            -120,
        )
        .await;

        review::tests::remember(
            &mut client,
            &bearer_digest(older_bearer),
            &target,
            older_exp,
        )
        .await;

        let newer_bearer = "synthetic-review-access-renewed-1";
        let newer_exp = now + time::Duration::seconds(900);
        apply_stored(
            &mut client,
            &keys,
            &target,
            REVIEW_AUDIENCE,
            Some(REVIEW_AUDIENCE),
            renewed_grant(newer_bearer, newer_exp, Some("synthetic-review-refresh-1")),
        )
        .await;

        let mut expected = vec![
            (bearer_digest(older_bearer), older_exp),
            (bearer_digest(newer_bearer), newer_exp),
        ];
        expected.sort();
        assert_eq!(review_entries(&client, &target).await, expected);

        for token in [older_bearer, newer_bearer] {
            let found = ok(
                guarded(
                    review::review_read(
                        &mut client,
                        &keys,
                        &bearer_digest(token),
                        Some(REVIEW_AUDIENCE),
                        IDLE,
                    ),
                    "review_read in time",
                )
                .await,
                "review_read",
            );
            assert!(matches!(found.found, ReviewFound::One(s) if s.key == target));
        }

        // Re-remembering the same bearer moves its expiry while retaining the
        // older entry.
        let extended_exp = now + time::Duration::seconds(1_500);
        apply_stored(
            &mut client,
            &keys,
            &target,
            REVIEW_AUDIENCE,
            Some(REVIEW_AUDIENCE),
            renewed_grant(newer_bearer, extended_exp, None),
        )
        .await;
        let mut expected_extended = vec![
            (bearer_digest(older_bearer), older_exp),
            (bearer_digest(newer_bearer), extended_exp),
        ];
        expected_extended.sort();
        assert_eq!(review_entries(&client, &target).await, expected_extended);

        // Refusing commit on `review_tokens` rolls back both `sessions` and
        // `review_tokens` and hands the renewal back as unavailable.
        set_backoff(&client, &target).await;
        let before_rows = rows(&client, &named).await;
        let before_seal = stored_seal(&client, &target).await;
        refuse_deferred_trigger(
            &client,
            &schema,
            "refuse_review_commit",
            "INSERT OR UPDATE",
            "review_tokens",
        )
        .await;

        let failed_exp = now + time::Duration::seconds(2_100);
        let (answer, events) = apply_with(
            &mut client,
            &keys,
            &target,
            IDLE,
            REVIEW_AUDIENCE,
            Some(REVIEW_AUDIENCE),
            renewed_grant(
                "synthetic-review-access-refused",
                failed_exp,
                Some("synthetic-review-refresh-refused"),
            ),
        )
        .await;
        assert!(assert_unavailable(
            answer,
            "synthetic-review-access-refused",
            failed_exp,
            Some("synthetic-review-refresh-refused"),
        )
        .is_none());
        assert!(events.is_empty());
        assert_eq!(rows(&client, &named).await, before_rows);
        assert_eq!(stored_seal(&client, &target).await, before_seal);
        assert_eq!(review_entries(&client, &target).await, expected_extended);
        schema.drop().await;
    }

    #[tokio::test]
    async fn apply_renewed_rotates_seal_nonce_and_person_digest_to_current_key() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let (v1_only, rotated, v2_only) = v1_v2_rotation_keys();

        let named = Named::new(&["target"]);
        let target = named.get("target");
        let initial = payload("target");
        store_payload(&client, &v1_only, &target, &initial, 3_600, -120).await;
        set_backoff(&client, &target).await;

        let before = rows(&client, &named).await;
        let before_seal = stored_seal(&client, &target).await;
        assert_eq!(before_seal.key_version, 1);

        let exp = at(7_200);
        apply_stored(
            &mut client,
            &rotated,
            &target,
            PRIMARY_AUDIENCE,
            None,
            renewed_grant("synthetic-access-v2", exp, Some("synthetic-refresh-v2")),
        )
        .await;

        let expected_v2_digest = ok(
            v2_only.person_digests(&initial.issuer, &initial.subject),
            "compute expected v2 digest",
        )
        .current;
        let after = rows(&client, &named).await;
        let after_seal = stored_seal(&client, &target).await;
        assert_rewritten_cleared_backoff(&before["target"], &after["target"]);
        assert_resealed(&before_seal, &after_seal, 2, &expected_v2_digest);
        assert_ne!(after_seal.person_digest, before_seal.person_digest);

        let session = read_live(&mut client, &v2_only, &target).await;
        assert_eq!(
            session.payload.grants[0].access_token.as_str(),
            "synthetic-access-v2"
        );
        assert_eq!(
            session.payload.grants[0]
                .refresh_token
                .as_deref()
                .map(String::as_str),
            Some("synthetic-refresh-v2")
        );
        let choice = ok(
            session.payload.acting_for.as_ref().ok_or(()),
            "choice preserved",
        );
        assert_eq!(choice.register, "synthetic-register-target");
        assert_eq!(choice.party, "synthetic-party-target");
        schema.drop().await;
    }

    #[tokio::test]
    async fn apply_renewed_rejects_missing_unknown_audience_and_live_unreadable_without_modifying_rows(
    ) {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let keys = keys();
        let named = Named::new(&["missing", "live", "wrong key live", "tampered live"]);
        for name in ["live", "wrong key live", "tampered live"] {
            let key = named.get(name);
            add_sealed_session(&client, &key, name, 3_600, -120).await;
            set_backoff(&client, &key).await;
        }
        change(
            &client,
            &named.get("wrong key live"),
            "key_version = 8",
            None,
        )
        .await;
        change(
            &client,
            &named.get("tampered live"),
            "sealed = set_byte(sealed, 0, get_byte(sealed, 0) # 1)",
            None,
        )
        .await;

        let before = rows(&client, &named).await;
        let live_seal_before = stored_seal(&client, &named.get("live")).await;
        let exp = at(7_200);

        for (name, audience, review_audience, expected_unreadable, expect_log) in [
            (
                "missing",
                PRIMARY_AUDIENCE,
                Some(PRIMARY_AUDIENCE),
                0,
                false,
            ),
            (
                "live",
                "unknown-audience",
                Some("unknown-audience"),
                0,
                false,
            ),
            (
                "wrong key live",
                PRIMARY_AUDIENCE,
                Some(PRIMARY_AUDIENCE),
                1,
                true,
            ),
            (
                "tampered live",
                PRIMARY_AUDIENCE,
                Some(PRIMARY_AUDIENCE),
                1,
                true,
            ),
        ] {
            let key = named.get(name);
            let (answer, events) = apply_with(
                &mut client,
                &keys,
                &key,
                IDLE,
                audience,
                review_audience,
                renewed_grant(
                    "synthetic-access-rejected",
                    exp,
                    Some("synthetic-refresh-rejected"),
                ),
            )
            .await;
            assert!(assert_rejected(
                answer,
                "synthetic-access-rejected",
                exp,
                Some("synthetic-refresh-rejected"),
                expected_unreadable,
            )
            .is_none());
            if expect_log {
                assert_unreadable_read_log(&events);
            } else {
                assert!(events.is_empty(), "no log expected for {name}");
            }
            assert!(review_entries(&client, &key).await.is_empty());
        }

        assert_eq!(rows(&client, &named).await, before);
        assert_eq!(
            stored_seal(&client, &named.get("live")).await,
            live_seal_before
        );

        // Restoring the key version recovers the retained live row.
        let recovered = named.get("wrong key live");
        change(&client, &recovered, "key_version = 7", None).await;
        apply_stored(
            &mut client,
            &keys,
            &recovered,
            PRIMARY_AUDIENCE,
            None,
            renewed_grant("synthetic-access-recovered", exp, None),
        )
        .await;
        schema.drop().await;
    }

    #[tokio::test]
    async fn apply_renewed_ends_over_sessions_via_rechecked_removal_and_exposes_ended_payload() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let keys = keys();
        let idle = i64::try_from(IDLE.as_secs()).unwrap_or(i64::MAX);
        let named = Named::new(&[
            "past deadline",
            "idle over",
            "unreadable over",
            "unrelated over",
        ]);

        add_sealed_session(
            &client,
            &named.get("past deadline"),
            "past deadline",
            -60,
            0,
        )
        .await;
        add_sealed_session(
            &client,
            &named.get("idle over"),
            "idle over",
            3_600,
            -idle - 90,
        )
        .await;
        for name in ["unreadable over", "unrelated over"] {
            add_sealed_session(&client, &named.get(name), name, -60, 0).await;
        }
        change(
            &client,
            &named.get("unreadable over"),
            "key_version = 8",
            None,
        )
        .await;

        let now = db_statement_time(&client).await;
        review::tests::remember(
            &mut client,
            &bearer_digest("synthetic-review-over"),
            &named.get("past deadline"),
            now + time::Duration::seconds(600),
        )
        .await;
        let before = rows(&client, &named).await;
        let exp = at(7_200);

        for name in ["past deadline", "idle over"] {
            let key = named.get(name);
            let (answer, events) = apply_with(
                &mut client,
                &keys,
                &key,
                IDLE,
                PRIMARY_AUDIENCE,
                Some(PRIMARY_AUDIENCE),
                renewed_grant("synthetic-access-over", exp, Some("synthetic-refresh-over")),
            )
            .await;
            let ended = ok(
                assert_rejected(
                    answer,
                    "synthetic-access-over",
                    exp,
                    Some("synthetic-refresh-over"),
                    0,
                )
                .ok_or(()),
                "over session is handed back",
            );
            assert_eq!(swept_names(&named, &[ended]), [name]);
            assert!(events.is_empty());
            assert!(review_entries(&client, &key).await.is_empty());
        }

        // Over and unreadable: removed, counted, logged once, no ended payload.
        let (answer, events) = apply_with(
            &mut client,
            &keys,
            &named.get("unreadable over"),
            IDLE,
            PRIMARY_AUDIENCE,
            None,
            renewed_grant(
                "synthetic-access-over-unreadable",
                exp,
                Some("synthetic-refresh-over"),
            ),
        )
        .await;
        assert!(assert_rejected(
            answer,
            "synthetic-access-over-unreadable",
            exp,
            Some("synthetic-refresh-over"),
            1,
        )
        .is_none());
        assert_unreadable_read_log(&events);

        // Only the unrelated over row remains untouched.
        let after = rows(&client, &named).await;
        assert_eq!(
            after.keys().copied().collect::<Vec<_>>(),
            ["unrelated over"]
        );
        assert_eq!(after["unrelated over"], before["unrelated over"]);

        // Re-calling on the removed session finds it missing with no log.
        let (answer, events) = apply_with(
            &mut client,
            &keys,
            &named.get("past deadline"),
            IDLE,
            PRIMARY_AUDIENCE,
            None,
            renewed_grant("synthetic-access-gone", exp, None),
        )
        .await;
        assert!(assert_rejected(answer, "synthetic-access-gone", exp, None, 0).is_none());
        assert!(events.is_empty());
        schema.drop().await;
    }

    #[tokio::test]
    async fn apply_renewed_fails_closed_on_db_errors_and_refused_commits_handing_back_renewal_and_ended(
    ) {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let keys = keys();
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
        let live_seal_before = stored_seal(&client, &named.get("live")).await;
        let exp = at(7_200);

        // Lost connection and out-of-range idle lifetime hand renewal back with
        // no ended session, no logs, and no row changes.
        let mut lost = lost_connection(&schema).await;
        for (conn, idle) in [(&mut lost, IDLE), (&mut client, Duration::MAX)] {
            let (answer, events) = apply_with(
                conn,
                &keys,
                &named.get("live"),
                idle,
                PRIMARY_AUDIENCE,
                None,
                renewed_grant("synthetic-access-err", exp, Some("synthetic-refresh-err")),
            )
            .await;
            assert!(assert_unavailable(
                answer,
                "synthetic-access-err",
                exp,
                Some("synthetic-refresh-err"),
            )
            .is_none());
            assert!(events.is_empty());
        }

        // Refused UPDATE commit on `sessions`: live write fails closed handing
        // renewal back; unknown audience never writes and still answers Rejected.
        refuse_deferred_trigger(
            &client,
            &schema,
            "refuse_update_commit",
            "UPDATE",
            "sessions",
        )
        .await;
        let (answer, events) = apply_with(
            &mut client,
            &keys,
            &named.get("live"),
            IDLE,
            PRIMARY_AUDIENCE,
            None,
            renewed_grant(
                "synthetic-access-refused-upd",
                exp,
                Some("synthetic-refresh-refused-upd"),
            ),
        )
        .await;
        assert!(assert_unavailable(
            answer,
            "synthetic-access-refused-upd",
            exp,
            Some("synthetic-refresh-refused-upd"),
        )
        .is_none());
        assert!(events.is_empty());

        let (answer, events) = apply_with(
            &mut client,
            &keys,
            &named.get("live"),
            IDLE,
            "unknown-audience",
            None,
            renewed_grant(
                "synthetic-access-unknown",
                exp,
                Some("synthetic-refresh-unknown"),
            ),
        )
        .await;
        assert!(assert_rejected(
            answer,
            "synthetic-access-unknown",
            exp,
            Some("synthetic-refresh-unknown"),
            0,
        )
        .is_none());
        assert!(events.is_empty());

        // Refused DELETE commit on `sessions`: over readable row hands back
        // both the renewal and the ended session payload; over unreadable row
        // hands back the renewal with ended: None and no unreadable log.
        refuse_commits(&client, &schema, "sessions").await;
        let (answer, events) = apply_with(
            &mut client,
            &keys,
            &named.get("over"),
            IDLE,
            PRIMARY_AUDIENCE,
            None,
            renewed_grant(
                "synthetic-access-refused-del",
                exp,
                Some("synthetic-refresh-refused-del"),
            ),
        )
        .await;
        let ended = ok(
            assert_unavailable(
                answer,
                "synthetic-access-refused-del",
                exp,
                Some("synthetic-refresh-refused-del"),
            )
            .ok_or(()),
            "ended payload preserved on refused DELETE commit",
        );
        assert_eq!(swept_names(&named, &[ended]), ["over"]);
        assert!(events.is_empty());

        let (answer, events) = apply_with(
            &mut client,
            &keys,
            &named.get("unreadable over"),
            IDLE,
            PRIMARY_AUDIENCE,
            None,
            renewed_grant(
                "synthetic-access-refused-del-unreadable",
                exp,
                Some("synthetic-refresh-refused-del-unreadable"),
            ),
        )
        .await;
        assert!(assert_unavailable(
            answer,
            "synthetic-access-refused-del-unreadable",
            exp,
            Some("synthetic-refresh-refused-del-unreadable"),
        )
        .is_none());
        assert!(events.is_empty());

        assert_eq!(rows(&client, &named).await, before);
        assert_eq!(
            stored_seal(&client, &named.get("live")).await,
            live_seal_before
        );
        schema.drop().await;
    }

    fn assert_renewed_session_state(
        session: &ReadSession,
        expected_access: &str,
        expected_expires_at: OffsetDateTime,
        expected_refresh: &str,
        issued_window: (OffsetDateTime, OffsetDateTime),
        expected_choice: Option<(&str, &str)>,
    ) {
        assert_eq!(session.renew_retry_at, None);
        let grant = &session.payload.grants[0];
        assert!(
            grant.access_token.as_str() == expected_access,
            "renewed session carries the expected access token"
        );
        assert_eq!(grant.expires_at, expected_expires_at);
        assert!(
            grant.issued_at >= issued_window.0 && grant.issued_at <= issued_window.1,
            "renewed grant issued_at {:?} is outside [{:?}, {:?}]",
            grant.issued_at,
            issued_window.0,
            issued_window.1
        );
        assert!(
            grant.refresh_token.as_deref().map(String::as_str) == Some(expected_refresh),
            "renewed session carries the expected refresh token"
        );
        let actual_choice = session
            .payload
            .acting_for
            .as_ref()
            .map(|choice| (choice.register.as_str(), choice.party.as_str()));
        assert!(
            actual_choice == expected_choice,
            "renewed session preserves the latest acting-for choice"
        );
    }

    #[tokio::test]
    async fn a_party_change_and_a_renewal_at_once_keep_both() {
        let schema = sessions_schema().await;
        let (mut holder, mut renewer, mut chooser, observer) = (
            schema.connect().await,
            schema.connect().await,
            schema.connect().await,
            schema.connect().await,
        );
        let keys = keys();
        let named = Named::new(&["set race", "clear race"]);
        let set_key = named.get("set race");
        let clear_key = named.get("clear race");

        let mut set_initial = payload("set race");
        set_initial.acting_for = None;
        store_payload(&holder, &keys, &set_key, &set_initial, 3_600, -120).await;
        add_sealed_session(&holder, &clear_key, "clear race", 3_600, -120).await;
        set_backoff(&holder, &set_key).await;
        set_backoff(&holder, &clear_key).await;

        let before = rows(&holder, &named).await;
        let before_set_seal = stored_seal(&holder, &set_key).await;
        let before_clear_seal = stored_seal(&holder, &clear_key).await;
        let pids = [backend_pid(&renewer).await, backend_pid(&chooser).await];

        // Concurrent set_acting_for and apply_renewed on the same row serialize
        // on `FOR UPDATE` and keep both the rotated tokens and the chosen party.
        let exp1 = at(7_200);
        let before_set_db = db_statement_time(&holder).await;
        let ((renew_answer, set_answer), _, events) = capture_store_logs(race_on_row(
            &mut holder,
            &observer,
            &set_key,
            pids,
            guarded(
                apply_renewed(
                    &mut renewer,
                    &keys,
                    &set_key,
                    IDLE,
                    PRIMARY_AUDIENCE,
                    None,
                    renewed_grant(
                        "synthetic-access-set-race",
                        exp1,
                        Some("synthetic-refresh-set-race"),
                    ),
                ),
                "apply renewal in time",
            ),
            guarded(
                set_acting_for(
                    &mut chooser,
                    &keys,
                    &set_key,
                    IDLE,
                    None,
                    ActingForPayload {
                        register: "urn:register:alpha".to_owned(),
                        party: "party-1".to_owned(),
                    },
                ),
                "set acting-for in time",
            ),
        ))
        .await;
        let after_set_db = db_statement_time(&holder).await;
        assert!(matches!(renew_answer, Ok(ApplyRenewed::Stored)));
        assert_eq!(set_answer, Ok(SetActingFor::Stored));
        assert!(events.is_empty());

        let after_set = rows(&holder, &named).await;
        let after_set_seal = stored_seal(&holder, &set_key).await;
        assert_rewritten_cleared_backoff(&before["set race"], &after_set["set race"]);
        assert_eq!(after_set["clear race"], before["clear race"]);
        assert_resealed(
            &before_set_seal,
            &after_set_seal,
            7,
            &before_set_seal.person_digest,
        );
        let session = read_live(&mut holder, &keys, &set_key).await;
        assert_renewed_session_state(
            &session,
            "synthetic-access-set-race",
            exp1,
            "synthetic-refresh-set-race",
            (before_set_db, after_set_db),
            Some(("urn:register:alpha", "party-1")),
        );

        // Concurrent clear_acting_for and apply_renewed on the same row
        // serialize on `FOR UPDATE`, return the true cleared pair, and keep
        // both the rotated tokens and the cleared party.
        let exp2 = at(10_800);
        let before_clear_db = db_statement_time(&holder).await;
        let ((renew_answer, clear_answer), _, events) = capture_store_logs(race_on_row(
            &mut holder,
            &observer,
            &clear_key,
            pids,
            guarded(
                apply_renewed(
                    &mut renewer,
                    &keys,
                    &clear_key,
                    IDLE,
                    PRIMARY_AUDIENCE,
                    None,
                    renewed_grant(
                        "synthetic-access-clear-race",
                        exp2,
                        Some("synthetic-refresh-clear-race"),
                    ),
                ),
                "apply renewal in time",
            ),
            guarded(
                clear_acting_for(&mut chooser, &keys, &clear_key, IDLE),
                "clear acting-for in time",
            ),
        ))
        .await;
        let after_clear_db = db_statement_time(&holder).await;
        assert!(matches!(renew_answer, Ok(ApplyRenewed::Stored)));
        match clear_answer {
            Ok(ClearActingFor::Cleared(previous)) => {
                assert_eq!(previous.register, "synthetic-register-clear race");
                assert_eq!(previous.party, "synthetic-party-clear race");
            }
            other => panic!("expected Cleared, got {other:?}"),
        }
        assert!(events.is_empty());

        let after_clear = rows(&holder, &named).await;
        let after_clear_seal = stored_seal(&holder, &clear_key).await;
        assert_rewritten_cleared_backoff(&before["clear race"], &after_clear["clear race"]);
        assert_eq!(after_clear["set race"], after_set["set race"]);
        assert_resealed(
            &before_clear_seal,
            &after_clear_seal,
            7,
            &before_clear_seal.person_digest,
        );
        let session = read_live(&mut holder, &keys, &clear_key).await;
        assert_renewed_session_state(
            &session,
            "synthetic-access-clear-race",
            exp2,
            "synthetic-refresh-clear-race",
            (before_clear_db, after_clear_db),
            None,
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn sign_out_completes_under_held_renewal_lock_and_apply_renewed_hands_back_rotated_payload(
    ) {
        let schema = sessions_schema().await;
        let (mut lock_holder, mut other) = (schema.connect().await, schema.connect().await);
        let keys = keys();
        let named = Named::new(&["target", "other"]);
        let target = named.get("target");
        add_sealed_session(&other, &target, "target", 3_600, -120).await;
        add_sealed_session(&other, &named.get("other"), "other", 3_600, -120).await;
        let before = rows(&other, &named).await;

        let held = hold_renewal_lock(&mut lock_holder, &other, &target).await;

        let (removed, _, events) = capture_store_logs(guarded(
            remove_session(&mut other, &keys, &target),
            "remove session under held renewal lock in time",
        ))
        .await;
        assert!(events.is_empty());
        match ok(removed, "remove session under held renewal lock") {
            SessionRemoval::Removed(removed) => {
                assert!(
                    removed.subject == "synthetic-subject-target"
                        && refresh_token(&removed) == Some("synthetic-refresh-target"),
                    "sign-out hands back the target session payload for revocation"
                );
            }
            other => panic!("expected Removed, got {other:?}"),
        }

        let after_sign_out = rows(&other, &named).await;
        assert_eq!(
            after_sign_out.keys().copied().collect::<Vec<_>>(),
            ["other"]
        );
        assert_eq!(after_sign_out["other"], before["other"]);
        assert!(
            !is_free(&other, &target).await,
            "renewal advisory lock stays held after sign-out"
        );

        let exp = at(7_200);
        let (answer, events) = apply_with(
            &mut other,
            &keys,
            &target,
            IDLE,
            PRIMARY_AUDIENCE,
            Some(PRIMARY_AUDIENCE),
            renewed_grant(
                "synthetic-access-rotated-after-sign-out",
                exp,
                Some("synthetic-refresh-rotated-after-sign-out"),
            ),
        )
        .await;
        assert!(events.is_empty());
        assert!(
            assert_rejected(
                answer,
                "synthetic-access-rotated-after-sign-out",
                exp,
                Some("synthetic-refresh-rotated-after-sign-out"),
                0,
            )
            .is_none(),
            "session was already removed by sign-out"
        );
        assert!(review_entries(&other, &target).await.is_empty());
        assert_eq!(rows(&other, &named).await, after_sign_out);
        assert!(
            !is_free(&other, &target).await,
            "renewal advisory lock stays held through apply_renewed"
        );

        release_renewal_lock(held, &other, &target).await;
        schema.drop().await;
    }

    #[tokio::test]
    async fn touch_and_acting_for_complete_under_held_renewal_lock_and_apply_renewed_preserves_latest_choice(
    ) {
        let schema = sessions_schema().await;
        let (mut lock_holder, mut other) = (schema.connect().await, schema.connect().await);
        let keys = keys();
        let named = Named::new(&["target", "other"]);
        let target = named.get("target");

        let mut initial = payload("target");
        initial.acting_for = None;
        store_payload(&other, &keys, &target, &initial, 3_600, -120).await;
        add_sealed_session(&other, &named.get("other"), "other", 3_600, -120).await;
        set_backoff(&other, &target).await;
        let before = rows(&other, &named).await;

        let held = hold_renewal_lock(&mut lock_holder, &other, &target).await;

        // Touching read completes under the renewal lock and advances `last_seen`.
        let (touched_read, _, events) = capture_store_logs(read(&mut other, &target, true)).await;
        assert!(events.is_empty());
        let touched_read = ok(touched_read, "touch session under held renewal lock");
        assert!(touched_read.ended.is_none());
        assert_eq!(touched_read.unreadable, 0);
        let live_after_touch = ok(
            touched_read.session.ok_or(()),
            "session stays live after touch",
        );
        assert_eq!(named.name(&live_after_touch.key), "target");
        assert!(
            live_after_touch.payload.subject == "synthetic-subject-target"
                && refresh_token(&live_after_touch.payload) == Some("synthetic-refresh-target"),
            "touch read returns the target session"
        );
        let after_touch = rows(&other, &named).await;
        assert_ne!(after_touch["target"].version, before["target"].version);
        assert!(after_touch["target"].last_seen >= before["target"].last_seen + 60.0);
        assert_eq!(after_touch["target"].deadline, before["target"].deadline);
        assert_eq!(
            after_touch["target"].renew_failures,
            before["target"].renew_failures
        );
        assert_eq!(
            after_touch["target"].renew_retry_at,
            before["target"].renew_retry_at
        );
        assert_eq!(after_touch["other"], before["other"]);

        // Setting acting-for completes under the renewal lock, and subsequent
        // `apply_renewed` preserves that chosen party.
        let (set_answer, _, events) = capture_store_logs(guarded(
            set_acting_for(
                &mut other,
                &keys,
                &target,
                IDLE,
                None,
                ActingForPayload {
                    register: "urn:register:alpha".to_owned(),
                    party: "party-1".to_owned(),
                },
            ),
            "set acting-for under held renewal lock in time",
        ))
        .await;
        assert!(events.is_empty());
        assert_eq!(set_answer, Ok(SetActingFor::Stored));
        let after_set = rows(&other, &named).await;
        assert_ne!(after_set["target"].version, after_touch["target"].version);
        assert_eq!(
            after_set["target"].last_seen,
            after_touch["target"].last_seen
        );

        let exp1 = at(7_200);
        let renew_set_window = apply_stored(
            &mut other,
            &keys,
            &target,
            PRIMARY_AUDIENCE,
            None,
            renewed_grant(
                "synthetic-access-under-lock-set",
                exp1,
                Some("synthetic-refresh-under-lock-set"),
            ),
        )
        .await;
        let after_renew_set_rows = rows(&other, &named).await;
        assert_rewritten_cleared_backoff(&after_set["target"], &after_renew_set_rows["target"]);
        let session = read_live(&mut other, &keys, &target).await;
        assert_renewed_session_state(
            &session,
            "synthetic-access-under-lock-set",
            exp1,
            "synthetic-refresh-under-lock-set",
            renew_set_window,
            Some(("urn:register:alpha", "party-1")),
        );

        // Clearing acting-for completes under the renewal lock, and subsequent
        // `apply_renewed` preserves the cleared state.
        let (cleared, _, events) = capture_store_logs(guarded(
            clear_acting_for(&mut other, &keys, &target, IDLE),
            "clear acting-for under held renewal lock in time",
        ))
        .await;
        assert!(events.is_empty());
        match ok(cleared, "clear acting-for under held renewal lock") {
            ClearActingFor::Cleared(previous) => {
                assert!(
                    previous.register == "urn:register:alpha" && previous.party == "party-1",
                    "clear acting-for returns the previously chosen party"
                );
            }
            other => panic!("expected Cleared, got {other:?}"),
        }
        let after_clear = rows(&other, &named).await;
        assert_ne!(
            after_clear["target"].version,
            after_renew_set_rows["target"].version
        );
        assert_eq!(
            after_clear["target"].last_seen,
            after_touch["target"].last_seen
        );

        let exp2 = at(10_800);
        let renew_clear_window = apply_stored(
            &mut other,
            &keys,
            &target,
            PRIMARY_AUDIENCE,
            None,
            renewed_grant(
                "synthetic-access-under-lock-clear",
                exp2,
                Some("synthetic-refresh-under-lock-clear"),
            ),
        )
        .await;
        let after_renew_clear_rows = rows(&other, &named).await;
        assert_rewritten_cleared_backoff(&after_clear["target"], &after_renew_clear_rows["target"]);
        assert_eq!(after_renew_clear_rows["other"], before["other"]);
        let session = read_live(&mut other, &keys, &target).await;
        assert_renewed_session_state(
            &session,
            "synthetic-access-under-lock-clear",
            exp2,
            "synthetic-refresh-under-lock-clear",
            renew_clear_window,
            None,
        );
        assert!(
            !is_free(&other, &target).await,
            "renewal advisory lock stays held through all operations"
        );

        release_renewal_lock(held, &other, &target).await;
        schema.drop().await;
    }

    async fn is_blocked_by(observer: &Client, blocked_pid: i32, blocker_pid: i32) -> bool {
        let row = ok(
            guarded(
                observer.query_one(
                    "SELECT COALESCE($2 = ANY(pg_blocking_pids($1)), false)",
                    &[&blocked_pid, &blocker_pid],
                ),
                "check blocking pids in time",
            )
            .await,
            "check blocking pids",
        );
        row.get(0)
    }

    #[tokio::test]
    async fn waiting_replica_reads_renewed_tokens_after_holder_applies_and_releases_renewal_lock() {
        let schema = sessions_schema().await;
        let (mut lock_holder, mut holder_store, mut waiter_lock, mut waiter_read) = (
            schema.connect().await,
            schema.connect().await,
            schema.connect().await,
            schema.connect().await,
        );
        let keys = keys();
        let named = Named::new(&["target"]);
        let target = named.get("target");

        add_sealed_session(&holder_store, &target, "target", 3_600, -120).await;
        set_backoff(&holder_store, &target).await;
        let holder_pid = backend_pid(&lock_holder).await;
        let waiter_pid = backend_pid(&waiter_lock).await;

        let held = hold_renewal_lock(&mut lock_holder, &holder_store, &target).await;
        let waiting = ok(
            guarded(
                waiter_lock.transaction(),
                "open waiting renewal transaction in time",
            )
            .await,
            "open waiting renewal transaction",
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        let exp = at(7_200);
        let (wait_result, renew_window) = tokio::join!(
            guarded(
                wait_renewal_lock(&waiting, &target, deadline),
                "waiting replica acquires renewal lock in time",
            ),
            async {
                wait_for_lock(&holder_store, waiter_pid).await;
                assert!(
                    is_blocked_by(&holder_store, waiter_pid, holder_pid).await,
                    "waiting replica is blocked by the renewal lock holder before apply"
                );
                let renew_window = apply_stored(
                    &mut holder_store,
                    &keys,
                    &target,
                    PRIMARY_AUDIENCE,
                    None,
                    renewed_grant(
                        "synthetic-access-renewed-by-holder",
                        exp,
                        Some("synthetic-refresh-rotated-by-holder"),
                    ),
                )
                .await;
                assert!(
                    is_blocked_by(&holder_store, waiter_pid, holder_pid).await,
                    "waiting replica stays blocked until the renewal lock is released"
                );
                ok(
                    guarded(held.commit(), "release holder renewal lock in time").await,
                    "release holder renewal lock",
                );
                renew_window
            }
        );

        assert_eq!(wait_result, Ok(()));
        assert!(
            !is_free(&holder_store, &target).await,
            "waiting replica holds the renewal advisory lock"
        );

        let (session, _, events) =
            capture_store_logs(read_live(&mut waiter_read, &keys, &target)).await;
        assert!(events.is_empty());
        assert_eq!(named.name(&session.key), "target");
        assert!(
            session.payload.grants.len() == 1
                && session.payload.grants[0].audience == PRIMARY_AUDIENCE
                && session.payload.subject == "synthetic-subject-target",
            "waiting replica reads the target session"
        );
        assert_renewed_session_state(
            &session,
            "synthetic-access-renewed-by-holder",
            exp,
            "synthetic-refresh-rotated-by-holder",
            renew_window,
            Some(("synthetic-register-target", "synthetic-party-target")),
        );

        release_renewal_lock(waiting, &holder_store, &target).await;
        schema.drop().await;
    }

    /// A session whose review grant holds `token` until `expires_at`.
    fn review_payload(tag: &str, token: &str, expires_at: OffsetDateTime) -> SessionPayload {
        let mut session = multi_grant_payload(tag);
        let grant = ok(
            session
                .grants
                .iter_mut()
                .find(|grant| grant.audience == REVIEW_AUDIENCE)
                .ok_or(()),
            "a review grant",
        );
        grant.access_token = secret(token);
        grant.expires_at = expires_at;
        session
    }

    /// What a review read of `token` found: `missing`, `ambiguous`, or `one`.
    async fn review_found(
        client: &mut Client,
        sealing_keys: &SealingKeys,
        token: &str,
    ) -> &'static str {
        let read = ok(
            guarded(
                review::review_read(
                    client,
                    sealing_keys,
                    &bearer_digest(token),
                    Some(REVIEW_AUDIENCE),
                    IDLE,
                ),
                "review read in time",
            )
            .await,
            "review read",
        );
        match read.found {
            ReviewFound::Missing => "missing",
            ReviewFound::Ambiguous => "ambiguous",
            ReviewFound::One(_) => "one",
        }
    }

    /// The digests of the earlier review bearers `key`'s seal holds, in order.
    async fn earlier_bearers(
        client: &mut Client,
        sealing_keys: &SealingKeys,
        key: &[u8; 32],
    ) -> Vec<[u8; 32]> {
        read_live(client, sealing_keys, key)
            .await
            .payload
            .earlier_review_bearers
            .iter()
            .map(|bearer| bearer.digest)
            .collect()
    }

    async fn sealed_deadline(
        client: &mut Client,
        sealing_keys: &SealingKeys,
        key: &[u8; 32],
    ) -> OffsetDateTime {
        read_live(client, sealing_keys, key).await.payload.deadline
    }

    async fn renew_review(
        client: &mut Client,
        sealing_keys: &SealingKeys,
        key: &[u8; 32],
        token: &str,
        expires_at: OffsetDateTime,
    ) {
        apply_stored(
            client,
            sealing_keys,
            key,
            REVIEW_AUDIENCE,
            Some(REVIEW_AUDIENCE),
            renewed_grant(token, expires_at, None),
        )
        .await;
    }

    #[tokio::test]
    async fn an_earlier_review_bearer_lasts_until_its_sealed_expiry_whatever_its_entry_says() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let keys = keys();
        let target = Named::new(&["target"]).get("target");
        let first_expiry = review::tests::from_database_now(&client, 5).await;
        let initial = review_payload("target", "review-first", first_expiry);
        store_payload(&client, &keys, &target, &initial, 3_600, -120).await;
        review::tests::remember(
            &mut client,
            &bearer_digest("review-first"),
            &target,
            first_expiry,
        )
        .await;
        let later = review::tests::from_database_now(&client, 600).await;
        renew_review(&mut client, &keys, &target, "review-second", later).await;

        for token in ["review-first", "review-second"] {
            assert_eq!(
                review_found(&mut client, &keys, token).await,
                "one",
                "{token}"
            );
        }

        // Past the first bearer's expiry, with its entry moved an hour on.
        tokio::time::sleep(Duration::from_millis(5_100)).await;
        change_review_expiry(&client, "review-first").await;
        assert_eq!(
            review_found(&mut client, &keys, "review-first").await,
            "missing"
        );
        assert_eq!(
            review_found(&mut client, &keys, "review-second").await,
            "one"
        );
        schema.drop().await;
    }

    async fn change_review_expiry(client: &Client, token: &str) {
        let changed = ok(
            guarded(
                client.execute(
                    "UPDATE review_tokens SET expires_at = now() + interval '1 hour' \
                     WHERE bearer_digest = $1",
                    &[&bearer_digest(token).as_slice()],
                ),
                "move the entry's expiry in time",
            )
            .await,
            "move the entry's expiry",
        );
        assert_eq!(changed, 1);
    }

    #[tokio::test]
    async fn earlier_review_bearers_follow_every_rewrite_and_stay_bounded() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let (v1_only, rotated) = (keys(), rotating_keys());
        let target = Named::new(&["target"]).get("target");
        let expiry = review::tests::from_database_now(&client, 600).await;
        let initial = review_payload("target", "review-0", expiry);
        store_payload(&client, &v1_only, &target, &initial, 3_600, -120).await;

        // A renewal that returns the same token keeps nothing, nor does a
        // renewal of another audience.
        renew_review(&mut client, &v1_only, &target, "review-0", expiry).await;
        apply_stored(
            &mut client,
            &v1_only,
            &target,
            PRIMARY_AUDIENCE,
            Some(REVIEW_AUDIENCE),
            renewed_grant("synthetic-access-next", expiry, None),
        )
        .await;
        assert!(earlier_bearers(&mut client, &v1_only, &target)
            .await
            .is_empty());

        // Each different token keeps the one it replaced, up to the bound.
        for index in 1..=5 {
            let token = format!("review-{index}");
            renew_review(&mut client, &v1_only, &target, &token, expiry).await;
        }
        let kept: Vec<[u8; 32]> = (1..=4)
            .map(|index| bearer_digest(&format!("review-{index}")))
            .collect();
        assert_eq!(earlier_bearers(&mut client, &v1_only, &target).await, kept);
        assert_eq!(
            sealed_deadline(&mut client, &v1_only, &target).await,
            initial.deadline
        );

        // An expired one is dropped at the next rewrite: here a party choice,
        // which also keeps the rest.
        let gone = review::tests::from_database_now(&client, -1).await;
        reseal(&client, &target, |payload| {
            payload.earlier_review_bearers.remove(0);
            payload.earlier_review_bearers.insert(
                0,
                EarlierBearer {
                    digest: bearer_digest("review-expired"),
                    expires_at: gone,
                },
            );
        })
        .await;
        let chosen = ActingForPayload {
            register: "synthetic-register-chosen".to_owned(),
            party: "synthetic-party-chosen".to_owned(),
        };
        let current = initial.acting_for.as_ref().map(|pair| ActingForPayload {
            register: pair.register.clone(),
            party: pair.party.clone(),
        });
        let chose = ok(
            guarded(
                set_acting_for(
                    &mut client,
                    &v1_only,
                    &target,
                    IDLE,
                    current.as_ref(),
                    chosen,
                ),
                "choose a party in time",
            )
            .await,
            "choose a party",
        );
        assert_eq!(chose, SetActingFor::Stored);
        assert_eq!(
            earlier_bearers(&mut client, &v1_only, &target).await,
            &kept[1..]
        );
        assert_eq!(
            sealed_deadline(&mut client, &v1_only, &target).await,
            initial.deadline
        );

        // A rewrite under a rotated key keeps them too.
        let cleared = ok(
            guarded(
                clear_acting_for(&mut client, &rotated, &target, IDLE),
                "clear the party in time",
            )
            .await,
            "clear the party",
        );
        assert!(matches!(cleared, ClearActingFor::Cleared(_)));
        assert_eq!(
            stored_seal(&client, &target).await.key_version,
            i64::from(V2_KEY_VERSION)
        );
        assert_eq!(
            earlier_bearers(&mut client, &rotated, &target).await,
            &kept[1..]
        );
        assert_eq!(
            sealed_deadline(&mut client, &rotated, &target).await,
            initial.deadline
        );
        schema.drop().await;
    }
}

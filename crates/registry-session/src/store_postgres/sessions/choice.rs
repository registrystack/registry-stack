// SPDX-License-Identifier: Apache-2.0

//! Party choice set and clear in the PostgreSQL session store.
//!
//! Both operations go through the backend's single sealed-row rewrite step:
//! lock the session row (`SELECT ... FOR UPDATE`), open its seal, compare or
//! clear `acting_for`, and only when the choice actually changed, reseal under
//! the current key with a fresh nonce, update `person_digest` under the
//! current key, write the row without changing `last_seen` or renewal columns,
//! and commit.

use std::time::Duration;

use tokio_postgres::Client;

use super::{
    rewrite_session, RewriteDecision, RewriteEffects, RewriteOutcome, SessionsUnavailable,
};
use crate::store_payload::ActingForPayload;
use crate::store_seal::SealingKeys;

/// What setting a session's chosen party answered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SetActingFor {
    /// The chosen party is stored in the session's seal.
    Stored,
    /// No live readable session exists under that key.
    SessionGone,
    /// The stored choice did not match `expected`; nothing was written.
    Changed,
}

/// What clearing a session's chosen party answered.
#[derive(Debug)]
pub(crate) enum ClearActingFor {
    /// No live readable session exists under that key.
    SessionGone,
    /// The live session held no chosen party; nothing was written.
    NothingStored,
    /// The chosen party removed from the session's seal.
    Cleared(ActingForPayload),
}

/// Conditionally sets the chosen party of the live session `key` to `choice`
/// when its stored choice matches `expected` exactly.
pub(crate) async fn set_acting_for(
    client: &mut Client,
    keys: &SealingKeys,
    key: &[u8; 32],
    idle_lifetime: Duration,
    expected: Option<&ActingForPayload>,
    choice: ActingForPayload,
) -> Result<SetActingFor, SessionsUnavailable> {
    let outcome = rewrite_session(
        client,
        keys,
        key,
        idle_lifetime,
        RewriteEffects::default(),
        |payload, _| {
            if !same_acting_for(payload.acting_for.as_ref(), expected) {
                return RewriteDecision::Keep(SetActingFor::Changed);
            }
            if same_acting_for(payload.acting_for.as_ref(), Some(&choice)) {
                return RewriteDecision::Keep(SetActingFor::Stored);
            }
            payload.acting_for = Some(choice);
            RewriteDecision::Write(SetActingFor::Stored)
        },
    )
    .await?;
    Ok(match outcome {
        RewriteOutcome::Missing | RewriteOutcome::Over | RewriteOutcome::Unreadable => {
            SetActingFor::SessionGone
        }
        RewriteOutcome::Applied(answer) => answer,
    })
}

/// Clears the chosen party of the live session `key`, returning the exact pair
/// that was stored.
pub(crate) async fn clear_acting_for(
    client: &mut Client,
    keys: &SealingKeys,
    key: &[u8; 32],
    idle_lifetime: Duration,
) -> Result<ClearActingFor, SessionsUnavailable> {
    let outcome = rewrite_session(
        client,
        keys,
        key,
        idle_lifetime,
        RewriteEffects::default(),
        |payload, _| match payload.acting_for.take() {
            Some(previous) => RewriteDecision::Write(ClearActingFor::Cleared(previous)),
            None => RewriteDecision::Keep(ClearActingFor::NothingStored),
        },
    )
    .await?;
    Ok(match outcome {
        RewriteOutcome::Missing | RewriteOutcome::Over | RewriteOutcome::Unreadable => {
            ClearActingFor::SessionGone
        }
        RewriteOutcome::Applied(answer) => answer,
    })
}

fn same_acting_for(stored: Option<&ActingForPayload>, expected: Option<&ActingForPayload>) -> bool {
    match (stored, expected) {
        (None, None) => true,
        (Some(stored), Some(expected)) => {
            stored.register == expected.register && stored.party == expected.party
        }
        _ => false,
    }
}

#[cfg(all(test, feature = "postgres-test"))]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use tokio_postgres::Client;

    use super::super::tests::{
        backend_pid, change, lost_connection, payload, race_on_row, refresh_token, rows,
        sessions_schema, store_sealed, v1_v2_rotation_keys, Row, IDLE,
    };
    use super::super::{
        clear_acting_for, read_session, set_acting_for, ClearActingFor, SessionsUnavailable,
        SetActingFor,
    };
    use crate::store_payload::ActingForPayload;
    use crate::store_postgres::tests::{
        assert_unreadable_read_log, capture_store_logs, guarded, keys, ok, Named, Scratch,
    };
    use crate::store_seal::{seal, SealingKeys, Table, NONCE_BYTES};

    type Choice<'a> = (&'a str, &'a str);

    const ALPHA: Choice<'static> = ("urn:register:alpha", "party-1");
    const BETA: Choice<'static> = ("urn:register:beta", "party-2");
    const GAMMA: Choice<'static> = ("urn:register:gamma", "party-3");

    #[derive(Debug, Eq, PartialEq)]
    struct StoredSeal {
        person_digest: Vec<u8>,
        key_version: i64,
        nonce: Vec<u8>,
        sealed: Vec<u8>,
    }

    fn pair((register, party): Choice<'_>) -> ActingForPayload {
        ActingForPayload {
            register: register.to_owned(),
            party: party.to_owned(),
        }
    }

    async fn add_sessions(
        client: &Client,
        keys: &SealingKeys,
        named: &Named,
        specs: &[(&str, Option<Choice<'_>>, i64, i64)],
    ) {
        for &(name, acting_for, deadline, last_seen) in specs {
            let key = named.get(name);
            let mut session = payload(name);
            session.acting_for = acting_for.map(pair);
            let digests = ok(
                keys.person_digests(&session.issuer, &session.subject),
                "compute the person digest",
            );
            let plaintext = ok(session.encode(), "the payload encodes");
            let sealed = ok(
                seal(keys, Table::Sessions, &key, &plaintext),
                "the payload seals",
            );
            store_sealed(client, &key, &digests.current, &sealed, deadline, last_seen).await;
        }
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

    async fn stored_seals(
        client: &Client,
        named: &Named,
        names: &[&'static str],
    ) -> BTreeMap<&'static str, StoredSeal> {
        let mut seals = BTreeMap::new();
        for &name in names {
            seals.insert(name, stored_seal(client, &named.get(name)).await);
        }
        seals
    }

    async fn set_with(
        client: &mut Client,
        keys: &SealingKeys,
        key: &[u8; 32],
        idle: Duration,
        expected: Option<Choice<'_>>,
        choice: Choice<'_>,
    ) -> (
        Result<SetActingFor, SessionsUnavailable>,
        Vec<serde_json::Value>,
    ) {
        let expected = expected.map(pair);
        let (answer, _, events) = capture_store_logs(guarded(
            set_acting_for(client, keys, key, idle, expected.as_ref(), pair(choice)),
            "set acting-for in time",
        ))
        .await;
        (answer, events)
    }

    async fn set(
        client: &mut Client,
        keys: &SealingKeys,
        key: &[u8; 32],
        expected: Option<Choice<'_>>,
        choice: Choice<'_>,
    ) -> Result<SetActingFor, SessionsUnavailable> {
        let (answer, events) = set_with(client, keys, key, IDLE, expected, choice).await;
        assert!(events.is_empty());
        answer
    }

    async fn clear_with(
        client: &mut Client,
        keys: &SealingKeys,
        key: &[u8; 32],
        idle: Duration,
    ) -> (
        Result<ClearActingFor, SessionsUnavailable>,
        Vec<serde_json::Value>,
    ) {
        let (answer, _, events) = capture_store_logs(guarded(
            clear_acting_for(client, keys, key, idle),
            "clear acting-for in time",
        ))
        .await;
        (answer, events)
    }

    async fn clear(
        client: &mut Client,
        keys: &SealingKeys,
        key: &[u8; 32],
    ) -> Result<ClearActingFor, SessionsUnavailable> {
        let (answer, events) = clear_with(client, keys, key, IDLE).await;
        assert!(events.is_empty());
        answer
    }

    fn assert_cleared(answer: Result<ClearActingFor, SessionsUnavailable>, expected: Choice<'_>) {
        match answer {
            Ok(ClearActingFor::Cleared(previous)) => {
                assert_eq!(
                    (previous.register.as_str(), previous.party.as_str()),
                    expected
                );
            }
            other => panic!("expected Cleared, got {other:?}"),
        }
    }

    fn assert_rewritten_row(before: &Row, after: &Row) {
        assert_ne!(after.version, before.version);
        assert_eq!(after.deadline, before.deadline);
        assert_eq!(after.last_seen, before.last_seen);
        assert_eq!(after.renew_failures, before.renew_failures);
        assert_eq!(after.renew_retry_at, before.renew_retry_at);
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

    async fn assert_stored_session(
        client: &mut Client,
        keys: &SealingKeys,
        named: &Named,
        name: &str,
        expected_choice: Option<Choice<'_>>,
    ) {
        let (opened, _, events) = capture_store_logs(guarded(
            read_session(client, keys, &named.get(name), IDLE, false),
            "read session in time",
        ))
        .await;
        let opened = ok(opened, "read session");
        assert!(events.is_empty());
        assert_eq!(opened.unreadable, 0);
        let session = ok(opened.session.ok_or(()), "session stays live");
        assert_eq!(session.payload.subject, format!("synthetic-subject-{name}"));
        assert_eq!(
            session
                .payload
                .grants
                .first()
                .map(|grant| grant.access_token.as_str()),
            Some(format!("synthetic-access-{name}").as_str())
        );
        assert_eq!(
            refresh_token(&session.payload),
            Some(format!("synthetic-refresh-{name}").as_str())
        );
        let actual = session
            .payload
            .acting_for
            .as_ref()
            .map(|choice| (choice.register.as_str(), choice.party.as_str()));
        assert_eq!(actual, expected_choice, "unexpected acting_for for {name}");
    }

    /// Makes every commit that updated a `sessions` row in `schema` fail. A
    /// deferred constraint trigger refuses the commit after the `UPDATE` has
    /// already run inside the transaction.
    async fn refuse_update_commits(client: &Client, schema: &Scratch) {
        ok(
            guarded(
                client.batch_execute(&format!(
                    "CREATE FUNCTION {name}.refuse_update_commit() RETURNS trigger \
                     LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic refusal'; END $$; \
                     CREATE CONSTRAINT TRIGGER refuse_update_commit AFTER UPDATE ON {name}.sessions \
                     DEFERRABLE INITIALLY DEFERRED FOR EACH ROW \
                     EXECUTE FUNCTION {name}.refuse_update_commit()",
                    name = schema.name
                )),
                "install the deferred update commit refusal trigger in time",
            )
            .await,
            "install the deferred update commit refusal trigger",
        );
    }

    #[test]
    fn clear_acting_for_debug_redacts_register_and_party() {
        let cleared = ClearActingFor::Cleared(pair((
            "urn:register:synthetic-secret",
            "synthetic-party-secret",
        )));
        let rendered = format!("{cleared:?}");
        assert!(rendered.contains("Cleared"));
        assert!(rendered.contains("ActingForPayload"));
        for forbidden in ["synthetic-secret", "synthetic-party-secret"] {
            assert!(
                !rendered.contains(forbidden),
                "ClearActingFor Debug must not contain {forbidden}"
            );
        }
    }

    #[tokio::test]
    async fn set_acting_for_updates_matching_choice_preserves_columns_and_refreshes_nonce() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let keys = keys();
        let named = Named::new(&["target", "within allowance", "other"]);
        let idle = i64::try_from(IDLE.as_secs()).unwrap_or(i64::MAX);
        // Last seen two minutes ago, so a touching read would move it; a choice
        // rewrite must never touch `last_seen` or renewal columns.
        add_sessions(
            &client,
            &keys,
            &named,
            &[
                ("target", None, 3_600, -120),
                ("within allowance", None, 3_600, -idle - 30),
                (
                    "other",
                    Some(("urn:register:other", "party-other")),
                    3_600,
                    -120,
                ),
            ],
        )
        .await;
        let target = named.get("target");
        change(
            &client,
            &target,
            "renew_failures = 2, renew_retry_at = now() + interval '30 seconds'",
            None,
        )
        .await;

        let mut prev_rows = rows(&client, &named).await;
        let mut prev_seal = stored_seal(&client, &target).await;
        let original_digest = prev_seal.person_digest.clone();
        let allowance_last_seen = prev_rows["within allowance"].last_seen;

        for (expected, next) in [
            // None -> Some(first_choice)
            (None, ALPHA),
            // Some(first_choice) -> Some(second_choice)
            (Some(ALPHA), BETA),
        ] {
            assert_eq!(
                set(&mut client, &keys, &target, expected, next).await,
                Ok(SetActingFor::Stored)
            );
            let after = rows(&client, &named).await;
            let after_seal = stored_seal(&client, &target).await;
            assert_rewritten_row(&prev_rows["target"], &after["target"]);
            assert_eq!(after["other"], prev_rows["other"]);
            assert_resealed(&prev_seal, &after_seal, 7, &original_digest);
            assert_stored_session(&mut client, &keys, &named, "target", Some(next)).await;
            prev_rows = after;
            prev_seal = after_seal;
        }

        // Idle past IDLE but within the 60s touch allowance: still live, and
        // still does not touch `last_seen`.
        let allowance = named.get("within allowance");
        assert_eq!(
            set(&mut client, &keys, &allowance, None, GAMMA).await,
            Ok(SetActingFor::Stored)
        );
        let after_allowance = rows(&client, &named).await;
        assert_eq!(
            after_allowance["within allowance"].last_seen,
            allowance_last_seen
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn set_acting_for_returns_changed_on_mismatch_and_skips_write_on_no_op() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let keys = keys();
        let named = Named::new(&["empty", "chosen"]);
        add_sessions(
            &client,
            &keys,
            &named,
            &[
                ("empty", None, 3_600, -120),
                ("chosen", Some(ALPHA), 3_600, -120),
            ],
        )
        .await;

        let before = rows(&client, &named).await;
        let before_seals = stored_seals(&client, &named, &["empty", "chosen"]).await;

        for (row, expected, choice, outcome) in [
            // Expected Some when stored is None.
            ("empty", Some(ALPHA), BETA, SetActingFor::Changed),
            // Mismatches on chosen row: expected None (even when choice equals
            // stored), wrong party in same register, and wrong register with same
            // party.
            ("chosen", None, BETA, SetActingFor::Changed),
            ("chosen", None, ALPHA, SetActingFor::Changed),
            (
                "chosen",
                Some(("urn:register:alpha", "party-other")),
                BETA,
                SetActingFor::Changed,
            ),
            (
                "chosen",
                Some(("urn:register:other", "party-1")),
                BETA,
                SetActingFor::Changed,
            ),
            // Exact match with the already-stored pair is a no-op: answers Stored
            // without rewriting the row.
            ("chosen", Some(ALPHA), ALPHA, SetActingFor::Stored),
        ] {
            let key = named.get(row);
            assert_eq!(
                set(&mut client, &keys, &key, expected, choice).await,
                Ok(outcome)
            );
        }

        assert_eq!(rows(&client, &named).await, before);
        assert_eq!(
            stored_seals(&client, &named, &["empty", "chosen"]).await,
            before_seals
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn clear_acting_for_returns_true_previous_and_skips_write_when_none() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let keys = keys();
        let named = Named::new(&["chosen", "empty", "other"]);
        add_sessions(
            &client,
            &keys,
            &named,
            &[
                ("chosen", Some(ALPHA), 3_600, -120),
                ("empty", None, 3_600, -120),
                ("other", Some(BETA), 3_600, -120),
            ],
        )
        .await;
        let chosen = named.get("chosen");
        let empty = named.get("empty");
        change(
            &client,
            &chosen,
            "renew_failures = 3, renew_retry_at = now() + interval '20 seconds'",
            None,
        )
        .await;

        let before = rows(&client, &named).await;
        let before_seals = stored_seals(&client, &named, &["empty", "chosen"]).await;

        // Clearing when already None writes nothing.
        assert!(matches!(
            clear(&mut client, &keys, &empty).await,
            Ok(ClearActingFor::NothingStored)
        ));
        assert_eq!(rows(&client, &named).await, before);
        assert_eq!(stored_seal(&client, &empty).await, before_seals["empty"]);

        // Clearing a stored pair returns the exact pair and reseals without
        // touching `last_seen` or renewal columns.
        assert_cleared(clear(&mut client, &keys, &chosen).await, ALPHA);
        let after_clear = rows(&client, &named).await;
        let after_chosen_seal = stored_seal(&client, &chosen).await;
        assert_rewritten_row(&before["chosen"], &after_clear["chosen"]);
        assert_eq!(after_clear["empty"], before["empty"]);
        assert_eq!(after_clear["other"], before["other"]);
        assert_resealed(
            &before_seals["chosen"],
            &after_chosen_seal,
            7,
            &before_seals["chosen"].person_digest,
        );
        assert_stored_session(&mut client, &keys, &named, "chosen", None).await;

        // Repeating clear on the now-empty row writes nothing.
        assert!(matches!(
            clear(&mut client, &keys, &chosen).await,
            Ok(ClearActingFor::NothingStored)
        ));
        assert_eq!(rows(&client, &named).await, after_clear);
        assert_eq!(stored_seal(&client, &chosen).await, after_chosen_seal);
        schema.drop().await;
    }

    #[tokio::test]
    async fn choice_rewrite_rotates_seal_nonce_and_person_digest_to_current_key() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let (v1_only, rotated, v2_only) = v1_v2_rotation_keys();

        let old = ("urn:register:old", "party-old");
        let new_choice = ("urn:register:new", "party-new");
        let named = Named::new(&["for set", "for clear", "no-op"]);
        add_sessions(
            &client,
            &v1_only,
            &named,
            &[
                ("for set", None, 3_600, -120),
                ("for clear", Some(old), 3_600, -120),
                ("no-op", None, 3_600, -120),
            ],
        )
        .await;

        let before = rows(&client, &named).await;
        let before_seals = stored_seals(&client, &named, &["for set", "for clear", "no-op"]).await;
        for seal in before_seals.values() {
            assert_eq!(seal.key_version, 1);
        }

        // Rewrite via set_acting_for migrates seal, fresh nonce, and
        // person_digest to v2.
        let for_set = named.get("for set");
        assert_eq!(
            set(&mut client, &rotated, &for_set, None, new_choice).await,
            Ok(SetActingFor::Stored)
        );

        // Rewrite via clear_acting_for migrates seal, fresh nonce, and
        // person_digest to v2.
        let for_clear = named.get("for clear");
        assert_cleared(clear(&mut client, &rotated, &for_clear).await, old);

        // A no-op clear under rotated keys leaves the v1 row untouched.
        let noop = named.get("no-op");
        assert!(matches!(
            clear(&mut client, &rotated, &noop).await,
            Ok(ClearActingFor::NothingStored)
        ));

        let after = rows(&client, &named).await;
        assert_eq!(after["no-op"], before["no-op"]);
        assert_eq!(stored_seal(&client, &noop).await, before_seals["no-op"]);

        for name in ["for set", "for clear"] {
            let expected_payload = payload(name);
            let expected_v2_digest = ok(
                v2_only.person_digests(&expected_payload.issuer, &expected_payload.subject),
                "compute expected v2 digest",
            )
            .current;
            let after_seal = stored_seal(&client, &named.get(name)).await;
            assert_rewritten_row(&before[name], &after[name]);
            assert_resealed(&before_seals[name], &after_seal, 2, &expected_v2_digest);
            assert_ne!(after_seal.person_digest, before_seals[name].person_digest);
        }

        // After previous (v1) is retired, both rewritten rows still open under
        // v2 alone with their updated choices and preserved tokens.
        for (name, expected_choice) in [("for set", Some(new_choice)), ("for clear", None)] {
            assert_stored_session(&mut client, &v2_only, &named, name, expected_choice).await;
        }
        schema.drop().await;
    }

    #[tokio::test]
    async fn choice_operations_treat_missing_over_and_unreadable_as_session_gone_and_keep_rows() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let keys = keys();
        let idle = i64::try_from(IDLE.as_secs()).unwrap_or(i64::MAX);
        let named = Named::new(&[
            "missing",
            "past deadline",
            "idle over",
            "wrong key live",
            "tampered live",
            "wrong key over",
        ]);
        add_sessions(
            &client,
            &keys,
            &named,
            &[
                ("past deadline", Some(ALPHA), -60, 0),
                ("idle over", Some(ALPHA), 3_600, -idle - 90),
                ("wrong key live", Some(ALPHA), 3_600, -120),
                ("tampered live", Some(ALPHA), 3_600, -120),
                ("wrong key over", Some(ALPHA), -60, 0),
            ],
        )
        .await;
        for name in ["wrong key live", "wrong key over"] {
            change(&client, &named.get(name), "key_version = 8", None).await;
        }
        change(
            &client,
            &named.get("tampered live"),
            "sealed = set_byte(sealed, 0, get_byte(sealed, 0) # 1)",
            None,
        )
        .await;
        let before = rows(&client, &named).await;

        for (name, expect_log) in [
            // Missing and over rows (even when an over row cannot open) answer
            // SessionGone with no unreadable log and stay in place for the sweep.
            ("missing", false),
            ("past deadline", false),
            ("idle over", false),
            ("wrong key over", false),
            // Live unreadable rows answer SessionGone, emit the A2 fixed error log
            // once per call, and stay untouched so restoring the key recovers them.
            ("wrong key live", true),
            ("tampered live", true),
        ] {
            let key = named.get(name);
            let (set_answer, set_events) =
                set_with(&mut client, &keys, &key, IDLE, None, BETA).await;
            assert_eq!(set_answer, Ok(SetActingFor::SessionGone));
            let (clear_answer, clear_events) = clear_with(&mut client, &keys, &key, IDLE).await;
            assert!(matches!(clear_answer, Ok(ClearActingFor::SessionGone)));
            for events in [&set_events, &clear_events] {
                if expect_log {
                    assert_unreadable_read_log(events);
                } else {
                    assert!(events.is_empty(), "no log expected for {name}");
                }
            }
        }

        assert_eq!(rows(&client, &named).await, before);

        // Restoring the key version recovers the retained live row.
        let recovered = named.get("wrong key live");
        change(&client, &recovered, "key_version = 7", None).await;
        assert_eq!(
            set(&mut client, &keys, &recovered, Some(ALPHA), GAMMA).await,
            Ok(SetActingFor::Stored)
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn choice_operations_fail_closed_on_lost_connection_and_refused_commit() {
        let schema = sessions_schema().await;
        let mut client = schema.connect().await;
        let keys = keys();
        let named = Named::new(&["for set", "for clear"]);
        add_sessions(
            &client,
            &keys,
            &named,
            &[
                ("for set", None, 3_600, -120),
                ("for clear", Some(ALPHA), 3_600, -120),
            ],
        )
        .await;
        let for_set = named.get("for set");
        let for_clear = named.get("for clear");
        let before = rows(&client, &named).await;
        let before_seals = stored_seals(&client, &named, &["for set", "for clear"]).await;

        // Lost connection and out-of-range idle lifetime are unavailable with
        // no logs and no row changes.
        let mut lost = lost_connection(&schema).await;
        for (conn, idle) in [(&mut lost, IDLE), (&mut client, Duration::MAX)] {
            let (set_answer, set_events) = set_with(conn, &keys, &for_set, idle, None, BETA).await;
            assert_eq!(set_answer, Err(SessionsUnavailable));
            assert!(set_events.is_empty());

            let (clear_answer, clear_events) = clear_with(conn, &keys, &for_clear, idle).await;
            assert!(matches!(clear_answer, Err(SessionsUnavailable)));
            assert!(clear_events.is_empty());
        }

        // Refused commit on UPDATE: writing calls fail closed with
        // SessionsUnavailable and leave rows unchanged, while non-writing calls
        // (mismatch, no-op set, clear when None) never execute UPDATE and
        // still succeed.
        refuse_update_commits(&client, &schema).await;

        for (key, expected, choice, outcome) in [
            (&for_set, None, BETA, Err(SessionsUnavailable)),
            (&for_set, Some(ALPHA), BETA, Ok(SetActingFor::Changed)),
            (&for_clear, Some(ALPHA), ALPHA, Ok(SetActingFor::Stored)),
        ] {
            assert_eq!(
                set(&mut client, &keys, key, expected, choice).await,
                outcome
            );
        }
        assert!(matches!(
            clear(&mut client, &keys, &for_clear).await,
            Err(SessionsUnavailable)
        ));
        assert!(matches!(
            clear(&mut client, &keys, &for_set).await,
            Ok(ClearActingFor::NothingStored)
        ));

        assert_eq!(rows(&client, &named).await, before);
        assert_eq!(
            stored_seals(&client, &named, &["for set", "for clear"]).await,
            before_seals
        );
        schema.drop().await;
    }

    #[tokio::test]
    async fn concurrent_set_acting_for_from_same_expected_stores_one_and_returns_changed() {
        let schema = sessions_schema().await;
        let (mut holder, mut first, mut second, observer) = (
            schema.connect().await,
            schema.connect().await,
            schema.connect().await,
            schema.connect().await,
        );
        let keys = keys();
        let named = Named::new(&["from none", "from chosen"]);
        add_sessions(
            &holder,
            &keys,
            &named,
            &[
                ("from none", None, 3_600, -120),
                ("from chosen", Some(ALPHA), 3_600, -120),
            ],
        )
        .await;
        for name in ["from none", "from chosen"] {
            change(
                &holder,
                &named.get(name),
                "renew_failures = 2, renew_retry_at = now() + interval '30 seconds'",
                None,
            )
            .await;
        }
        let before = rows(&holder, &named).await;
        let before_seals = stored_seals(&holder, &named, &["from none", "from chosen"]).await;
        let pids = [backend_pid(&first).await, backend_pid(&second).await];

        for (name, expected, left_choice, right_choice) in [
            ("from none", None, ALPHA, BETA),
            ("from chosen", Some(ALPHA), BETA, GAMMA),
        ] {
            let key = named.get(name);
            let expected = expected.map(pair);
            let ((left_answer, right_answer), _, events) = capture_store_logs(race_on_row(
                &mut holder,
                &observer,
                &key,
                pids,
                guarded(
                    set_acting_for(
                        &mut first,
                        &keys,
                        &key,
                        IDLE,
                        expected.as_ref(),
                        pair(left_choice),
                    ),
                    "first set acting-for in time",
                ),
                guarded(
                    set_acting_for(
                        &mut second,
                        &keys,
                        &key,
                        IDLE,
                        expected.as_ref(),
                        pair(right_choice),
                    ),
                    "second set acting-for in time",
                ),
            ))
            .await;
            assert!(events.is_empty());

            let winner = match (left_answer, right_answer) {
                (Ok(SetActingFor::Stored), Ok(SetActingFor::Changed)) => left_choice,
                (Ok(SetActingFor::Changed), Ok(SetActingFor::Stored)) => right_choice,
                other => {
                    panic!("expected one Stored and one Changed for {name}, got {other:?}")
                }
            };
            let after = rows(&holder, &named).await;
            let after_seal = stored_seal(&holder, &key).await;
            assert_rewritten_row(&before[name], &after[name]);
            assert_resealed(
                &before_seals[name],
                &after_seal,
                7,
                &before_seals[name].person_digest,
            );
            assert_stored_session(&mut holder, &keys, &named, name, Some(winner)).await;
        }
        schema.drop().await;
    }
}

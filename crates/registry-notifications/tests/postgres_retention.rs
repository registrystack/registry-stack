// SPDX-License-Identifier: Apache-2.0

//! Database-backed retention tests: a message's payload is erased
//! `retention.payloadRetentionDays` after the message reached a terminal
//! state, its record is deleted `retention.recordRetentionDays` after, a
//! submission receipt expires at the end of
//! `retention.receiptRetentionDays`, and nothing of a message
//! still sending or in an unknown outcome is ever erased.
//!
//! A message's dispatch state and its age are set directly in the schema,
//! so each case names exactly the state and the time it proves.
//!
//! Every test runs in its own schema inside the database named by
//! `NOTIFICATIONS_TEST_DATABASE_URL`. A test binary that passes because its
//! database URL is absent is not database verification, so the variable is
//! required: without it every test in this file fails on the spot.

mod support;

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::http::StatusCode;
use registry_notifications::messages::{
    idempotency_key_reference, message_id_for, MESSAGE_ACCEPTED_EVENT, SUBMIT_OPERATION,
};
use registry_notifications::retention::{
    erase_expired, erase_expired_in_batches, RetentionActor, RetentionError, RetentionSweep,
    RETENTION_ERASED_EVENT,
};
use registry_notifications::runtime::{erase_expired_as_operator, RuntimeError};
use registry_notifications_core::CallerIdentity;
use registry_platform_audit::AuditWriter;
use serde_json::Value;
use support::{
    assert_absent, assert_logs_clean, email_submission, rotated_test_audit, sender_token,
    sender_token_for, submit_to, test_audit, Harness, RefusingAuditSink, ISSUER,
    OTHER_SENDER_PRINCIPAL, SENDER_PRINCIPAL,
};
use tokio::sync::watch;
use uuid::Uuid;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// Put one message's dispatch job in `state`, last changed `age_days` ago,
/// in the shape the job table's check constraint requires of that state.
async fn settle_as(harness: &Harness, message_id: Uuid, state: &str, age_days: i32) {
    let shape = match state {
        "pending" => "next_attempt_at = now()",
        "leased" => {
            "attempt = 1, next_attempt_at = NULL, attempt_started_at = now(), \
             lease_expires_at = now() + interval '1 minute', lease_token = gen_random_uuid()"
        }
        "unknown" => "attempt = 1, next_attempt_at = NULL",
        "delivered" => "attempt = 1, next_attempt_at = NULL, delivered_at = now()",
        "dead-lettered" => "attempt = 1, next_attempt_at = NULL, dead_lettered_at = now()",
        "expired" => "next_attempt_at = NULL, expired_at = now()",
        "cancelled" => "next_attempt_at = NULL",
        other => panic!("no shape for {other}"),
    };
    let changed = harness
        .execute(
            &format!(
                "UPDATE messaging_dispatch_jobs \
                    SET state = $2, {shape}, updated_at = now() - make_interval(days => $3) \
                  WHERE message_id = $1"
            ),
            &[&message_id, &state, &age_days],
        )
        .await;
    assert_eq!(changed, 1);
}

async fn payload_erased(harness: &Harness, message_id: Uuid) -> bool {
    let row = harness
        .isolated
        .admin
        .query_one(
            "SELECT erased_at IS NOT NULL, recipient IS NULL AND subject IS NULL \
                    AND text_body IS NULL AND html_body IS NULL \
               FROM messaging_message_payloads WHERE message_id = $1",
            &[&message_id],
        )
        .await
        .unwrap();
    let (stamped, nulled): (bool, bool) = (row.get(0), row.get(1));
    assert_eq!(stamped, nulled, "an erased payload is stamped and emptied");
    stamped
}

/// How many rows name `message_id` in each table that holds part of a
/// message: the message, its payload, its job, its attempts, its receipts,
/// and its idempotency record.
async fn rows_of(harness: &Harness, message_id: Uuid) -> [i64; 6] {
    let mut counts = [0; 6];
    for (count, table) in counts.iter_mut().zip([
        "messaging_messages",
        "messaging_message_payloads",
        "messaging_dispatch_jobs",
        "messaging_attempts",
        "messaging_receipts",
        "messaging_idempotency",
    ]) {
        *count = harness
            .isolated
            .admin
            .query_one(
                &format!("SELECT count(*) FROM {table} WHERE message_id = $1"),
                &[&message_id],
            )
            .await
            .unwrap()
            .get(0);
    }
    counts
}

/// Give a message one finished attempt with a provider reference and one
/// delivery receipt.
async fn attempted_and_receipted(harness: &Harness, message_id: Uuid) {
    harness
        .execute(
            "INSERT INTO messaging_attempts \
                 (message_id, generation, attempt, started_at, outcome, finished_at, \
                  provider_reference) \
             VALUES ($1, 1, 1, now(), 'accepted', now(), 'provider-reference-1')",
            &[&message_id],
        )
        .await;
    harness
        .execute(
            "INSERT INTO messaging_receipts (message_id, sequence, received_at, report, applied) \
             VALUES ($1, 1, now(), 'delivered', true)",
            &[&message_id],
        )
        .await;
}

async fn retention_records(harness: &Harness) -> Vec<Value> {
    harness
        .audit_responses()
        .await
        .into_iter()
        .filter(|record| record["event"] == RETENTION_ERASED_EVENT)
        .collect()
}

#[tokio::test]
async fn a_payload_is_erased_payload_days_after_a_terminal_state_and_never_while_sending_or_unknown(
) {
    let harness = Harness::start().await;
    let mut due = Vec::new();
    for state in ["delivered", "dead-lettered", "expired", "cancelled"] {
        let id = harness.accepted(&email_submission()).await;
        settle_as(&harness, id, state, 8).await;
        due.push(id);
    }
    let mut kept = Vec::new();
    for state in ["pending", "leased", "unknown"] {
        let id = harness.accepted(&email_submission()).await;
        settle_as(&harness, id, state, 30).await;
        kept.push(id);
    }
    // Accepted a month ago but terminal only six days ago: the payload
    // period runs from the terminal state, not from acceptance.
    let recent = harness.accepted(&email_submission()).await;
    harness
        .execute(
            "UPDATE messaging_messages SET accepted_at = now() - interval '30 days' \
              WHERE message_id = $1",
            &[&recent],
        )
        .await;
    settle_as(&harness, recent, "delivered", 6).await;
    kept.push(recent);

    let report = erase_expired(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::Runtime,
    )
    .await
    .unwrap();

    assert!(report.applied);
    assert_eq!(
        (report.payloads, report.records, report.submission_receipts),
        (4, 0, 0)
    );
    for id in due {
        assert!(payload_erased(&harness, id).await, "{id} was not erased");
    }
    for id in &kept {
        assert!(!payload_erased(&harness, *id).await, "{id} was erased");
    }
    // A second run finds nothing left to erase.
    let again = erase_expired(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::Runtime,
    )
    .await
    .unwrap();
    assert_eq!((again.payloads, again.records), (0, 0));
    assert_eq!(harness.state(kept[1]).await, "leased");
}

#[tokio::test]
async fn the_count_for_an_address_goes_once_it_is_a_day_old() {
    let harness = Harness::start().await;
    for _ in 0..4 {
        harness.accepted(&email_submission()).await;
    }
    harness
        .execute(
            "UPDATE messaging_recipient_counts AS count \
                SET accepted_at = now() - aged.age \
               FROM (SELECT ctid, (ARRAY[interval '30 days', interval '25 hours', \
                                         interval '23 hours', interval '0'])[ \
                              row_number() OVER (ORDER BY accepted_at)] AS age \
                       FROM messaging_recipient_counts) AS aged \
              WHERE count.ctid = aged.ctid",
            &[],
        )
        .await;
    let left = "SELECT count(*) FROM messaging_recipient_counts";
    let sweep = |apply: bool| {
        erase_expired(
            &harness.store,
            Some(&harness.audit),
            harness.config.retention,
            None,
            apply,
            RetentionActor::Runtime,
        )
    };
    sweep(false).await.unwrap();
    assert_eq!(harness.count(left).await, 4, "a plan deletes nothing");
    let report = sweep(true).await.unwrap();
    assert_eq!(
        (report.payloads, report.records, report.submission_receipts),
        (0, 0, 0)
    );
    assert_eq!(harness.count(left).await, 2);
    assert_eq!(
        harness
            .count(
                "SELECT count(*) FROM messaging_recipient_counts \
                  WHERE accepted_at <= now() - interval '1 day'"
            )
            .await,
        0
    );
}

#[tokio::test]
async fn a_requeue_committed_while_retention_waits_keeps_the_payload() {
    let harness = Harness::start().await;
    let id = harness.accepted(&email_submission()).await;
    settle_as(&harness, id, "dead-lettered", 8).await;
    // An operator requeue holds the job's row when retention reaches it.
    harness
        .isolated
        .admin
        .batch_execute(&format!(
            "BEGIN; \
             UPDATE messaging_dispatch_jobs \
                SET state = 'pending', generation = generation + 1, next_attempt_at = now(), \
                    dead_lettered_at = NULL, updated_at = now() \
              WHERE message_id = '{id}'"
        ))
        .await
        .unwrap();
    let store = harness.store.clone();
    let audit = Arc::clone(&harness.audit);
    let retention = harness.config.retention;
    let run = tokio::spawn(async move {
        erase_expired(
            &store,
            Some(&audit),
            retention,
            None,
            true,
            RetentionActor::Runtime,
        )
        .await
    });
    tokio::time::timeout(
        Duration::from_secs(30),
        harness.isolated.sessions_behind_admin(1),
    )
    .await
    .expect("retention waits for the requeue's lock");
    assert!(!run.is_finished(), "retention waits for the requeue's lock");
    harness
        .isolated
        .admin
        .batch_execute("COMMIT")
        .await
        .unwrap();
    let report = run.await.unwrap().unwrap();
    assert_eq!(report.payloads, 0);
    assert!(!payload_erased(&harness, id).await);
    assert_eq!(harness.state(id).await, "pending");
}

#[tokio::test]
async fn a_record_is_deleted_record_days_after_a_terminal_state_with_everything_it_holds() {
    let harness = Harness::start().await;
    let key = Uuid::new_v4().to_string();
    let (status, receipt) = harness
        .submit(&sender_token(), &key, &email_submission())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    let old = Uuid::parse_str(receipt["id"].as_str().unwrap()).unwrap();
    settle_as(&harness, old, "delivered", 91).await;
    attempted_and_receipted(&harness, old).await;

    let young = harness.accepted(&email_submission()).await;
    settle_as(&harness, young, "delivered", 89).await;
    attempted_and_receipted(&harness, young).await;

    let unknown = harness.accepted(&email_submission()).await;
    settle_as(&harness, unknown, "unknown", 400).await;

    let report = erase_expired(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::OperatorTool,
    )
    .await
    .unwrap();
    // Both delivered payloads were past their seven days; only the older
    // record was past its ninety.
    assert_eq!((report.payloads, report.records), (2, 1));
    assert_eq!(rows_of(&harness, old).await, [0; 6]);
    assert_eq!(rows_of(&harness, young).await, [1, 1, 1, 1, 1, 1]);
    assert_eq!(rows_of(&harness, unknown).await, [1, 1, 1, 0, 0, 1]);
    assert!(!payload_erased(&harness, unknown).await);

    // With its record gone, the key stays spent: the row keeps only the
    // digest of the caller and the key, nothing of the message. The request
    // hash went with the record, so no retry can be told apart from the
    // first request: a retry under the key, with the same body or another,
    // before or after an audit key rotation, is refused as expired and
    // sends nothing.
    let retained = harness
        .isolated
        .admin
        .query_one(
            "SELECT to_jsonb(key)::text, \
                    submitter_issuer IS NULL AND submitter_subject IS NULL \
                    AND idempotency_key IS NULL, \
                    message_id IS NULL AND request_hash IS NULL \
                    AND status_code IS NULL AND receipt IS NULL AND erased_at IS NOT NULL \
               FROM messaging_idempotency AS key WHERE key_reference = $1",
            &[&sender_key_reference(SENDER_PRINCIPAL, &key)],
        )
        .await
        .unwrap();
    assert!(
        retained.get::<_, bool>(1),
        "the retained key holds no raw caller or key"
    );
    assert!(
        retained.get::<_, bool>(2),
        "the retained key holds no record"
    );
    let retained: String = retained.get(0);
    for value in [
        ISSUER,
        SENDER_PRINCIPAL,
        key.as_str(),
        receipt["id"].as_str().unwrap(),
    ] {
        assert!(!retained.contains(value), "the retained key holds {value}");
    }
    let messages = harness
        .count("SELECT count(*) FROM messaging_messages")
        .await;
    let accepted = accepted_records(&harness).await;
    let mut other = email_submission();
    other["correlationId"] = serde_json::json!("another-body");
    let rotated = harness
        .app_with_audit(rotated_test_audit(AuditWriter::from_line_sink(
            Box::new(RefusingAuditSink::after(usize::MAX)),
            registry_platform_config::Posture::Production,
        )))
        .await;
    for app in [harness.app.clone(), rotated] {
        for body in [email_submission(), other.clone()] {
            let (status, _, again) = submit_to(app.clone(), &sender_token(), &key, &body).await;
            assert_eq!(status, StatusCode::GONE, "{again}");
            assert_eq!(again["code"], "idempotency.expired");
        }
    }
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        messages
    );
    assert_eq!(accepted_records(&harness).await, accepted);
    // The caller and the key fix the message id, and no retry stored a
    // second message under it.
    assert_eq!(
        message_id_for(&sender_key_reference(SENDER_PRINCIPAL, &key)),
        old
    );
    assert_eq!(rows_of(&harness, old).await, [0; 6]);
}

async fn accepted_records(harness: &Harness) -> usize {
    harness
        .audit_responses()
        .await
        .iter()
        .filter(|record| record["event"] == MESSAGE_ACCEPTED_EVENT)
        .count()
}

#[tokio::test]
async fn a_submission_receipt_expires_after_its_period_and_its_key_stays_spent() {
    let harness = Harness::start().await;
    let key = Uuid::new_v4().to_string();
    let (status, receipt) = harness
        .submit(&sender_token(), &key, &email_submission())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    let fresh_key = Uuid::new_v4().to_string();
    let (status, _) = harness
        .submit(&sender_token(), &fresh_key, &email_submission())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    harness
        .execute(
            "UPDATE messaging_idempotency SET expires_at = now() - interval '1 minute' \
              WHERE idempotency_key = $1",
            &[&key],
        )
        .await;

    let report = erase_expired(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::Runtime,
    )
    .await
    .unwrap();
    assert_eq!(report.submission_receipts, 1);
    // The receipt goes; the request hash stays with the message, so a
    // retry under the key can still be told exact or changed.
    let row = harness
        .isolated
        .admin
        .query_one(
            "SELECT status_code IS NULL AND receipt IS NULL AND erased_at IS NOT NULL, \
                    request_hash IS NOT NULL AND message_id IS NOT NULL \
               FROM messaging_idempotency WHERE key_reference = $1",
            &[&sender_key_reference(SENDER_PRINCIPAL, &key)],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0));
    assert!(row.get::<_, bool>(1));
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_idempotency WHERE erased_at IS NULL")
            .await,
        1
    );
    let (status, replay) = harness
        .submit(&sender_token(), &key, &email_submission())
        .await;
    assert_eq!(status, StatusCode::GONE, "{replay}");
    assert_eq!(replay["code"], "idempotency.expired");
}

/// The reference the test issuer's `subject` spends `key` under.
fn sender_key_reference(subject: &str, key: &str) -> String {
    idempotency_key_reference(
        &CallerIdentity {
            issuer: ISSUER.to_owned(),
            subject: subject.to_owned(),
        },
        SUBMIT_OPERATION,
        key,
    )
}

/// The raw issuer, subject, and key a spent-key row still holds, whether
/// its receipt is erased, and the whole row as text.
async fn spent_key(harness: &Harness, reference: &str) -> (Vec<Option<String>>, bool, String) {
    let row = harness
        .isolated
        .admin
        .query_one(
            "SELECT submitter_issuer, submitter_subject, idempotency_key, \
                    erased_at IS NOT NULL, to_jsonb(spent)::text \
               FROM messaging_idempotency AS spent WHERE key_reference = $1",
            &[&reference],
        )
        .await
        .expect("the spent-key row stays");
    (
        vec![row.get(0), row.get(1), row.get(2)],
        row.get(3),
        row.get(4),
    )
}

/// NOTIFICATIONS-SEC-11. When retention erases a submission receipt it clears
/// the raw issuer, subject, and key from the spent-key row, which stays
/// under their digest alone. The key stays spent for the caller that used
/// it, whatever audit key the runtime holds then, and stays free for every
/// other caller. A row whose receipt is still inside its period keeps them.
#[tokio::test]
async fn a_spent_key_forgets_its_caller_once_its_receipt_is_erased_and_stays_spent() {
    let harness = Harness::start().await;
    let key = "staff-retry-0001";
    let (status, receipt) = harness
        .submit(&sender_token(), key, &email_submission())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    let inside = "inside-the-horizon";
    let (status, _) = harness
        .submit(&sender_token(), inside, &email_submission())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    harness
        .execute(
            "UPDATE messaging_idempotency SET expires_at = now() - interval '1 minute' \
              WHERE key_reference = $1",
            &[&sender_key_reference(SENDER_PRINCIPAL, key)],
        )
        .await;

    let report = erase_expired(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::Runtime,
    )
    .await
    .unwrap();
    assert_eq!(report.submission_receipts, 1);

    let (raw, erased, row) =
        spent_key(&harness, &sender_key_reference(SENDER_PRINCIPAL, key)).await;
    assert_eq!(raw, [None, None, None], "{row}");
    assert!(erased, "{row}");
    for value in [ISSUER, SENDER_PRINCIPAL, key] {
        assert!(!row.contains(value), "the spent key still holds {value}");
    }
    let (raw, erased, row) =
        spent_key(&harness, &sender_key_reference(SENDER_PRINCIPAL, inside)).await;
    assert_eq!(
        raw,
        [
            Some(ISSUER.to_owned()),
            Some(SENDER_PRINCIPAL.to_owned()),
            Some(inside.to_owned())
        ],
        "{row}"
    );
    assert!(!erased, "{row}");

    // Before and after an audit key rotation, the same caller's exact retry
    // is refused as expired and a retry with another body as a reuse of the
    // key, and neither records anything.
    let messages = harness
        .count("SELECT count(*) FROM messaging_messages")
        .await;
    let accepted = accepted_records(&harness).await;
    let mut other = email_submission();
    other["correlationId"] = serde_json::json!("another-body");
    let rotated = harness
        .app_with_audit(rotated_test_audit(AuditWriter::from_line_sink(
            Box::new(RefusingAuditSink::after(usize::MAX)),
            registry_platform_config::Posture::Production,
        )))
        .await;
    for app in [harness.app.clone(), rotated] {
        for (body, status_code, code) in [
            (email_submission(), StatusCode::GONE, "idempotency.expired"),
            (
                other.clone(),
                StatusCode::CONFLICT,
                "idempotency.key-reused",
            ),
        ] {
            let (status, _, again) = submit_to(app.clone(), &sender_token(), key, &body).await;
            assert_eq!(status, status_code, "{again}");
            assert_eq!(again["code"], code);
        }
    }
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        messages
    );
    assert_eq!(accepted_records(&harness).await, accepted);

    // Another caller's identical key is its own, and sends.
    let (status, _, fresh) = submit_to(
        harness.app.clone(),
        &sender_token_for(OTHER_SENDER_PRINCIPAL),
        key,
        &email_submission(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{fresh}");
    assert_ne!(fresh["id"], receipt["id"]);
    let (raw, erased, _) =
        spent_key(&harness, &sender_key_reference(OTHER_SENDER_PRINCIPAL, key)).await;
    assert_eq!(raw[1].as_deref(), Some(OTHER_SENDER_PRINCIPAL));
    assert!(!erased);
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        messages + 1
    );
}

/// The schema holds a spent key's raw issuer, subject, and key together:
/// all three while its submission receipt stands, none once it is erased.
#[tokio::test]
async fn the_schema_refuses_a_spent_key_that_keeps_part_of_its_caller() {
    let harness = Harness::start().await;
    let (status, receipt) = harness
        .submit(&sender_token(), "key-1", &email_submission())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    let reference = sender_key_reference(SENDER_PRINCIPAL, "key-1");
    for refused in [
        "UPDATE messaging_idempotency SET submitter_subject = NULL WHERE key_reference = $1",
        "UPDATE messaging_idempotency SET idempotency_key = NULL WHERE key_reference = $1",
        "UPDATE messaging_idempotency \
            SET submitter_issuer = NULL, submitter_subject = NULL, idempotency_key = NULL \
          WHERE key_reference = $1",
        "UPDATE messaging_idempotency \
            SET status_code = NULL, receipt = NULL, erased_at = now() \
          WHERE key_reference = $1",
        "UPDATE messaging_idempotency \
            SET status_code = NULL, receipt = NULL, erased_at = now(), \
                submitter_issuer = NULL, submitter_subject = NULL \
          WHERE key_reference = $1",
        "UPDATE messaging_idempotency SET submitter_subject = '' WHERE key_reference = $1",
        "UPDATE messaging_idempotency SET key_reference = 'principal' WHERE key_reference = $1",
    ] {
        let error = harness
            .isolated
            .admin
            .execute(refused, &[&reference])
            .await
            .expect_err(refused);
        assert_eq!(
            error.code(),
            Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION),
            "{refused}: {error}"
        );
    }
    let cleared = harness
        .isolated
        .admin
        .execute(
            "UPDATE messaging_idempotency \
                SET status_code = NULL, receipt = NULL, erased_at = now(), \
                    submitter_issuer = NULL, submitter_subject = NULL, idempotency_key = NULL \
              WHERE key_reference = $1",
            &[&reference],
        )
        .await
        .expect("a receipt erased with its whole caller");
    assert_eq!(cleared, 1);
}

#[tokio::test]
async fn a_preview_changes_nothing_and_a_cutoff_in_the_future_is_refused() {
    let harness = Harness::start().await;
    let id = harness.accepted(&email_submission()).await;
    settle_as(&harness, id, "delivered", 100).await;

    let preview = erase_expired(
        &harness.store,
        None,
        harness.config.retention,
        None,
        false,
        RetentionActor::OperatorTool,
    )
    .await
    .unwrap();
    assert!(!preview.applied);
    assert_eq!((preview.payloads, preview.records), (1, 1));
    assert_eq!(rows_of(&harness, id).await, [1, 1, 1, 0, 0, 1]);
    assert!(!payload_erased(&harness, id).await);

    let refused = erase_expired(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        Some(SystemTime::now() + Duration::from_secs(3600)),
        true,
        RetentionActor::OperatorTool,
    )
    .await
    .unwrap_err();
    assert!(matches!(refused, RetentionError::FutureCutoff), "{refused}");
    assert_eq!(rows_of(&harness, id).await, [1, 1, 1, 0, 0, 1]);

    // An earlier cutoff reaches only what had expired by then.
    let earlier = erase_expired(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        Some(SystemTime::now() - 20 * DAY),
        true,
        RetentionActor::OperatorTool,
    )
    .await
    .unwrap();
    assert_eq!((earlier.payloads, earlier.records), (1, 0));
    assert!(retention_records(&harness).await.len() == 1);
}

#[tokio::test]
async fn retention_preview_ignores_a_refused_audit_destination_and_apply_refuses_before_effect() {
    let harness = Harness::start().await;
    let id = harness.accepted(&email_submission()).await;
    settle_as(&harness, id, "delivered", 100).await;
    let audit_path = harness
        .config
        .audit
        .path
        .as_ref()
        .expect("a file audit destination");
    let blocked_parent = audit_path
        .parent()
        .unwrap()
        .join("retention-audit-parent-is-a-file");
    std::fs::write(&blocked_parent, b"not a directory").unwrap();
    let mut config = harness.config.clone();
    config.audit.path = Some(blocked_parent.join("audit.jsonl"));

    let before = SystemTime::now() - Duration::from_secs(60);
    let preview = erase_expired_as_operator(&config, before, false)
        .await
        .expect("a retention preview does not open the audit destination");
    assert!(!preview.applied);
    assert_eq!((preview.payloads, preview.records), (1, 1));
    assert!(!payload_erased(&harness, id).await);

    let refused = erase_expired_as_operator(&config, before, true)
        .await
        .expect_err("an applied retention run requires the audit destination");
    assert!(
        matches!(refused, RuntimeError::AuditJournal(_)),
        "{refused}"
    );
    assert!(!payload_erased(&harness, id).await);
}

#[tokio::test]
async fn an_audit_request_refusal_erases_nothing() {
    let harness = Harness::start().await;
    let id = harness.accepted(&email_submission()).await;
    settle_as(&harness, id, "delivered", 8).await;
    let sink = RefusingAuditSink::after(0);
    let audit = test_audit(AuditWriter::from_line_sink(
        Box::new(sink.clone()),
        registry_platform_config::Posture::Production,
    ));

    let refused = erase_expired(
        &harness.store,
        Some(&audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::OperatorTool,
    )
    .await
    .expect_err("retention requires its request entry before erasure");
    assert!(matches!(refused, RetentionError::Audit), "{refused}");
    assert!(!payload_erased(&harness, id).await);
    assert_eq!(rows_of(&harness, id).await, [1, 1, 1, 0, 0, 1]);
    assert!(sink.entries().is_empty());
}

#[tokio::test]
async fn a_post_commit_retention_audit_refusal_leaves_erasure_committed() {
    let harness = Harness::start().await;
    let id = harness.accepted(&email_submission()).await;
    settle_as(&harness, id, "delivered", 8).await;
    let sink = RefusingAuditSink::after(1);
    let audit = test_audit(AuditWriter::from_line_sink(
        Box::new(sink.clone()),
        registry_platform_config::Posture::Production,
    ));

    let refused = erase_expired(
        &harness.store,
        Some(&audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::OperatorTool,
    )
    .await
    .expect_err("the response append is after the committed erasure");
    assert!(
        matches!(refused, RetentionError::AuditUnconfirmed),
        "{refused}"
    );
    assert!(payload_erased(&harness, id).await);
    assert_eq!(rows_of(&harness, id).await, [1, 1, 1, 0, 0, 1]);
    let entries = sink.entries();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(
        entries[0]["record"]["event"],
        "notifications.retention.requested"
    );
}

#[tokio::test]
async fn a_retention_run_is_journaled_with_its_counts_only() {
    let harness = Harness::start().await;
    // A runtime pass that erases nothing writes no record.
    erase_expired(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::Runtime,
    )
    .await
    .unwrap();
    assert!(retention_records(&harness).await.is_empty());
    // An operator run is always journaled, even when it erases nothing.
    erase_expired(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::OperatorTool,
    )
    .await
    .unwrap();

    let id = harness.accepted(&email_submission()).await;
    settle_as(&harness, id, "delivered", 8).await;
    erase_expired(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::Runtime,
    )
    .await
    .unwrap();

    let records = retention_records(&harness).await;
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["actor"]["kind"], "operator-tool");
    assert_eq!(records[0]["payloads"], 0);
    assert_eq!(records[1]["actor"]["kind"], "runtime");
    assert_eq!(records[1]["payloads"], 1);
    let mut keys: Vec<&str> = records[1]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "actor",
            "before",
            "event",
            "payloads",
            "records",
            "retention",
            "submissionReceipts"
        ]
    );
    assert_eq!(records[1]["retention"]["payloadRetentionDays"], 7);
    harness.publish().await;
    assert_absent("the retention journal", &Value::Array(harness.journal()));
    assert_logs_clean();
}

#[tokio::test]
async fn the_runtime_sweep_erases_on_its_interval() {
    let harness = Harness::start().await;
    let id = harness.accepted(&email_submission()).await;
    settle_as(&harness, id, "cancelled", 8).await;
    let sweep = RetentionSweep::new(
        harness.store.clone(),
        Arc::clone(&harness.audit),
        harness.config.retention,
        Arc::clone(&harness.metrics),
    );
    let (stop, stopped) = watch::channel(false);
    let running = tokio::spawn(sweep.run(Duration::from_millis(50), stopped));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !payload_erased(&harness, id).await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the sweep never erased the payload"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), running)
        .await
        .expect("the sweep stops when asked")
        .unwrap();
    // The first pass erased the payload; every later one found nothing.
    assert_eq!(
        harness
            .sample("notifications_retention_runs_total{outcome=\"erased\"}")
            .await,
        Some(1)
    );
    assert_eq!(
        harness
            .sample("notifications_retention_runs_total{outcome=\"failed\"}")
            .await,
        Some(0)
    );
}

#[tokio::test]
async fn an_applied_run_erases_in_bounded_batches_each_journaled() {
    let harness = Harness::start().await;
    let mut due = Vec::new();
    for _ in 0..5 {
        let id = harness.accepted(&email_submission()).await;
        settle_as(&harness, id, "delivered", 8).await;
        due.push(id);
    }
    let preview = erase_expired_in_batches(
        &harness.store,
        None,
        harness.config.retention,
        None,
        false,
        RetentionActor::OperatorTool,
        2,
        None,
    )
    .await
    .unwrap();
    assert_eq!(preview.payloads, 5, "a preview counts everything due");

    let report = erase_expired_in_batches(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::Runtime,
        2,
        None,
    )
    .await
    .unwrap();
    assert!(report.applied);
    assert_eq!(report.payloads, 5, "the report sums the batches");
    for id in &due {
        assert!(payload_erased(&harness, *id).await);
    }
    // Batches of two, two, and one: the short batch ends the run, and each
    // batch has its own request and outcome.
    let records = retention_records(&harness).await;
    let payloads: Vec<i64> = records
        .iter()
        .map(|record| record["payloads"].as_i64().unwrap())
        .collect();
    assert_eq!(payloads, [2, 2, 1]);
    assert!(records
        .iter()
        .all(|record| record["before"] == report.before));
    let requests = harness
        .journal()
        .into_iter()
        .filter(|entry| {
            entry["phase"] == "request"
                && entry["record"]["event"] == "notifications.retention.requested"
        })
        .count();
    assert_eq!(requests, 3);
}

#[tokio::test]
async fn an_exact_multiple_of_the_batch_ends_with_an_unjournaled_empty_runtime_batch() {
    let harness = Harness::start().await;
    for _ in 0..2 {
        let id = harness.accepted(&email_submission()).await;
        settle_as(&harness, id, "cancelled", 8).await;
    }
    let report = erase_expired_in_batches(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::Runtime,
        2,
        None,
    )
    .await
    .unwrap();
    assert_eq!(report.payloads, 2);
    assert_eq!(retention_records(&harness).await.len(), 1);
}

#[tokio::test]
async fn a_stop_request_ends_the_run_after_the_batch_in_progress_and_the_next_run_resumes() {
    let harness = Harness::start().await;
    let mut due = Vec::new();
    for _ in 0..5 {
        let id = harness.accepted(&email_submission()).await;
        settle_as(&harness, id, "delivered", 8).await;
        due.push(id);
    }
    let (_stop, stopped) = watch::channel(true);
    let report = erase_expired_in_batches(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::Runtime,
        2,
        Some(&stopped),
    )
    .await
    .unwrap();
    assert_eq!(report.payloads, 2, "the batch in progress commits");
    let mut erased = 0;
    for id in &due {
        erased += usize::from(payload_erased(&harness, *id).await);
    }
    assert_eq!(erased, 2, "no batch starts after the stop request");
    assert_eq!(retention_records(&harness).await.len(), 1);

    let report = erase_expired_in_batches(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::Runtime,
        2,
        None,
    )
    .await
    .unwrap();
    assert_eq!(report.payloads, 3, "the next run erases the rest");
    for id in &due {
        assert!(payload_erased(&harness, *id).await);
    }
}

async fn payload_erased_at(harness: &Harness, message_id: Uuid) -> Option<SystemTime> {
    harness
        .isolated
        .admin
        .query_one(
            "SELECT erased_at FROM messaging_message_payloads WHERE message_id = $1",
            &[&message_id],
        )
        .await
        .unwrap()
        .get(0)
}

/// An erased payload keeps its row until its record is deleted. A preview
/// still counts exactly the payloads due, and an applied run erases only
/// those, reading them from the payloads not yet erased: the erased rows
/// keep their first erasure time and count in no batch.
#[tokio::test]
async fn payloads_already_erased_are_skipped_by_preview_counts_and_applied_batches() {
    let harness = Harness::start().await;
    let index: String = harness
        .isolated
        .admin
        .query_one(
            "SELECT indexdef FROM pg_indexes \
              WHERE schemaname = current_schema() \
                AND indexname = 'messaging_message_payloads_unerased_idx'",
            &[],
        )
        .await
        .expect("the partial index on unerased payloads")
        .get(0);
    assert!(index.ends_with("WHERE (erased_at IS NULL)"), "{index}");

    let mut erased = Vec::new();
    for _ in 0..4 {
        let id = harness.accepted(&email_submission()).await;
        settle_as(&harness, id, "delivered", 20).await;
        erased.push(id);
    }
    let first = erase_expired(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::Runtime,
    )
    .await
    .unwrap();
    assert_eq!((first.payloads, first.records), (4, 0));
    let mut stamps = Vec::new();
    for id in &erased {
        stamps.push(payload_erased_at(&harness, *id).await.expect("erased"));
    }

    let mut due = Vec::new();
    for _ in 0..3 {
        let id = harness.accepted(&email_submission()).await;
        settle_as(&harness, id, "dead-lettered", 9).await;
        due.push(id);
    }
    let recent = harness.accepted(&email_submission()).await;
    settle_as(&harness, recent, "delivered", 2).await;

    let preview = erase_expired_in_batches(
        &harness.store,
        None,
        harness.config.retention,
        None,
        false,
        RetentionActor::OperatorTool,
        2,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        (preview.payloads, preview.records),
        (3, 0),
        "a preview counts exactly the payloads not yet erased"
    );

    let report = erase_expired_in_batches(
        &harness.store,
        Some(&harness.audit),
        harness.config.retention,
        None,
        true,
        RetentionActor::Runtime,
        2,
        None,
    )
    .await
    .unwrap();
    assert_eq!((report.payloads, report.records), (3, 0));
    for id in &due {
        assert!(payload_erased(&harness, *id).await);
    }
    assert!(!payload_erased(&harness, recent).await);
    for (id, stamp) in erased.iter().zip(stamps) {
        assert_eq!(
            payload_erased_at(&harness, *id).await,
            Some(stamp),
            "an erased payload is never erased again"
        );
    }
    let payloads: Vec<i64> = retention_records(&harness)
        .await
        .iter()
        .map(|record| record["payloads"].as_i64().unwrap())
        .collect();
    assert_eq!(payloads, [4, 2, 1]);
}

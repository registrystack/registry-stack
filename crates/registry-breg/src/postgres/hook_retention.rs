// SPDX-License-Identifier: Apache-2.0

//! Bounded expiry of terminal webhook delivery metadata under the runtime role.

use std::time::Duration;

use tokio_postgres::GenericClient;

use super::{GuardedTransaction, Result, RetentionFailureReason, RuntimeRevoke, SqlIdentifier};

pub(super) const HOOK_RETENTION_FUNCTION: &str =
    "registry_internal.prune_terminal_hook_deliveries(integer, integer)";

const MIN_RETENTION_DAYS: u16 = 1;
const MAX_RECEIPT_RETENTION_DAYS: u16 = crate::idempotency::MAX_RECEIPT_RETENTION_DAYS;
// Mirrors `runtime_config::MAX_HOOK_PAYLOAD_RETENTION_DAYS`.
const MAX_PAYLOAD_RETENTION_DAYS: u16 = 30;
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
const HOOK_RETENTION_BATCH_MAXIMUM: usize = registry_platform_dispatch::postgres::MAX_PRUNE_BATCH;

const _: () = assert!(MAX_RECEIPT_RETENTION_DAYS == 365);
const _: () = assert!(MAX_PAYLOAD_RETENTION_DAYS == 30);
const _: () = assert!(HOOK_RETENTION_BATCH_MAXIMUM == 256);

fn install_sql(runtime_role: &SqlIdentifier, revoke: &str) -> String {
    let eligibility = registry_platform_hooks::delivery::terminal_delivery_eligibility("cutoff");
    format!(
        "CREATE OR REPLACE FUNCTION {function_name}
             RETURNS bigint
             LANGUAGE plpgsql
             VOLATILE
             SECURITY DEFINER
             SET search_path = pg_catalog, registry_internal AS $body$
         DECLARE
             receipt_days ALIAS FOR $1;
             payload_days ALIAS FOR $2;
             cutoff timestamptz;
             deleted_event_ids uuid[];
             deleted_delivery_ids text[];
             pruned bigint;
         BEGIN
             IF receipt_days IS NULL OR receipt_days < {min_days} OR receipt_days > {max_receipt_days}
                OR payload_days IS NULL OR payload_days < {min_days} OR payload_days > {max_payload_days} THEN
                 RAISE EXCEPTION USING
                     ERRCODE = '22023',
                     MESSAGE = 'hook metadata retention horizon is invalid';
             END IF;
             cutoff := transaction_timestamp()
                 - make_interval(secs => greatest(receipt_days, payload_days)::double precision * {seconds_per_day});

             WITH candidates AS MATERIALIZED (
                 SELECT state.event_id, state.compiled_delivery_id
                   FROM registry_internal.registry_webhook_delivery_state AS state
                   JOIN registry_internal.registry_outbox AS outbox
                     ON outbox.event_id = state.event_id
                  WHERE {eligibility}
                    AND (state.state <> 'delivered' OR state.delivered_at <= cutoff)
                  ORDER BY state.updated_at, state.event_id, state.compiled_delivery_id
                  LIMIT {max_batch}
                  FOR UPDATE OF state, outbox SKIP LOCKED
             ), removed AS (
                 DELETE FROM registry_internal.registry_webhook_delivery_state AS state
                  USING candidates
                  WHERE state.event_id = candidates.event_id
                    AND state.compiled_delivery_id = candidates.compiled_delivery_id
                 RETURNING state.event_id, state.compiled_delivery_id
             )
             SELECT coalesce(
                        array_agg(removed.event_id ORDER BY removed.event_id, removed.compiled_delivery_id),
                        ARRAY[]::uuid[]
                    ),
                    coalesce(
                        array_agg(removed.compiled_delivery_id ORDER BY removed.event_id, removed.compiled_delivery_id),
                        ARRAY[]::text[]
                    ),
                    count(*)
               INTO deleted_event_ids, deleted_delivery_ids, pruned
               FROM removed;

             IF pruned = 0 THEN
                 RETURN 0;
             END IF;

             DELETE FROM registry_internal.registry_webhook_deliveries AS delivery
              USING unnest(deleted_event_ids, deleted_delivery_ids)
                 AS target(event_id, compiled_delivery_id)
              WHERE delivery.event_id = target.event_id
                AND delivery.compiled_delivery_id = target.compiled_delivery_id;

             DELETE FROM registry_internal.registry_outbox AS outbox
              WHERE outbox.event_id = ANY(deleted_event_ids)
                AND NOT EXISTS (
                    SELECT 1
                      FROM registry_internal.registry_webhook_deliveries AS delivery
                     WHERE delivery.event_id = outbox.event_id
                );

             RETURN pruned;
         END
         $body$;
         REVOKE ALL ON FUNCTION {function_name} FROM {revoke};
         GRANT EXECUTE ON FUNCTION {function_name} TO {role};",
        function_name = HOOK_RETENTION_FUNCTION,
        min_days = MIN_RETENTION_DAYS,
        max_receipt_days = MAX_RECEIPT_RETENTION_DAYS,
        max_payload_days = MAX_PAYLOAD_RETENTION_DAYS,
        seconds_per_day = SECONDS_PER_DAY,
        max_batch = HOOK_RETENTION_BATCH_MAXIMUM,
        revoke = revoke,
        role = runtime_role.quoted(),
    )
}

/// Installs the narrow deletion authority used by the hook retention worker.
///
/// The runtime role receives no table-level `DELETE` on the three hook tables
/// in split-role mode. The fixed function accepts only bounded whole-day
/// horizons, derives its cutoff from `transaction_timestamp()`, deletes at most
/// one bounded batch of rows admitted by the shared terminal-delivery
/// predicate, and removes state, delivery, and unreferenced outbox rows in
/// foreign-key order.
pub(crate) async fn install(
    migration: &impl GenericClient,
    runtime_role: &SqlIdentifier,
) -> Result<()> {
    let revoke = RuntimeRevoke::detect(migration, runtime_role)
        .await?
        .with_public();
    migration
        .batch_execute(&install_sql(runtime_role, &revoke))
        .await?;
    Ok(())
}

/// Converts configured receipt retention days and payload retention duration
/// into the bounded whole-day arguments accepted by [`HOOK_RETENTION_FUNCTION`].
///
/// Payload duration rounds up to whole days so retention is never shorter than
/// configured. Returns `None` if either horizon lies outside the runtime
/// configuration bounds (`1..=365` receipt days, `1..=30` payload days).
pub(crate) fn retention_horizon_days(
    receipt_retention_days: u16,
    payload_retention: Duration,
) -> Option<(i32, i32)> {
    if !(MIN_RETENTION_DAYS..=MAX_RECEIPT_RETENTION_DAYS).contains(&receipt_retention_days) {
        return None;
    }
    let whole_days = payload_retention.as_secs() / SECONDS_PER_DAY;
    let has_remainder = !payload_retention.as_secs().is_multiple_of(SECONDS_PER_DAY)
        || payload_retention.subsec_nanos() != 0;
    let payload_days = whole_days.checked_add(u64::from(has_remainder))?;
    if !(u64::from(MIN_RETENTION_DAYS)..=u64::from(MAX_PAYLOAD_RETENTION_DAYS))
        .contains(&payload_days)
    {
        return None;
    }
    Some((
        i32::from(receipt_retention_days),
        i32::try_from(payload_days).ok()?,
    ))
}

/// Prunes at most one bounded batch of eligible terminal hook metadata rows
/// inside an already admitted Registry transaction.
///
/// Callers own transaction admission, statement budget, and commit.
pub(crate) async fn prune_terminal_hook_deliveries(
    transaction: &GuardedTransaction<'_>,
    receipt_retention_days: u16,
    payload_retention: Duration,
) -> std::result::Result<u64, RetentionFailureReason> {
    let (receipt_days, payload_days) =
        retention_horizon_days(receipt_retention_days, payload_retention)
            .ok_or(RetentionFailureReason::Database)?;
    let row = transaction
        .transaction()
        .query_one(
            "SELECT registry_internal.prune_terminal_hook_deliveries($1, $2)",
            &[&receipt_days, &payload_days],
        )
        .await
        .map_err(|error| RetentionFailureReason::sqlstate(error.code().map(|code| code.code())))?;
    u64::try_from(row.get::<_, i64>(0)).map_err(|_| RetentionFailureReason::Database)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{install_sql, retention_horizon_days, HOOK_RETENTION_FUNCTION};
    use crate::postgres::{RetentionFailureReason, SqlIdentifier};

    const DAY: u64 = 24 * 60 * 60;

    #[test]
    fn retention_horizon_days_rounds_payload_up_and_preserves_bounds_and_max() {
        // Subday positive durations round up to 1 day.
        for subday in [
            Duration::from_nanos(1),
            Duration::from_secs(1),
            Duration::from_secs(3_600),
            Duration::new(DAY - 1, 999_999_999),
        ] {
            assert_eq!(
                retention_horizon_days(7, subday),
                Some((7, 1)),
                "{subday:?}"
            );
        }

        // Exact whole days stay unchanged.
        for days in [1_u64, 7, 30] {
            assert_eq!(
                retention_horizon_days(7, Duration::from_secs(days * DAY)),
                Some((7, i32::try_from(days).unwrap())),
                "exact {days} days"
            );
        }

        // Fractional days (including subsecond remainders) round up to the next whole day.
        for (payload, expected_days) in [
            (Duration::new(DAY, 1), 2),
            (Duration::from_secs(DAY + 1), 2),
            (Duration::new(7 * DAY, 500_000_000), 8),
            (Duration::new(29 * DAY, 1), 30),
        ] {
            assert_eq!(
                retention_horizon_days(1, payload),
                Some((1, expected_days)),
                "{payload:?}"
            );
        }

        // Receipt bounds (1..=365) and effective max are preserved, never shortening retention.
        for (receipt_days, payload, expected) in [
            (1_u16, Duration::from_secs(DAY), (1, 1)),
            (1, Duration::new(DAY, 1), (1, 2)),
            (365, Duration::from_secs(7 * DAY), (365, 7)),
            (7, Duration::from_secs(30 * DAY), (7, 30)),
            (365, Duration::from_secs(30 * DAY), (365, 30)),
        ] {
            let actual = retention_horizon_days(receipt_days, payload);
            assert_eq!(actual, Some(expected));
            let (r, p) = expected;
            let effective = Duration::from_secs(u64::try_from(r.max(p)).unwrap() * DAY);
            let configured = Duration::from_secs(u64::from(receipt_days) * DAY).max(payload);
            assert!(
                effective >= configured,
                "effective horizon {effective:?} must never be shorter than {configured:?}"
            );
        }

        // Out-of-bounds receipt or payload horizons are refused without overflow.
        for (receipt_days, payload) in [
            (0_u16, Duration::from_secs(7 * DAY)),
            (366, Duration::from_secs(7 * DAY)),
            (u16::MAX, Duration::from_secs(7 * DAY)),
            (7, Duration::ZERO),
            (7, Duration::new(30 * DAY, 1)),
            (7, Duration::from_secs(31 * DAY)),
            (7, Duration::MAX),
        ] {
            assert_eq!(
                retention_horizon_days(receipt_days, payload),
                None,
                "({receipt_days}, {payload:?}) must be refused"
            );
        }
    }

    #[test]
    fn hook_retention_ddl_parses_with_narrow_acl_and_shared_predicate() {
        let runtime_role = SqlIdentifier::parse("breg_runtime").expect("valid runtime role");
        let split_sql = install_sql(&runtime_role, "PUBLIC, \"breg_runtime\"");
        let single_role_sql = install_sql(&runtime_role, "PUBLIC");

        for sql in [&split_sql, &single_role_sql] {
            let parsed = pg_query::parse(sql, 0).expect("hook retention DDL parses as PostgreSQL");
            assert_eq!(
                parsed.protobuf.stmts.len(),
                3,
                "install DDL emits create function, revoke, and grant statements"
            );
        }

        assert!(split_sql.contains(&format!(
            "REVOKE ALL ON FUNCTION {HOOK_RETENTION_FUNCTION} FROM PUBLIC, \"breg_runtime\";"
        )));
        assert!(single_role_sql.contains(&format!(
            "REVOKE ALL ON FUNCTION {HOOK_RETENTION_FUNCTION} FROM PUBLIC;"
        )));
        assert!(split_sql.contains(&format!(
            "GRANT EXECUTE ON FUNCTION {HOOK_RETENTION_FUNCTION} TO \"breg_runtime\";"
        )));

        let (header, rest) = split_sql
            .split_once("$body$")
            .expect("function uses dollar-quoted body");
        let (body, _grants) = rest
            .split_once("$body$")
            .expect("function closes dollar-quoted body");

        assert!(header.contains(&format!(
            "CREATE OR REPLACE FUNCTION {HOOK_RETENTION_FUNCTION}"
        )));
        assert!(header.contains("RETURNS bigint"));
        assert!(header.contains("LANGUAGE plpgsql"));
        assert!(header.contains("VOLATILE"));
        assert!(header.contains("SECURITY DEFINER"));
        assert!(header.contains("SET search_path = pg_catalog, registry_internal"));
        assert!(!header.contains("STRICT"));
        assert!(!header.contains("RETURNS NULL ON NULL INPUT"));

        assert!(body.contains("receipt_days ALIAS FOR $1;"));
        assert!(body.contains("payload_days ALIAS FOR $2;"));
        assert!(body.contains("ERRCODE = '22023'"));
        assert!(body.contains("MESSAGE = 'hook metadata retention horizon is invalid'"));
        assert!(body
            .contains(&registry_platform_hooks::delivery::terminal_delivery_eligibility("cutoff")));
        assert!(body.contains("(state.state <> 'delivered' OR state.delivered_at <= cutoff)"));
        assert!(body.contains("LIMIT 256"));
        assert!(body.contains("FOR UPDATE OF state, outbox SKIP LOCKED"));
        assert!(!body.contains("EXECUTE "));
        assert!(!body.contains("TEMP"));
        assert!(!body.contains("registry_idempotency"));

        let delete_state = body
            .find("DELETE FROM registry_internal.registry_webhook_delivery_state")
            .expect("statement 1 deletes delivery state");
        let delete_deliveries = body
            .find("DELETE FROM registry_internal.registry_webhook_deliveries")
            .expect("statement 2 deletes deliveries");
        let delete_outbox = body
            .find("DELETE FROM registry_internal.registry_outbox")
            .expect("statement 3 deletes unreferenced outbox rows");
        assert!(delete_state < delete_deliveries && delete_deliveries < delete_outbox);

        // Verify the inner SQL statements parse under PostgreSQL 17 syntax as well.
        let (_, statement_1_onwards) = body
            .split_once("WITH candidates AS MATERIALIZED")
            .expect("statement 1 CTE present");
        let (statement_1_raw, after_statement_1) = statement_1_onwards
            .split_once("IF pruned = 0 THEN")
            .expect("statement 1 precedes zero-row early return");
        let statement_1_sql = format!(
            "WITH candidates AS MATERIALIZED{}",
            statement_1_raw
                .replace("INTO deleted_event_ids, deleted_delivery_ids, pruned", "")
                .replace("cutoff", "transaction_timestamp()")
        );
        pg_query::parse(&statement_1_sql, 0).expect("statement 1 parses as PostgreSQL SQL");

        let (_, statements_2_and_3) = after_statement_1
            .split_once("END IF;")
            .expect("statements 2 and 3 follow early return");
        let (statements_2_and_3, _) = statements_2_and_3
            .split_once("RETURN pruned;")
            .expect("statements 2 and 3 precede return");
        let statements_2_and_3_sql = statements_2_and_3
            .replace("deleted_event_ids", "ARRAY[]::uuid[]")
            .replace("deleted_delivery_ids", "ARRAY[]::text[]");
        let parsed_tail = pg_query::parse(&statements_2_and_3_sql, 0)
            .expect("statements 2 and 3 parse as PostgreSQL SQL");
        assert_eq!(parsed_tail.protobuf.stmts.len(), 2);

        // Preserve SQLSTATE mapping for invalid-parameter errors.
        assert_eq!(
            RetentionFailureReason::sqlstate(Some("22023")).as_str(),
            "database"
        );
    }
}

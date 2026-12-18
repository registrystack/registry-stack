// SPDX-License-Identifier: Apache-2.0

//! Bounded terminal metadata deletion within the consumer's transaction.
use std::collections::HashSet;
use std::time::SystemTime;

use tokio_postgres::Transaction;
use uuid::Uuid;

use super::{JobKey, JobTable};

/// Maximum candidate count per retention transaction.
pub const MAX_PRUNE_BATCH: usize = 256;

/// Why a terminal-metadata retention batch could not complete.
///
/// Unlike the lease machine's single [`crate::DispatchError`], a retention
/// failure is reported to the operator, who must be able to tell a pass that
/// fails on every tick apart from a transient one. The cause is value-free:
/// a refused bound, or the SQLSTATE the server reported. It never carries a
/// row value, statement text, server message, or connection detail.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RetentionError {
    #[error("more than {MAX_PRUNE_BATCH} retention candidates were supplied")]
    BatchBound,
    #[error("a retention table or job key identifier is outside its bound")]
    Identifier,
    #[error("the database refused a retention statement with SQLSTATE {0}")]
    Database(String),
    #[error(
        "a retention statement failed without a SQLSTATE (connection, protocol, or row decoding)"
    )]
    Client,
}

impl RetentionError {
    /// The SQLSTATE the server reported, when the failure carried one.
    #[must_use]
    pub fn sqlstate(&self) -> Option<&str> {
        match self {
            Self::Database(code) => Some(code),
            Self::BatchBound | Self::Identifier | Self::Client => None,
        }
    }
}

impl From<tokio_postgres::Error> for RetentionError {
    fn from(error: tokio_postgres::Error) -> Self {
        error
            .code()
            .map_or(Self::Client, |code| Self::Database(code.code().to_owned()))
    }
}

/// Delete eligible terminal candidates at or before a product-owned cutoff.
///
/// The consumer selects candidates under its retention/replay policy and owns
/// dependent cleanup in this same transaction. This final predicate preserves
/// pending, leased and unknown jobs, and dead letters without completed expiry.
/// It also rechecks the horizon if a candidate changed before deletion.
/// Dead letters age from `dead_lettered_at`; subsequent completed expiry may
/// update `expired_at` and `updated_at` without restarting the horizon. A
/// consumer with additional replay or receipt requirements must enforce them
/// before calling this function; metadata deletion does not erase audit logs.
///
/// Returns only deleted keys. No rows are committed here. The caller must roll
/// back on any error, including a dependent cleanup error.
///
/// # Errors
/// Returns [`RetentionError::BatchBound`] for more than [`MAX_PRUNE_BATCH`]
/// candidates, and the value-free database cause for a failed statement.
fn prune_terminal_sql(table: &JobTable) -> String {
    format!(
        "DELETE FROM {table} AS t
         USING unnest($1::uuid[], $2::text[]) AS c(id, part)
         WHERE t.{id} = c.id AND t.{part} = c.part
           AND ((t.updated_at <= $3
                 AND ((t.state='delivered' AND t.delivered_at <= $3)
                   OR (t.state='expired' AND t.expired_at <= $3)
                   OR t.state='cancelled'))
             OR (t.state='dead-lettered' AND t.dead_lettered_at <= $3 AND t.expired_at IS NOT NULL))
         RETURNING t.{id}, t.{part}",
        table = table.qualified(),
        id = table.id_column(),
        part = table.part_column(),
    )
}

fn order_deleted_keys(candidates: &[JobKey], mut returned: HashSet<(Uuid, String)>) -> Vec<JobKey> {
    let mut deleted = Vec::with_capacity(returned.len());
    for key in candidates {
        if returned.remove(&(key.id(), key.part().to_owned())) {
            deleted.push(key.clone());
        }
    }
    deleted
}

pub async fn prune_terminal(
    transaction: &Transaction<'_>,
    table: &JobTable,
    candidates: &[JobKey],
    before: SystemTime,
) -> Result<Vec<JobKey>, RetentionError> {
    if candidates.len() > MAX_PRUNE_BATCH {
        return Err(RetentionError::BatchBound);
    }
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = candidates.iter().map(JobKey::id).collect();
    let parts: Vec<&str> = candidates.iter().map(JobKey::part).collect();
    let rows = transaction
        .query(&prune_terminal_sql(table), &[&ids, &parts, &before])
        .await?;
    let mut returned = HashSet::with_capacity(rows.len());
    for row in rows {
        let id: Uuid = row.try_get(0)?;
        let part: String = row.try_get(1)?;
        returned.insert((id, part));
    }
    Ok(order_deleted_keys(candidates, returned))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use uuid::Uuid;

    use super::{order_deleted_keys, prune_terminal_sql, JobKey, JobTable, RetentionError};

    #[test]
    fn a_retention_failure_names_its_cause_and_only_its_sqlstate() {
        let refused = RetentionError::Database("23503".to_owned());
        assert_eq!(refused.sqlstate(), Some("23503"));
        assert_eq!(
            refused.to_string(),
            "the database refused a retention statement with SQLSTATE 23503"
        );
        assert_eq!(RetentionError::Client.sqlstate(), None);
        assert!(RetentionError::BatchBound.to_string().contains("256"));
    }

    #[test]
    fn prune_terminal_sql_uses_set_based_unnest_with_qualified_columns() {
        let table = JobTable::new("product", "jobs", "id", "part").expect("valid table");
        let sql = prune_terminal_sql(&table);
        assert!(sql.contains("DELETE FROM product.jobs AS t"));
        assert!(sql.contains("USING unnest($1::uuid[], $2::text[]) AS c(id, part)"));
        assert!(sql.contains("WHERE t.id = c.id AND t.part = c.part"));
        assert!(sql.contains("t.updated_at <= $3"));
        assert!(sql.contains("t.state='delivered' AND t.delivered_at <= $3"));
        assert!(sql.contains("t.state='expired' AND t.expired_at <= $3"));
        assert!(sql.contains("t.state='cancelled'"));
        assert!(sql.contains(
            "t.state='dead-lettered' AND t.dead_lettered_at <= $3 AND t.expired_at IS NOT NULL"
        ));
        assert!(sql.contains("RETURNING t.id, t.part"));
    }

    #[test]
    fn order_deleted_keys_preserves_candidate_order_and_deduplicates() {
        let first = JobKey::new(Uuid::from_u128(1), "alpha").expect("key");
        let second = JobKey::new(Uuid::from_u128(2), "beta").expect("key");
        let third = JobKey::new(Uuid::from_u128(3), "gamma").expect("key");
        let candidates = vec![first.clone(), second.clone(), third.clone(), first.clone()];
        let returned = HashSet::from([
            (third.id(), third.part().to_owned()),
            (first.id(), first.part().to_owned()),
        ]);
        assert_eq!(
            order_deleted_keys(&candidates, returned),
            vec![first, third]
        );
    }
}

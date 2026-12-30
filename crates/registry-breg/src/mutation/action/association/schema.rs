// SPDX-License-Identifier: Apache-2.0

//! BReg-owned upgrade, called inside the verified schema transaction after
//! the native Action tables. The ordinary installer does not opt into it.

use crate::postgres::prepared_indexes::{InternalIndexSpec, StaticInternalIndexSpec};

// Keep the index inventory and the statements used to install it together.
// The existing primary key admits one start, terminal and publication.
pub(super) const INDEXES: &[StaticInternalIndexSpec] = &[
    InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_association_binding_generation",
        "registry_internal.registry_idempotency",
        "CREATE UNIQUE INDEX registry_association_binding_generation
            ON registry_internal.registry_idempotency
                ((association #>> '{original,intent,key,binding}'), (association #>> '{original,intent,generation}'))
            WHERE key_scope = 'association' AND association #>> '{event,kind}' IN ('prepared','fenced')",
    ),
    InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_association_slot_generation",
        "registry_internal.registry_idempotency",
        "CREATE UNIQUE INDEX registry_association_slot_generation
            ON registry_internal.registry_idempotency
                ((association #>> '{original,slot}'), (association #>> '{original,intent,generation}'))
            WHERE key_scope = 'association' AND association #>> '{event,kind}' IN ('prepared','fenced')",
    ),
    InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_association_slot_selection",
        "registry_internal.registry_idempotency",
        "CREATE UNIQUE INDEX registry_association_slot_selection
            ON registry_internal.registry_idempotency
                ((association #>> '{original,slot}'), (association #>> '{original,intent,selection}'))
            WHERE key_scope = 'association' AND association #>> '{event,kind}' IN ('prepared','fenced')",
    ),
    InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_association_native_key",
        "registry_internal.registry_idempotency",
        "CREATE UNIQUE INDEX registry_association_native_key
            ON registry_internal.registry_idempotency
                ((association #>> '{original,nativeKey}'))
            WHERE key_scope = 'association' AND association #>> '{event,kind}' IN ('prepared','fenced')",
    ),
    InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_association_linked_slot",
        "registry_internal.registry_idempotency",
        "CREATE UNIQUE INDEX registry_association_linked_slot
            ON registry_internal.registry_idempotency
                ((association #>> '{original,slot}'))
            WHERE key_scope = 'association' AND association #>> '{event,kind}' = 'linked'",
    ),
    InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_association_link",
        "registry_internal.registry_idempotency",
        "CREATE UNIQUE INDEX registry_association_link
            ON registry_internal.registry_idempotency
                ((association #>> '{event,link}'))
            WHERE key_scope = 'association' AND association #>> '{event,kind}' = 'linked'",
    ),
    InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_association_receipt",
        "registry_internal.registry_idempotency",
        "CREATE UNIQUE INDEX registry_association_receipt
            ON registry_internal.registry_idempotency
                ((association #>> '{event,receipt}'))
            WHERE key_scope = 'association' AND association #>> '{event,kind}' = 'linked'",
    ),
    InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_association_application",
        "registry_internal.registry_idempotency",
        "CREATE UNIQUE INDEX registry_association_application
            ON registry_internal.registry_idempotency (association_application)
            WHERE association_application IS NOT NULL",
    ),
    InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_association_audit_request",
        "registry_internal.registry_idempotency",
        "CREATE UNIQUE INDEX registry_association_audit_request
            ON registry_internal.registry_idempotency ((association #>> '{event,audit,request}'))
            WHERE key_scope = 'association' AND association #>> '{event,kind}' IN ('linked','stopped')",
    ),
];

#[cfg(feature = "postgres-test")]
pub(super) async fn install(transaction: &tokio_postgres::Transaction<'_>) -> super::Result<()> {
    use super::{map_database_error, MutationError};

    // Only the original shape or an already completed upgrade is supported.
    // Never repair a partial installation by silently replacing constraints.
    let state = transaction
        .query_one(
            "SELECT
                 count(*) FILTER (WHERE attname IN ('association','association_application')),
                 count(*) FILTER (WHERE NOT attnotnull AND
                     ((attname = 'association' AND atttypid = 'jsonb'::regtype) OR
                      (attname = 'association_application' AND atttypid = 'uuid'::regtype))),
                 count(*) FILTER (WHERE attname IN ('receipt_expires_at','response_status','response_headers')
                     AND attnotnull),
                 EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                          WHERE conrelid = 'registry_internal.registry_idempotency'::regclass
                            AND conname = 'registry_idempotency_private_shape'
                            AND contype = 'c' AND convalidated)
             FROM pg_catalog.pg_attribute
             WHERE attrelid = 'registry_internal.registry_idempotency'::regclass
               AND attnum > 0 AND NOT attisdropped",
            &[],
        )
        .await
        .map_err(map_database_error)?;
    match (
        state.get::<_, i64>(0),
        state.get::<_, i64>(1),
        state.get::<_, i64>(2),
        state.get::<_, bool>(3),
    ) {
        (0, 0, 3, false) => transaction
            .batch_execute(include_str!("draft.sql"))
            .await
            .map_err(map_database_error)?,
        (2, 2, 0, true) => {}
        _ => return Err(MutationError::Unavailable),
    }
    crate::postgres::prepared_indexes::ensure_static_internal_indexes(transaction, INDEXES)
        .await
        .map_err(|_may_quote_database_detail| MutationError::Unavailable)
}

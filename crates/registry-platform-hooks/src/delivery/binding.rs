// SPDX-License-Identifier: Apache-2.0

//! Which retained deliveries the active deployment may still finish.
//!
//! A delivery row names the binding it was captured under. A destination
//! accepts the row when everything but the delivery budget is the same: the
//! budget only says how long and how often to try, so the row keeps its own.
//! A row no active binding accepts is blocked: it is not claimed, spends no
//! attempt and is sent nowhere, and it continues once a deployment accepts
//! its binding again.

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

use tokio_postgres::GenericClient;

use super::seams::DeliveryError;
use super::service::{bounded_delivery_id, bounded_text, DeliveryFailureReason};
use crate::{delivery_schema, HookHandlerKind};

/// The binding one retained delivery was captured under, as its row records
/// it.
#[derive(Clone, Copy, Debug)]
pub struct CapturedBinding<'a> {
    /// `None` for a stored kind this build does not run.
    pub handler_kind: Option<HookHandlerKind>,
    /// The destination of a `url` delivery, and `None` for a local kind.
    pub logical_destination_id: Option<&'a str>,
    pub compiled_delivery_id: &'a str,
    pub package_revision: &'a str,
    /// Digest of the destination binding for `url`, and of the reviewed
    /// program for a local kind.
    pub binding_digest: &'a str,
    /// The attempt timeout the delivery keeps.
    pub attempt_timeout_ms: i64,
    /// The attempt ceiling the delivery keeps.
    pub maximum_attempts: i16,
}

/// Retained deliveries that one captured binding blocks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockedDeliveries {
    /// [`DeliveryFailureReason::DestinationBindingRefused`] when no active
    /// destination is the captured recipient. The worker leaves these
    /// deliveries pending.
    ///
    /// [`DeliveryFailureReason::HandlerBindingRefused`] when no active
    /// program is the captured local handler. The worker does not leave
    /// these pending: it claims and dead-letters them.
    pub reason: DeliveryFailureReason,
    pub logical_destination_id: Option<String>,
    pub compiled_delivery_id: String,
    pub package_revision: String,
    /// Deliveries still pending or leased.
    pub unfinished: u64,
    /// Dead letters an operator could otherwise replay.
    pub dead_lettered: u64,
}

impl BlockedDeliveries {
    /// Log these deliveries as one warning, for a product that starts while
    /// they are retained. It names the configured destination and counts, and
    /// never an event or a URL.
    pub fn warn(&self) {
        tracing::warn!(
            error_code = "hooks.delivery.retained_blocked",
            reason = self.reason.as_str(),
            logical_destination_id = self.logical_destination_id.as_deref(),
            compiled_delivery_id = self.compiled_delivery_id,
            package_revision = self.package_revision,
            unfinished = self.unfinished,
            dead_lettered = self.dead_lettered,
            "retained hook deliveries are blocked and will not be sent; restore the destination \
             they were captured for, or let their payload retention end"
        );
    }
}

/// Every retained delivery whose captured binding `accepts` refuses, grouped
/// by that binding. Rows whose payload has expired are finished and left out.
///
/// The read joins the caller's transaction and takes no lock. A caller that
/// decides on the answer must itself keep new captures out until it commits;
/// a caller that only reports needs nothing more, because the worker decides
/// again for every delivery it claims.
///
/// # Errors
///
/// [`DeliveryError::Unavailable`] when the rows cannot be read or are not
/// within the delivery tables' bounds.
///
/// # Panics
///
/// Panics when `schema` is not a plain lowercase SQL identifier of at most 63
/// bytes, because the schema name is interpolated into the statement.
pub async fn blocked_deliveries_in_transaction(
    transaction: &impl GenericClient,
    schema: &str,
    accepts: impl Fn(&CapturedBinding<'_>) -> bool,
) -> Result<Vec<BlockedDeliveries>, DeliveryError> {
    let schema = delivery_schema::require_plain_identifier(schema);
    let rows = transaction
        .query(
            &delivery_schema::render(
                schema,
                "SELECT delivery.handler_kind,
                        delivery.logical_destination_id,
                        delivery.compiled_delivery_id,
                        delivery.package_revision,
                        delivery.destination_binding_digest,
                        delivery.deployed_attempt_timeout_ms,
                        delivery.deployed_maximum_attempts,
                        COUNT(*) FILTER (WHERE state.state <> 'dead-lettered'),
                        COUNT(*) FILTER (WHERE state.state = 'dead-lettered')
                   FROM {schema}.registry_webhook_delivery_state AS state
                   JOIN {schema}.registry_webhook_deliveries AS delivery
                     ON delivery.event_id = state.event_id
                    AND delivery.compiled_delivery_id = state.compiled_delivery_id
                   JOIN {schema}.registry_outbox AS outbox
                     ON outbox.event_id = delivery.event_id
                  WHERE (
                            state.state IN ('pending', 'leased')
                            OR (
                                state.state = 'dead-lettered'
                                AND delivery.operator_replay
                            )
                        )
                    AND outbox.payload IS NOT NULL
                    AND outbox.payload_expires_at > transaction_timestamp()
                  GROUP BY 1, 2, 3, 4, 5, 6, 7
                  ORDER BY 2, 3, 4, 5, 6, 7",
            ),
            &[],
        )
        .await?;
    let mut blocked = Vec::new();
    for row in rows {
        let handler_kind = bounded_text(&row, 0, 8)
            .ok()
            .and_then(|kind| HookHandlerKind::from_spelling(&kind));
        let logical_destination_id = row
            .try_get::<_, Option<String>>(1)?
            .filter(|id| id.len() <= 64);
        let compiled_delivery_id = bounded_delivery_id(&row, 2)?;
        let package_revision = bounded_text(&row, 3, 256)?;
        let binding_digest = bounded_text(&row, 4, 71)?;
        if accepts(&CapturedBinding {
            handler_kind,
            logical_destination_id: logical_destination_id.as_deref(),
            compiled_delivery_id: &compiled_delivery_id,
            package_revision: &package_revision,
            binding_digest: &binding_digest,
            attempt_timeout_ms: row.try_get(5)?,
            maximum_attempts: row.try_get(6)?,
        }) {
            continue;
        }
        let count = |index| -> Result<u64, DeliveryError> {
            u64::try_from(row.try_get::<_, i64>(index)?).map_err(|_| DeliveryError::Unavailable)
        };
        blocked.push(BlockedDeliveries {
            reason: refused_binding_reason(handler_kind),
            unfinished: count(7)?,
            dead_lettered: count(8)?,
            logical_destination_id,
            compiled_delivery_id,
            package_revision,
        });
    }
    Ok(blocked)
}

/// The reason a delivery whose binding is not active is refused with.
pub(super) const fn refused_binding_reason(
    handler_kind: Option<HookHandlerKind>,
) -> DeliveryFailureReason {
    match handler_kind {
        Some(HookHandlerKind::Url) => DeliveryFailureReason::DestinationBindingRefused,
        Some(HookHandlerKind::Rhai) | None => DeliveryFailureReason::HandlerBindingRefused,
    }
}

/// The claim's half of the exclusion below: it passes over a URL delivery
/// whose binding this worker has already refused. `$delivery` is the alias of
/// the delivery row in the statement.
macro_rules! passes_refused_bindings {
    ($delivery:literal) => {
        concat!(
            "(",
            $delivery,
            ".handler_kind <> 'url'
              OR NOT COALESCE(
                     NULLIF(current_setting('registry_hooks.blocked_bindings', true), ''), '[]'
                 )::jsonb ? concat_ws(' ', ",
            $delivery,
            ".logical_destination_id, ",
            $delivery,
            ".destination_binding_digest, ",
            $delivery,
            ".deployed_attempt_timeout_ms, ",
            $delivery,
            ".deployed_maximum_attempts))"
        )
    };
}
pub(super) use passes_refused_bindings;

/// What a claim asks of a due row.
pub(super) const CLAIM_PREDICATE: &str = concat!(
    "state.attempt < delivery.deployed_maximum_attempts
     AND outbox.payload IS NOT NULL
     AND outbox.payload_expires_at > transaction_timestamp()
     AND ",
    passes_refused_bindings!("delivery")
);

/// The URL bindings this worker has refused at a claim.
///
/// The claim decodes every row it selects and refuses one whose binding is
/// not active before it takes the lease. This set only keeps the next claim
/// from selecting the same row again, so a binding missing from it costs one
/// more rolled-back claim and never a send. Destinations do not change while
/// a worker runs, so a refused binding stays refused.
#[derive(Default)]
pub(super) struct BlockedBindings(Mutex<BTreeSet<String>>);

impl BlockedBindings {
    fn refused(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Remember a refused URL binding and warn the first time it is met. The
    /// log names the configured destination and never an event or a URL.
    pub(super) fn refuse(&self, captured: &CapturedBinding<'_>) {
        let logical_destination_id = captured.logical_destination_id.unwrap_or_default();
        // The spelling `passes_refused_bindings` compares.
        let binding = format!(
            "{logical_destination_id} {} {} {}",
            captured.binding_digest, captured.attempt_timeout_ms, captured.maximum_attempts
        );
        if self.refused().insert(binding) {
            tracing::warn!(
                error_code = "hooks.delivery.destination_binding_blocked",
                reason = DeliveryFailureReason::DestinationBindingRefused.as_str(),
                logical_destination_id,
                "retained hook deliveries were captured for a recipient this deployment does not \
                 have and are blocked; restore that destination to send them"
            );
        }
    }

    /// How many bindings have been refused.
    pub(super) fn count(&self) -> usize {
        self.refused().len()
    }

    /// The refused bindings as the claim predicate reads them, or `None`
    /// when there are none.
    pub(super) fn as_setting(&self) -> Option<String> {
        let refused = self.refused();
        (!refused.is_empty()).then(|| serde_json::json!(*refused).to_string())
    }
}

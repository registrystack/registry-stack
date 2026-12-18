// SPDX-License-Identifier: Apache-2.0

//! Value-free engine-owned lifecycle events, captured with the transition.
use crate::event_destination::ActivatedEventDestinationRegistry;
use crate::model::{CompiledAction, CompiledActionExecution, CompiledRegistry};
use crate::outbox::{
    activate_delivery, capture_envelope, capture_time, envelope_payload, insert_hook_delivery,
    CapturedEvent, EnvelopeBinding, HookCapture, OutboxError,
};
use crate::proposal_hooks::{PROPOSAL_EVENT_AUTHORITY_KINDS, PROPOSAL_EVENT_TRANSITIONS};
use registry_platform_hooks::{EnvelopeLimits, EventSubject, HookEnvelope};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use tokio_postgres::Transaction;
use uuid::Uuid;

/// Where an activation captures the `blocked` events of the Proposals it
/// blocks: the deployment instance its envelopes name as their source, and
/// the target runtime's activated destinations for `url` hooks. Local hook
/// handlers need no destination.
#[derive(Clone, Copy)]
pub struct ActivationEventCapture<'a> {
    instance_id: &'a str,
    destinations: Option<&'a ActivatedEventDestinationRegistry>,
}

impl<'a> ActivationEventCapture<'a> {
    /// Capture for `instance_id`, the runtime file's `identity.instanceId`,
    /// without remote destinations.
    #[must_use]
    pub fn new(instance_id: &'a str) -> Self {
        Self {
            instance_id,
            destinations: None,
        }
    }

    /// Bind the target runtime's activated event destinations.
    #[must_use]
    pub fn with_destinations(
        mut self,
        destinations: &'a ActivatedEventDestinationRegistry,
    ) -> Self {
        self.destinations = Some(destinations);
        self
    }

    pub(crate) fn instance_id(&self) -> &'a str {
        self.instance_id
    }

    pub(crate) fn destinations(&self) -> Option<&'a ActivatedEventDestinationRegistry> {
        self.destinations
    }
}

pub(crate) struct ProposalLifecycleEvent<'a> {
    pub action_id: &'a str,
    pub action_revision: &'a str,
    pub proposal_id: Uuid,
    pub version: u32,
    pub revision: u64,
    pub from_state: &'a str,
    pub state: &'a str,
    pub transition: &'a str,
    pub message_from: Option<&'a str>,
    pub effect_digest: Option<&'a str>,
    /// The application block a `blocked` event's package change replaced.
    pub from_blocked_reason: Option<&'a str>,
    pub authority_kind: &'a str,
    pub system_grant_revision: Option<&'a str>,
    pub turn: &'a str,
    pub reference: &'a str,
    pub package_revision: &'a str,
    pub schema_fingerprint: &'a str,
    pub source: &'a str,
}

/// Capture one lifecycle event in the transaction that made its transition.
///
/// `action` is the Action as the active package declares it. An operator
/// recovery can end a Proposal whose Action the active package no longer
/// declares in Proposal mode; its event is then captured without hook
/// deliveries, because no active hook observes that Action.
pub(crate) async fn insert_proposal_lifecycle_event(
    transaction: &Transaction<'_>,
    registry: &CompiledRegistry,
    action: Option<&CompiledAction>,
    destinations: Option<&ActivatedEventDestinationRegistry>,
    event: ProposalLifecycleEvent<'_>,
) -> Result<(), OutboxError> {
    let (deliveries, hooks) = match action {
        Some(action) => {
            let CompiledActionExecution::Proposal { proposal } = &action.execution else {
                return Err(OutboxError::Unavailable);
            };
            (
                crate::proposal_hooks::exact_deliveries(registry, action)?,
                proposal.hooks.as_slice(),
            )
        }
        None => (Vec::new(), &[][..]),
    };
    if !valid_event(&event) {
        return Err(OutboxError::InvalidProjection);
    }
    let event_type = format!("proposal.{}", event.transition);
    let canonical = registry_platform_canonical_json::canonicalize_json(&json!({
        "actionId":event.action_id,"proposalId":event.proposal_id,
        "revision":event.revision,"transition":event.transition,
    }))
    .map_err(|_| OutboxError::InvalidProjection)?;
    let digest = Sha256::digest(canonical);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let event_id = Uuid::from_bytes(bytes);
    let created = capture_time(transaction).await?;
    let schemas = BTreeMap::from([(
        event_type.clone(),
        crate::proposal_hooks::PROPOSAL_EVENT_SCHEMA.to_owned(),
    )]);
    let mut data = json!({"actionId":event.action_id,"actionRevision":event.action_revision,
                "proposalId":event.proposal_id,"submissionVersion":event.version,"revision":event.revision,
                "fromState":event.from_state,"state":event.state,"transition":event.transition,
                "effectDigest":event.effect_digest,"authorityKind":event.authority_kind,
                "systemApplyGrantRevision":event.system_grant_revision,"turn":event.turn});
    if let Some(side) = event.message_from {
        data["messageFrom"] = json!(side);
    }
    if let Some(reason) = event.from_blocked_reason {
        data["fromBlockedReason"] = json!(reason);
    }
    let envelope = capture_envelope(
        &EnvelopeBinding {
            source: event.source,
            data_schemas: &schemas,
            causation: None,
        },
        CapturedEvent {
            event_id,
            event_type: &event_type,
            created_at: created.into(),
            subject: EventSubject::proposal(
                event.reference,
                i64::try_from(event.revision).map_err(|_| OutboxError::Unavailable)?,
            ),
            data,
        },
    )?;
    let payload = envelope_payload(
        &envelope,
        Some(crate::proposal_hooks::MAX_PROPOSAL_EVENT_PAYLOAD_BYTES),
    )?;
    let active = deliveries
        .iter()
        .filter(|delivery| {
            hooks
                .iter()
                .find(|hook| hook.id == delivery.event_id)
                .is_some_and(|hook| {
                    crate::proposal_hooks::matching_transitions(&hook.transitions)
                        .any(|transition| transition.as_str() == event.transition)
                })
        })
        .map(|delivery| activate_delivery(delivery, destinations))
        .collect::<Result<Vec<_>, _>>()?;
    let retention = destinations.map_or(
        std::time::Duration::from_secs(7 * 86400),
        ActivatedEventDestinationRegistry::payload_retention,
    );
    let retention_milliseconds =
        i64::try_from(retention.as_millis()).map_err(|_| OutboxError::Unavailable)?;
    let inserted = transaction
        .execute(
            "INSERT INTO registry_internal.registry_outbox
         (event_id,event_type,trigger,entity_id,record_reference,record_revision,
          package_revision,schema_fingerprint,payload,created_at,payload_expires_at)
         VALUES ($1,$2,'proposal-lifecycle',$3,$4,$5,$6,$7,$8,$9,$9::timestamptz+$10::bigint*interval '1 millisecond')
         ON CONFLICT (event_id) DO NOTHING",
            &[
                &event_id,
                &event_type,
                &event.action_id,
                &event.reference,
                &i64::try_from(event.revision).map_err(|_| OutboxError::Unavailable)?,
                &event.package_revision,
                &event.schema_fingerprint,
                &payload,
                &created,
                &retention_milliseconds,
            ],
        )
        .await
        .map_err(|_| OutboxError::Unavailable)?;
    if inserted == 0 {
        let row = transaction
            .query_one(
                "SELECT payload,package_revision,schema_fingerprint,event_type,trigger,entity_id,record_reference,record_revision FROM registry_internal.registry_outbox WHERE event_id=$1",
                &[&event_id],
            )
            .await
            .map_err(|_| OutboxError::Unavailable)?;
        if row.get::<_, String>(1) != event.package_revision
            || row.get::<_, String>(2) != event.schema_fingerprint
            || row.get::<_, String>(3) != event_type
            || row.get::<_, String>(4) != "proposal-lifecycle"
            || row.get::<_, String>(5) != event.action_id
            || row.get::<_, String>(6) != event.reference
            || row.get::<_, i64>(7)
                != i64::try_from(event.revision).map_err(|_| OutboxError::Unavailable)?
        {
            return Err(OutboxError::Unavailable);
        }
        let retained = row
            .get::<_, Option<Vec<u8>>>(0)
            .ok_or(OutboxError::Unavailable)?;
        let mut prior = HookEnvelope::from_canonical_bytes(&retained, &EnvelopeLimits::default())
            .map_err(|_| OutboxError::Unavailable)?;
        prior.time = envelope.time;
        if prior != envelope {
            return Err(OutboxError::Unavailable);
        }
    } else {
        for activated in &active {
            insert_hook_delivery(
                transaction,
                event_id,
                HookCapture {
                    activated,
                    payload: &payload,
                    package_revision: event.package_revision,
                    schema_fingerprint: event.schema_fingerprint,
                },
            )
            .await?;
        }
    }
    Ok(())
}

/// The closed vocabulary an event must use before it is captured: a known
/// transition and authority kind, and a message side exactly on `messaged`.
fn valid_event(event: &ProposalLifecycleEvent<'_>) -> bool {
    event.version != 0
        && event.revision != 0
        && !event.action_id.is_empty()
        && PROPOSAL_EVENT_TRANSITIONS
            .iter()
            .any(|transition| transition.as_str() == event.transition)
        && PROPOSAL_EVENT_AUTHORITY_KINDS.contains(&event.authority_kind)
        && match (event.transition, event.message_from) {
            ("messaged", Some("party" | "official")) => true,
            ("messaged", _) | (_, Some(_)) => false,
            _ => true,
        }
        && event.from_blocked_reason.is_none_or(|reason| {
            event.transition == "blocked"
                && crate::proposal_hooks::PROPOSAL_EVENT_REPLACED_BLOCK_REASONS.contains(&reason)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event<'a>(transition: &'a str, authority_kind: &'a str) -> ProposalLifecycleEvent<'a> {
        ProposalLifecycleEvent {
            action_id: "correct-name",
            action_revision: "sha256:0",
            proposal_id: Uuid::nil(),
            version: 1,
            revision: 2,
            from_state: "submitted",
            state: "cancelled",
            transition,
            message_from: None,
            effect_digest: None,
            from_blocked_reason: None,
            authority_kind,
            system_grant_revision: None,
            turn: "nobody",
            reference: "/v1/proposals/0",
            package_revision: "activation",
            schema_fingerprint: "sha256:0",
            source: "urn:test",
        }
    }

    #[test]
    fn only_a_blocked_event_names_the_application_block_it_replaced() {
        let mut blocked = event("blocked", "system");
        for reason in crate::proposal_hooks::PROPOSAL_EVENT_REPLACED_BLOCK_REASONS {
            blocked.from_blocked_reason = Some(reason);
            assert!(valid_event(&blocked), "{reason}");
        }
        blocked.from_blocked_reason = Some("package-changed");
        assert!(!valid_event(&blocked));
        let mut cancelled = event("cancelled", "operator");
        cancelled.from_blocked_reason = Some("application-refused");
        assert!(!valid_event(&cancelled));
    }

    #[test]
    fn the_event_allowlist_is_the_shared_vocabulary() {
        for transition in PROPOSAL_EVENT_TRANSITIONS {
            if transition.as_str() == "messaged" {
                continue;
            }
            for kind in PROPOSAL_EVENT_AUTHORITY_KINDS {
                assert!(
                    valid_event(&event(transition.as_str(), kind)),
                    "{transition:?} {kind}"
                );
            }
        }
        assert!(valid_event(&event("cancelled", "operator")));
        assert!(!valid_event(&event("cancelled", "administrator")));
        assert!(!valid_event(&event("withdrawn", "operator")));
        let mut messaged = event("messaged", "caller");
        assert!(!valid_event(&messaged));
        messaged.message_from = Some("official");
        assert!(valid_event(&messaged));
        let mut sided = event("cancelled", "caller");
        sided.message_from = Some("party");
        assert!(!valid_event(&sided));
        let mut unversioned = event("cancelled", "operator");
        unversioned.version = 0;
        assert!(!valid_event(&unversioned));
    }
}

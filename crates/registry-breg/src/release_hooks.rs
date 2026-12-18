// SPDX-License-Identifier: Apache-2.0
//! Statistical release observers share the ordinary governed delivery
//! mechanism.
//!
//! A release hook is told that a release version was published or withdrawn
//! and nothing else: the event carries public identifiers and the definition
//! digest, never cells, measures, the content digest, a withdrawal reason or
//! who asked. A receiver reads anything more from the release API under its
//! own grant.

use crate::compiler::{
    HOOK_ATTEMPT_TIMEOUT_MS, HOOK_BACKOFF_MULTIPLIER, HOOK_INITIAL_BACKOFF_MS,
    HOOK_MAXIMUM_ATTEMPTS, HOOK_MAXIMUM_BACKOFF_MS,
};
use crate::contract::{
    Classification, HookAuthenticationProfile, HookDeadLetterMode, HookHandlerSource,
    ReleaseEventTransition, StatisticalDatasetSource,
};
use crate::diagnostics::Diagnostic;
use crate::model::{
    CompiledEventDelivery, CompiledEventOwner, CompiledHookDeliveryMode, CompiledHookRetryProfile,
    CompiledReleaseHook, CompiledStatisticalDataset,
};
use registry_platform_canonical_json::canonicalize_json;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const RELEASE_EVENT_SCHEMA: &str =
    "https://id.registrystack.org/contracts/breg/statistical-release-event/v1";
pub const RELEASE_EVENT_SCHEMA_PATH: &str =
    "generated/event-schemas/statistical-release.schema.json";
/// Fixed identifiers only. This bound applies to the complete canonical
/// envelope.
pub const MAX_RELEASE_EVENT_PAYLOAD_BYTES: u32 = 4096;
/// The outbox `trigger` a release event row is stored under.
pub const RELEASE_EVENT_TRIGGER: &str = "statistical-release";

pub fn release_event_schema() -> Value {
    json!({"$schema":"https://json-schema.org/draft/2020-12/schema","$id":RELEASE_EVENT_SCHEMA,
        "type":"object","additionalProperties":false,
        "required":["datasetId","periodCode","version","status","transition","definitionDigest"],
        "properties":{
            "datasetId":{"type":"string","minLength":1,"maxLength":64},
            "periodCode":{"type":"string","minLength":1,"maxLength":16},
            "version":{"type":"integer","minimum":1,"maximum":9007199254740991u64},
            "status":{"type":"string","enum":["provisional","final"]},
            "transition":{"type":"string","enum":["published","withdrawn"]},
            "definitionDigest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"}}})
}

/// The transitions a hook observes, in a fixed order. An empty selection
/// observes both.
pub fn matching_transitions(
    transitions: &BTreeSet<ReleaseEventTransition>,
) -> impl Iterator<Item = ReleaseEventTransition> + '_ {
    [
        ReleaseEventTransition::Published,
        ReleaseEventTransition::Withdrawn,
    ]
    .into_iter()
    .filter(|transition| transitions.is_empty() || transitions.contains(transition))
}

/// Compile the authored hooks of one dataset. `publishes` is whether any
/// profile may publish it: a dataset nobody publishes has no release to
/// observe, so a hook on it is refused rather than left silent.
pub(crate) fn compile_hooks(
    source: &StatisticalDatasetSource,
    root: &str,
    publishes: bool,
    errors: &mut Vec<Diagnostic>,
) -> Vec<CompiledReleaseHook> {
    if !source.hooks.is_empty() && !publishes {
        errors.push(Diagnostic::error(
            "breg.statistical-dataset.hook-without-releases",
            format!("{root}.hooks"),
            "no access profile publishes this dataset, so no release event can fire: grant publish to one access profile, or remove the hooks",
        ));
    }
    let mut compiled = Vec::new();
    for hook in &source.hooks {
        let path = format!("{root}.hooks[id={}]", hook.id);
        match &hook.handler {
            HookHandlerSource::Url { destination_id } => {
                if !crate::compiler::valid_logical_destination_id(destination_id) {
                    errors.push(Diagnostic::error(
                        "breg.event.hook-destination-invalid",
                        format!("{path}.handler.destinationId"),
                        "use a bounded logical destination identifier",
                    ));
                    continue;
                }
                compiled.push(CompiledReleaseHook {
                    id: hook.id.clone(),
                    display: hook.display(),
                    transitions: hook.transitions.iter().copied().collect(),
                    destination_id: destination_id.clone(),
                });
            }
            HookHandlerSource::Rhai { .. } | HookHandlerSource::Wasm { .. } => {
                errors.push(Diagnostic::error(
                    "breg.statistical-dataset.hook-handler-unsupported",
                    format!("{path}.handler.type"),
                    "a release hook notifies a receiver and answers nothing, so it uses a url handler; deliver to a destination with handler type url",
                ));
            }
        }
    }
    compiled
}

/// Re-derive every member of a release subscription's outbound authority.
pub(crate) fn compile_delivery(
    dataset: &CompiledStatisticalDataset,
    hook: &CompiledReleaseHook,
) -> CompiledEventDelivery {
    let bytes = canonicalize_json(&release_event_schema())
        .expect("fixed statistical release event schema is canonical");
    CompiledEventDelivery {
        id: format!("events.statistics.{}.{}.webhook", dataset.id, hook.id),
        owner: CompiledEventOwner::StatisticalDataset {
            dataset: dataset.id.clone(),
        },
        event_id: hook.id.clone(),
        destination_id: Some(hook.destination_id.clone()),
        handler: None,
        projection_fields: Vec::new(),
        when: None,
        principal: None,
        classification_ceiling: Classification::Internal,
        data_schema: RELEASE_EVENT_SCHEMA.into(),
        data_schema_fingerprint: format!(
            "sha256:{}",
            crate::physical_names::hex_prefix(&Sha256::digest(bytes), 32)
        ),
        data_schema_artifact_path: RELEASE_EVENT_SCHEMA_PATH.into(),
        authentication_profile: HookAuthenticationProfile::HmacSha256V1,
        delivery_mode: CompiledHookDeliveryMode::AfterCommit,
        retry_profile: CompiledHookRetryProfile::RegistryV1,
        attempt_timeout_ms: HOOK_ATTEMPT_TIMEOUT_MS,
        initial_backoff_ms: HOOK_INITIAL_BACKOFF_MS,
        maximum_backoff_ms: HOOK_MAXIMUM_BACKOFF_MS,
        exponential_backoff_multiplier: HOOK_BACKOFF_MULTIPLIER,
        maximum_attempts: HOOK_MAXIMUM_ATTEMPTS,
        retry_delays_ms: crate::compiler::hook_retry_delays(
            HOOK_INITIAL_BACKOFF_MS,
            HOOK_MAXIMUM_BACKOFF_MS,
            HOOK_MAXIMUM_ATTEMPTS,
        ),
        maximum_payload_bytes: MAX_RELEASE_EVENT_PAYLOAD_BYTES,
        dead_letter: HookDeadLetterMode::Required,
        operator_replay: true,
    }
}

#[cfg(feature = "runtime")]
pub(crate) fn exact_deliveries(
    registry: &crate::model::CompiledRegistry,
    dataset: &CompiledStatisticalDataset,
) -> Result<Vec<CompiledEventDelivery>, crate::outbox::OutboxError> {
    use crate::outbox::OutboxError;
    let expected = dataset
        .hooks
        .iter()
        .map(|hook| compile_delivery(dataset, hook))
        .collect::<Vec<_>>();
    let actual = registry
        .event_deliveries()
        .deliveries
        .iter()
        .filter(|delivery| {
            matches!(
                &delivery.owner,
                CompiledEventOwner::StatisticalDataset { dataset: id } if id == &dataset.id
            )
        })
        .collect::<Vec<_>>();
    if !exact_inventory(&expected, &actual) {
        return Err(OutboxError::Unavailable);
    }
    let mut ids = BTreeSet::new();
    if expected.iter().any(|delivery| {
        !ids.insert(&delivery.id) || delivery.destination_id.is_none() || delivery.handler.is_some()
    }) {
        return Err(OutboxError::Unavailable);
    }
    Ok(expected)
}

#[cfg(feature = "runtime")]
fn exact_inventory(expected: &[CompiledEventDelivery], actual: &[&CompiledEventDelivery]) -> bool {
    actual.len() == expected.len()
        && expected.iter().all(|delivery| {
            actual
                .iter()
                .copied()
                .filter(|actual| *actual == delivery)
                .count()
                == 1
        })
}

/// One committed release change, as the release transaction knows it.
#[cfg(feature = "runtime")]
pub(crate) struct ReleaseEvent<'a> {
    pub dataset: &'a CompiledStatisticalDataset,
    pub period_code: &'a str,
    pub version: i64,
    /// `provisional` or `final`, as stored for the version.
    pub status: &'a str,
    pub transition: ReleaseEventTransition,
    /// `{datasetId}/{periodCode}`, the reference the idempotency store keys
    /// the release by.
    pub reference: &'a str,
    pub package_revision: &'a str,
    pub schema_fingerprint: &'a str,
}

/// The deterministic envelope id of one hook's event for one release fact, so
/// no request path can capture a second event for the same fact.
#[cfg(feature = "runtime")]
pub fn release_event_id(
    hook_id: &str,
    reference: &str,
    version: i64,
    transition: ReleaseEventTransition,
) -> Result<uuid::Uuid, crate::outbox::OutboxError> {
    let canonical = canonicalize_json(&json!({
        "hook": hook_id,
        "releaseReference": reference,
        "releaseVersion": version,
        "transition": transition.as_str(),
    }))
    .map_err(|_| crate::outbox::OutboxError::InvalidProjection)?;
    let digest = Sha256::digest(canonical);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(uuid::Uuid::from_bytes(bytes))
}

/// Capture one outbox row per hook that observes `event.transition`, inside
/// the release transaction. `source` is the deployment's envelope source;
/// a matching hook without one, or without its bound destination, refuses the
/// whole release.
#[cfg(feature = "runtime")]
pub(crate) async fn insert_release_events(
    transaction: &tokio_postgres::Transaction<'_>,
    registry: &crate::model::CompiledRegistry,
    source: Option<&str>,
    destinations: Option<&crate::event_destination::ActivatedEventDestinationRegistry>,
    event: ReleaseEvent<'_>,
) -> Result<(), crate::outbox::OutboxError> {
    use crate::outbox::{
        activate_delivery, capture_envelope, capture_time, envelope_payload, insert_hook_delivery,
        CapturedEvent, EnvelopeBinding, HookCapture, OutboxError,
    };
    use registry_platform_hooks::EventSubject;
    let deliveries = exact_deliveries(registry, event.dataset)?;
    if event.version <= 0
        || !matches!(event.status, "provisional" | "final")
        || event.reference != format!("{}/{}", event.dataset.id, event.period_code)
    {
        return Err(OutboxError::InvalidProjection);
    }
    let observing = event
        .dataset
        .hooks
        .iter()
        .filter(|hook| matching_transitions(&hook.transitions).any(|t| t == event.transition))
        .collect::<Vec<_>>();
    if observing.is_empty() {
        return Ok(());
    }
    let source = source.ok_or(OutboxError::Unavailable)?;
    let created = capture_time(transaction).await?;
    let retention = destinations.map_or(
        std::time::Duration::from_secs(7 * 86400),
        crate::event_destination::ActivatedEventDestinationRegistry::payload_retention,
    );
    let retention_milliseconds =
        i64::try_from(retention.as_millis()).map_err(|_| OutboxError::Unavailable)?;
    for hook in observing {
        let delivery = deliveries
            .iter()
            .find(|delivery| delivery.event_id == hook.id)
            .ok_or(OutboxError::Unavailable)?;
        let event_id =
            release_event_id(&hook.id, event.reference, event.version, event.transition)?;
        let schemas =
            std::collections::BTreeMap::from([(hook.id.clone(), RELEASE_EVENT_SCHEMA.to_owned())]);
        let envelope = capture_envelope(
            &EnvelopeBinding {
                source,
                data_schemas: &schemas,
                causation: None,
            },
            CapturedEvent {
                event_id,
                event_type: &hook.id,
                created_at: created.into(),
                subject: EventSubject::release(event.reference, event.version),
                data: json!({
                    "datasetId": event.dataset.id,
                    "periodCode": event.period_code,
                    "version": event.version,
                    "status": event.status,
                    "transition": event.transition.as_str(),
                    "definitionDigest": event.dataset.definition_digest,
                }),
            },
        )?;
        let payload = envelope_payload(&envelope, Some(delivery.maximum_payload_bytes))?;
        let activated = activate_delivery(delivery, destinations)?;
        let inserted = transaction
            .execute(
                "INSERT INTO registry_internal.registry_outbox
                     (event_id,event_type,trigger,entity_id,record_reference,record_revision,
                      package_revision,schema_fingerprint,payload,created_at,payload_expires_at)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10::timestamptz+$11::bigint*interval '1 millisecond')",
                &[
                    &event_id,
                    &hook.id,
                    &RELEASE_EVENT_TRIGGER,
                    &event.dataset.id,
                    &event.reference,
                    &event.version,
                    &event.package_revision,
                    &event.schema_fingerprint,
                    &payload,
                    &created,
                    &retention_milliseconds,
                ],
            )
            .await
            .map_err(|_| OutboxError::Unavailable)?;
        if inserted != 1 {
            return Err(OutboxError::Unavailable);
        }
        insert_hook_delivery(
            transaction,
            event_id,
            HookCapture {
                activated: &activated,
                payload: &payload,
                package_revision: event.package_revision,
                schema_fingerprint: event.schema_fingerprint,
            },
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/support/release_hooks_model.rs"]
#[cfg_attr(not(feature = "runtime"), allow(dead_code))]
mod test_model;

#[cfg(all(test, feature = "runtime"))]
mod tests {
    use super::*;

    fn registry(hooks: Value) -> crate::model::CompiledRegistry {
        let project = crate::contract::parse_project_json(
            &serde_json::to_vec(&test_model::source(hooks)).unwrap(),
        )
        .unwrap();
        crate::compiler::compile_project(&project, &[], crate::compiler::CompileProfile::Authoring)
            .unwrap()
    }

    #[test]
    fn altered_release_delivery_authority_is_refused_by_exact_rederivation() {
        let registry = registry(json!([test_model::url_hook()]));
        let dataset = &registry.statistical_datasets()["births"];
        let delivery = registry
            .event_deliveries()
            .deliveries
            .iter()
            .find(|entry| {
                matches!(&entry.owner, CompiledEventOwner::StatisticalDataset { dataset } if dataset == "births")
            })
            .unwrap();
        assert_eq!(
            exact_deliveries(&registry, dataset).unwrap(),
            vec![delivery.clone()]
        );
        let expected = vec![delivery.clone()];
        assert!(exact_inventory(&expected, &[delivery]));
        let mutations: [fn(&mut CompiledEventDelivery); 10] = [
            |delivery| {
                delivery.owner = CompiledEventOwner::RecordType {
                    record_type: "record".into(),
                    trigger: crate::contract::EventTrigger::Created,
                }
            },
            |delivery| {
                delivery.owner = CompiledEventOwner::ProposalAction {
                    action: "births".into(),
                }
            },
            |delivery| delivery.principal = Some("publisher".into()),
            |delivery| delivery.destination_id = Some("other".into()),
            |delivery| delivery.data_schema = "urn:substituted-schema".into(),
            |delivery| delivery.classification_ceiling = Classification::Restricted,
            |delivery| delivery.maximum_payload_bytes += 1,
            |delivery| delivery.maximum_attempts += 1,
            |delivery| delivery.projection_fields.push("category".into()),
            |delivery| delivery.operator_replay = false,
        ];
        for mutate in mutations {
            let mut changed = delivery.clone();
            mutate(&mut changed);
            assert!(!exact_inventory(&expected, &[&changed]));
        }
        assert!(!exact_inventory(&expected, &[]));
        assert!(!exact_inventory(&expected, &[delivery, delivery]));
    }

    #[test]
    fn release_event_ids_are_stable_per_hook_release_version_and_transition() {
        let id = |hook, reference, version, transition| {
            release_event_id(hook, reference, version, transition).unwrap()
        };
        let published = ReleaseEventTransition::Published;
        let withdrawn = ReleaseEventTransition::Withdrawn;
        let base = id("notice", "births/2026-11", 3, published);
        assert_eq!(base, id("notice", "births/2026-11", 3, published));
        for other in [
            id("other", "births/2026-11", 3, published),
            id("notice", "births/2026-10", 3, published),
            id("notice", "births/2026-11", 4, published),
            id("notice", "births/2026-11", 3, withdrawn),
        ] {
            assert_ne!(base, other);
        }
        assert_eq!(base.get_version_num(), 5);
    }
}

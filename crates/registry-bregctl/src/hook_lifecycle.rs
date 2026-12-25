// SPDX-License-Identifier: Apache-2.0
//! Hook developer and operator workflows.
//!
//! This module renders offline examples from compiled authority and delegates
//! live inspection, replay, and discard to Base Registry Engine. It deliberately owns no SQL,
//! signature construction, retry policy, or recovery semantics.

use std::collections::BTreeMap;
use std::path::Path;

use registry_breg::contract::{
    valid_crs84_polygon, Crs84BboxSource, EventTrigger, FieldTypeSource,
};
use registry_breg::hooks::{
    HookDeliveryStatus, HookDeliveryStatusKind, HookDrainReport, HookOperatorError,
    HookOperatorService, MAX_HOOK_STATUS_RESULTS,
};
use registry_breg::model::CompiledRegistry;
use registry_platform_config::PackageDigestMismatch;
use registry_platform_hooks::{Causation, EnvelopeLimits, EventSubject, HookEnvelope};
use serde::Serialize;
use serde_json::{json, Map, Number, Value};
use uuid::Uuid;

const SAMPLE_EVENT_ID: &str = "00000000-0000-4000-8000-000000000001";
const SAMPLE_RECORD_ID: &str = "00000000-0000-4000-8000-000000000002";
const SAMPLE_RECORD_REFERENCE: &str =
    "hmac-sha256:0000000000000000000000000000000000000000000000000000000000000002";
const SAMPLE_TIME: &str = "2026-01-01T00:00:00Z";
const SAMPLE_PACKAGE_REVISION: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const SAMPLE_REQUEST_TARGET: &str = "<configured-hook-request-target>";
const SAMPLE_SIGNATURE: &str = "v1,<computed-at-delivery>";
const MAX_SCHEMA_SYNTHESIS_DEPTH: usize = 16;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum HookLifecycleError {
    RuntimeConfig(registry_breg::runtime_config::RuntimeConfigError),
    Event,
    Sample,
    Operator,
    PostureMismatch(registry_platform_config::Posture),
    EventDestinations(String),
    /// The configured active package does not match the runtime file's
    /// `package.expectedDigest` pin.
    PackagePinMismatch(PackageDigestMismatch),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HookSampleOutcome {
    pub event_id: String,
    pub request: HookSampleRequest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HookSampleRequest {
    pub method: &'static str,
    pub request_target: &'static str,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
    pub canonical_body: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HookListOutcome {
    pub deliveries: Vec<HookListItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<crate::ToolDiagnostic>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HookListItem {
    pub event_id: String,
    pub delivery_id: String,
    pub generation: i64,
    pub state: &'static str,
    pub attempt: i16,
    pub payload_available: bool,
    pub payload_expires_at: String,
    pub replay_eligible: bool,
    pub discard_eligible: bool,
    pub binding_active: bool,
    /// Why the worker holds an unfinished delivery instead of sending it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dead_letter_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_failure_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proposal_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proposal_summary: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HookReplayOutcome {
    pub event_id: String,
    pub delivery_id: String,
    pub generation: i64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HookDiscardOutcome {
    pub event_id: String,
    pub delivery_id: String,
    pub generation: i64,
    pub state: &'static str,
}

pub(crate) fn sample(
    registry: &CompiledRegistry,
    authored_event_id: &str,
) -> Result<HookSampleOutcome, HookLifecycleError> {
    let mut matching = registry
        .event_deliveries()
        .deliveries
        .iter()
        .filter(|delivery| {
            delivery.event_id == authored_event_id || delivery.id == authored_event_id
        });
    let delivery = matching.next().ok_or(HookLifecycleError::Event)?;
    if matching.next().is_some() {
        return Err(HookLifecycleError::Event);
    }
    let (data, event_type, subject) = match &delivery.owner {
        registry_breg::model::CompiledEventOwner::RecordType {
            record_type,
            trigger,
        } => {
            let entity = registry
                .entities()
                .get(record_type)
                .ok_or(HookLifecycleError::Sample)?;
            let mut values = Map::new();
            for field_id in &delivery.projection_fields {
                let field = entity
                    .fields
                    .get(field_id)
                    .ok_or(HookLifecycleError::Sample)?;
                values.insert(field_id.clone(), synthetic_field_value(&field.field_type)?);
            }
            (
                json!({"recordType":record_type,"recordId":SAMPLE_RECORD_ID,"revision":1,"trigger":trigger_name(*trigger),"packageRevision":SAMPLE_PACKAGE_REVISION,"values":values}),
                delivery.event_id.clone(),
                EventSubject::record(SAMPLE_RECORD_REFERENCE, 1),
            )
        }
        registry_breg::model::CompiledEventOwner::ProposalAction { action } => {
            let action = registry
                .actions()
                .actions
                .iter()
                .find(|entry| &entry.id == action)
                .ok_or(HookLifecycleError::Sample)?;
            let registry_breg::model::CompiledActionExecution::Proposal { proposal } =
                &action.execution
            else {
                return Err(HookLifecycleError::Sample);
            };
            let hook = proposal
                .hooks
                .iter()
                .find(|hook| hook.id == delivery.event_id)
                .ok_or(HookLifecycleError::Sample)?;
            let transition = registry_breg::proposal_hooks::matching_transitions(&hook.transitions)
                .next()
                .ok_or(HookLifecycleError::Sample)?;
            use registry_breg::contract::ProposalEventTransition as Transition;
            let (from, state, turn) = match transition {
                Transition::Started => ("none", "draft", "party"),
                Transition::Edited => ("draft", "draft", "party"),
                Transition::Submitted => ("draft", "submitted", "official"),
                Transition::Revised | Transition::Rebased => ("submitted", "draft", "party"),
                Transition::Retried | Transition::Added | Transition::Answered => {
                    ("submitted", "submitted", "official")
                }
                Transition::Cancelled => ("draft", "cancelled", "nobody"),
                Transition::Applied => ("submitted", "applied", "nobody"),
                Transition::Rejected => ("submitted", "rejected", "nobody"),
                Transition::ReviewReturned
                | Transition::Asked
                | Transition::Messaged
                | Transition::Blocked
                | Transition::ReviewRequestRefused => ("submitted", "submitted", "party"),
            };
            let authority_kind = match transition {
                Transition::Rejected | Transition::ReviewReturned | Transition::Asked => "review",
                Transition::Blocked | Transition::ReviewRequestRefused => "system",
                _ => "caller",
            };
            let mut data = json!({"actionId":action.id,"actionRevision":action.definition_revision,"proposalId":SAMPLE_RECORD_ID,"submissionVersion":1,"revision":1,"fromState":from,"state":state,"transition":transition.as_str(),"effectDigest":null,"authorityKind":authority_kind,"systemApplyGrantRevision":null,"turn":turn});
            if transition == Transition::Messaged {
                data["messageFrom"] = json!("official");
            }
            (
                data,
                format!("proposal.{}", transition.as_str()),
                EventSubject::proposal(format!("/v1/proposals/{SAMPLE_RECORD_ID}"), 1),
            )
        }
        registry_breg::model::CompiledEventOwner::StatisticalDataset { dataset } => {
            let compiled = registry
                .statistical_datasets()
                .get(dataset)
                .ok_or(HookLifecycleError::Sample)?;
            let hook = compiled
                .hooks
                .iter()
                .find(|hook| hook.id == delivery.event_id)
                .ok_or(HookLifecycleError::Sample)?;
            let transition = registry_breg::release_hooks::matching_transitions(&hook.transitions)
                .next()
                .ok_or(HookLifecycleError::Sample)?;
            let period_code = sample_period_code(compiled);
            (
                json!({"datasetId":dataset,"periodCode":period_code,"version":1,"status":"final","transition":transition.as_str(),"definitionDigest":compiled.definition_digest}),
                delivery.event_id.clone(),
                EventSubject::release(format!("{dataset}/{period_code}"), 1),
            )
        }
    };
    let source = format!(
        "urn:registrystack:registry:{}:instance:<configured-instance>",
        registry.registry_id()
    );
    let envelope = HookEnvelope {
        id: SAMPLE_EVENT_ID.to_owned(),
        event_type,
        source,
        time: sample_time()?,
        subject,
        dataschema: delivery.data_schema.clone(),
        data,
        causation: Causation::root(SAMPLE_EVENT_ID),
    };
    let canonical_body_bytes = envelope
        .to_canonical_bytes(&EnvelopeLimits::tightened_to(
            usize::try_from(delivery.maximum_payload_bytes)
                .map_err(|_| HookLifecycleError::Sample)?,
        ))
        .map_err(|_| HookLifecycleError::Sample)?;
    let canonical_body =
        String::from_utf8(canonical_body_bytes).map_err(|_| HookLifecycleError::Sample)?;
    let body = serde_json::to_value(&envelope).map_err(|_| HookLifecycleError::Sample)?;
    let headers = BTreeMap::from([
        ("accept".to_owned(), "application/json".to_owned()),
        ("content-type".to_owned(), "application/json".to_owned()),
        ("webhook-id".to_owned(), SAMPLE_EVENT_ID.to_owned()),
        ("webhook-timestamp".to_owned(), "1767225600".to_owned()),
        ("webhook-signature".to_owned(), SAMPLE_SIGNATURE.to_owned()),
    ]);
    Ok(HookSampleOutcome {
        event_id: delivery.event_id.clone(),
        request: HookSampleRequest {
            method: "POST",
            request_target: SAMPLE_REQUEST_TARGET,
            headers,
            body,
            canonical_body,
        },
    })
}

pub(crate) fn list(
    posture: registry_platform_config::DeclaredPosture,
    runtime_config: &Path,
    limit: u16,
) -> Result<HookListOutcome, HookLifecycleError> {
    let runtime = operator_runtime()?;
    let mut diagnostics = Vec::new();
    let mut outcome = list_with(runtime_config, limit, |runtime_config, limit| {
        let config = load_operator_config(runtime_config, posture)?;
        diagnostics =
            crate::runtime_posture_findings(config.posture_report().diagnostics(runtime_config));
        runtime.block_on(async {
            let service = HookOperatorService::from_loaded_config(config, false)
                .await
                .map_err(operator_failure)?;
            service.list(limit).await.map_err(operator_failure)
        })
    })?;
    outcome.diagnostics = diagnostics;
    Ok(outcome)
}

fn load_operator_config(
    path: &Path,
    posture: registry_platform_config::DeclaredPosture,
) -> Result<registry_breg::runtime_config::RuntimeConfig, HookLifecycleError> {
    registry_breg::runtime_config::load_runtime_config(path, posture).map_err(|error| {
        if crate::is_posture_refusal(&error) {
            HookLifecycleError::RuntimeConfig(error)
        } else {
            HookLifecycleError::Operator
        }
    })
}

fn list_with(
    runtime_config: &Path,
    limit: u16,
    operation: impl FnOnce(&Path, u16) -> Result<Vec<HookDeliveryStatus>, HookLifecycleError>,
) -> Result<HookListOutcome, HookLifecycleError> {
    if !runtime_config.is_absolute() || limit == 0 || limit > MAX_HOOK_STATUS_RESULTS {
        return Err(HookLifecycleError::Operator);
    }
    let deliveries = operation(runtime_config, limit)?;
    Ok(HookListOutcome {
        deliveries: deliveries.into_iter().map(list_item).collect(),
        diagnostics: Vec::new(),
    })
}

pub(crate) fn drain(
    posture: registry_platform_config::DeclaredPosture,
    runtime_config: &Path,
    max_attempts: u16,
    timeout_seconds: u16,
) -> Result<HookDrainReport, HookLifecycleError> {
    if !runtime_config.is_absolute()
        || !(1..=1000).contains(&max_attempts)
        || !(1..=300).contains(&timeout_seconds)
    {
        return Err(HookLifecycleError::Operator);
    }
    operator_runtime()?
        .block_on(HookOperatorService::drain_loaded_config(
            load_operator_config(runtime_config, posture)?,
            max_attempts,
            std::time::Duration::from_secs(u64::from(timeout_seconds)),
        ))
        .map_err(operator_failure)
}

pub(crate) fn replay(
    posture: registry_platform_config::DeclaredPosture,
    runtime_config: &Path,
    event_id: &str,
    delivery_id: &str,
    expected_generation: i64,
) -> Result<HookReplayOutcome, HookLifecycleError> {
    let runtime = operator_runtime()?;
    replay_with(
        runtime_config,
        event_id,
        delivery_id,
        expected_generation,
        |runtime_config, event_id, delivery_id, expected_generation| {
            let config = load_operator_config(runtime_config, posture)?;
            runtime.block_on(async {
                let service = HookOperatorService::from_loaded_config(config, false)
                    .await
                    .map_err(operator_failure)?;
                service
                    .replay(event_id, delivery_id, expected_generation)
                    .await
                    .map_err(operator_failure)
            })
        },
    )
}

fn replay_with(
    runtime_config: &Path,
    event_id: &str,
    delivery_id: &str,
    expected_generation: i64,
    operation: impl FnOnce(&Path, Uuid, &str, i64) -> Result<i64, HookLifecycleError>,
) -> Result<HookReplayOutcome, HookLifecycleError> {
    if !runtime_config.is_absolute()
        || delivery_id.is_empty()
        || delivery_id.len() > 256
        || expected_generation <= 0
    {
        return Err(HookLifecycleError::Operator);
    }
    let event_id = Uuid::parse_str(event_id).map_err(|_| HookLifecycleError::Operator)?;
    let generation = operation(runtime_config, event_id, delivery_id, expected_generation)?;
    Ok(HookReplayOutcome {
        event_id: event_id.to_string(),
        delivery_id: delivery_id.to_owned(),
        generation,
    })
}

pub(crate) fn discard(
    posture: registry_platform_config::DeclaredPosture,
    runtime_config: &Path,
    event_id: &str,
    delivery_id: &str,
    expected_generation: i64,
) -> Result<HookDiscardOutcome, HookLifecycleError> {
    let runtime = operator_runtime()?;
    discard_with(
        runtime_config,
        event_id,
        delivery_id,
        expected_generation,
        |runtime_config, event_id, delivery_id, expected_generation| {
            let config = load_operator_config(runtime_config, posture)?;
            runtime.block_on(async {
                let service = HookOperatorService::from_loaded_config(config, false)
                    .await
                    .map_err(operator_failure)?;
                service
                    .discard(event_id, delivery_id, expected_generation)
                    .await
                    .map_err(operator_failure)
            })
        },
    )
}

fn discard_with(
    runtime_config: &Path,
    event_id: &str,
    delivery_id: &str,
    expected_generation: i64,
    operation: impl FnOnce(&Path, Uuid, &str, i64) -> Result<i64, HookLifecycleError>,
) -> Result<HookDiscardOutcome, HookLifecycleError> {
    if !runtime_config.is_absolute()
        || delivery_id.is_empty()
        || delivery_id.len() > 256
        || expected_generation <= 0
    {
        return Err(HookLifecycleError::Operator);
    }
    let event_id = Uuid::parse_str(event_id).map_err(|_| HookLifecycleError::Operator)?;
    let generation = operation(runtime_config, event_id, delivery_id, expected_generation)?;
    Ok(HookDiscardOutcome {
        event_id: event_id.to_string(),
        delivery_id: delivery_id.to_owned(),
        generation,
        state: "discarded",
    })
}

/// Keep package identities and actionable event destination refusals.
fn operator_failure(error: HookOperatorError) -> HookLifecycleError {
    match error {
        HookOperatorError::PackagePinMismatch(mismatch) => {
            HookLifecycleError::PackagePinMismatch(mismatch)
        }
        HookOperatorError::EventDestinations(error) => {
            HookLifecycleError::EventDestinations(error.to_string())
        }
        HookOperatorError::Unavailable => HookLifecycleError::Operator,
        HookOperatorError::PostureMismatch { recorded, .. } => {
            HookLifecycleError::PostureMismatch(recorded)
        }
    }
}

fn operator_runtime() -> Result<tokio::runtime::Runtime, HookLifecycleError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| HookLifecycleError::Operator)
}

fn list_item(status: HookDeliveryStatus) -> HookListItem {
    let state = match status.state {
        HookDeliveryStatusKind::Pending => "pending",
        HookDeliveryStatusKind::Leased => "leased",
        HookDeliveryStatusKind::DeadLettered => "dead-lettered",
        HookDeliveryStatusKind::Expired => "expired",
    };
    // This product-owned diagnostic contains activation identities only.
    // Other proposal summaries may contain handler-authored text and are
    // not part of the value-free operator list.
    let package_unavailable =
        status.proposal_code.as_deref() == Some("hook.proposal.package-unavailable");
    HookListItem {
        event_id: status.event_id.to_string(),
        delivery_id: status.compiled_delivery_id,
        generation: status.generation,
        state,
        attempt: status.attempt,
        payload_available: status.payload_available,
        payload_expires_at: status.payload_expires_at,
        replay_eligible: status.replay_eligible,
        discard_eligible: status.discard_eligible,
        binding_active: status.binding_active,
        blocked_reason: status.blocked_reason.map(|reason| reason.as_str()),
        dead_letter_reason: status.dead_letter_reason.map(|reason| reason.as_str()),
        last_failure_reason: status.last_failure_reason.map(|reason| reason.as_str()),
        proposal_code: status.proposal_code,
        proposal_summary: status.proposal_summary.filter(|_| package_unavailable),
    }
}

/// The sample capture instant, the one [`SAMPLE_TIME`] spells.
fn sample_time() -> Result<time::OffsetDateTime, HookLifecycleError> {
    time::OffsetDateTime::parse(SAMPLE_TIME, &time::format_description::well_known::Rfc3339)
        .map_err(|_| HookLifecycleError::Sample)
}

/// The dataset's first period: always a valid code of its granularity, and
/// public authored configuration rather than a released value.
fn sample_period_code(dataset: &registry_breg::model::CompiledStatisticalDataset) -> &str {
    match &dataset.period {
        registry_breg::model::CompiledStatisticalPeriod::Flow { first_period, .. }
        | registry_breg::model::CompiledStatisticalPeriod::Stock { first_period, .. } => {
            first_period
        }
    }
}

pub(crate) fn trigger_name(trigger: EventTrigger) -> &'static str {
    match trigger {
        EventTrigger::Created => "created",
        EventTrigger::Patched => "patched",
        EventTrigger::Tombstoned => "tombstoned",
        EventTrigger::Read => "read",
    }
}

fn synthetic_field_value(field_type: &FieldTypeSource) -> Result<Value, HookLifecycleError> {
    match field_type {
        FieldTypeSource::Boolean => Ok(Value::Bool(true)),
        FieldTypeSource::String {
            min_length,
            max_length,
        } => {
            let length =
                usize::try_from((*min_length).max(1)).map_err(|_| HookLifecycleError::Sample)?;
            let length_u32 = u32::try_from(length).map_err(|_| HookLifecycleError::Sample)?;
            if *max_length == 0 || length_u32 > *max_length {
                return Err(HookLifecycleError::Sample);
            }
            Ok(Value::String("x".repeat(length)))
        }
        FieldTypeSource::Text { max_length } => {
            if *max_length == 0 {
                Ok(Value::String(String::new()))
            } else {
                Ok(Value::String(
                    "example".chars().take(*max_length as usize).collect(),
                ))
            }
        }
        FieldTypeSource::Int64 => Ok(json!(1)),
        FieldTypeSource::Decimal {
            scale,
            minimum,
            maximum,
            ..
        } => {
            let zero = if *scale == 0 {
                "0".to_owned()
            } else {
                format!("0.{}", "0".repeat(usize::from(*scale)))
            };
            let value = minimum.as_ref().map_or_else(
                || {
                    maximum
                        .as_ref()
                        .filter(|value| value.starts_with('-'))
                        .cloned()
                        .unwrap_or(zero)
                },
                Clone::clone,
            );
            Ok(Value::String(value))
        }
        FieldTypeSource::Date => Ok(Value::String("2026-01-01".to_owned())),
        FieldTypeSource::Timestamp => Ok(Value::String(SAMPLE_TIME.to_owned())),
        FieldTypeSource::Uuid | FieldTypeSource::Reference { .. } => {
            Ok(Value::String(SAMPLE_RECORD_ID.to_owned()))
        }
        FieldTypeSource::VocabularyCode { values, .. } => values
            .first()
            .cloned()
            .map(Value::String)
            .ok_or(HookLifecycleError::Sample),
        FieldTypeSource::Crs84Point { bbox, .. } => {
            let (longitude, latitude) = point_in_bbox(bbox.as_ref())?;
            Ok(json!({"type": "Point", "coordinates": [longitude, latitude]}))
        }
        FieldTypeSource::Crs84Polygon {
            precision,
            bbox,
            max_positions,
        } => polygon_in_bbox(*precision, bbox.as_ref(), *max_positions),
        FieldTypeSource::Structured { schema, .. } => synthesize_schema(schema, schema, 0),
    }
}

fn polygon_in_bbox(
    precision: u8,
    bbox: Option<&Crs84BboxSource>,
    max_positions: u32,
) -> Result<Value, HookLifecycleError> {
    if precision > 9 || max_positions < 4 {
        return Err(HookLifecycleError::Sample);
    }
    let coordinates = if let Some(bbox) = bbox {
        let scale = 10_i64.pow(u32::from(precision));
        // All CRS84 coordinates scaled to nine decimal places fit exactly
        // within the integer precision of f64.
        let scaled = |bound: &str| {
            bound
                .parse::<f64>()
                .ok()
                .filter(|value| value.abs() <= 180.0)
                .map(|value| (value * scale as f64).round() as i64)
                .ok_or(HookLifecycleError::Sample)
        };
        let (west, south, east, north) = (
            scaled(&bbox.west)?,
            scaled(&bbox.south)?,
            scaled(&bbox.east)?,
            scaled(&bbox.north)?,
        );
        if west >= east || south >= north {
            return Err(HookLifecycleError::Sample);
        }
        let coordinate = |units: i64| {
            if units % scale == 0 {
                json!(units / scale)
            } else {
                json!(units as f64 / scale as f64)
            }
        };
        let start = json!([coordinate(west), coordinate(south)]);
        vec![
            start.clone(),
            json!([coordinate(west + 1), coordinate(south)]),
            json!([coordinate(west), coordinate(south + 1)]),
            start,
        ]
    } else {
        vec![json!([0, 0]), json!([1, 0]), json!([0, 1]), json!([0, 0])]
    };
    let value = json!({"type": "Polygon", "coordinates": [coordinates]});
    valid_crs84_polygon(&value, precision, bbox, max_positions)
        .then_some(value)
        .ok_or(HookLifecycleError::Sample)
}

fn point_in_bbox(bbox: Option<&Crs84BboxSource>) -> Result<(Number, Number), HookLifecycleError> {
    let coordinate = |minimum: Option<&str>, maximum: Option<&str>| {
        let minimum = minimum.and_then(|value| value.parse::<f64>().ok());
        let maximum = maximum.and_then(|value| value.parse::<f64>().ok());
        let value = match (minimum, maximum) {
            (Some(minimum), Some(maximum)) if minimum <= 0.0 && maximum >= 0.0 => 0.0,
            (Some(minimum), Some(_)) => minimum,
            _ => 0.0,
        };
        Number::from_f64(value).ok_or(HookLifecycleError::Sample)
    };
    let longitude = coordinate(
        bbox.map(|bbox| bbox.west.as_str()),
        bbox.map(|bbox| bbox.east.as_str()),
    )?;
    let latitude = coordinate(
        bbox.map(|bbox| bbox.south.as_str()),
        bbox.map(|bbox| bbox.north.as_str()),
    )?;
    Ok((longitude, latitude))
}

fn synthesize_schema(
    root: &Value,
    schema: &Value,
    depth: usize,
) -> Result<Value, HookLifecycleError> {
    if depth > MAX_SCHEMA_SYNTHESIS_DEPTH {
        return Err(HookLifecycleError::Sample);
    }
    let object = schema.as_object().ok_or(HookLifecycleError::Sample)?;
    for key in ["const", "default"] {
        if let Some(value) = object.get(key) {
            return Ok(value.clone());
        }
    }
    if let Some(value) = object
        .get("examples")
        .and_then(Value::as_array)
        .and_then(|values| values.first())
    {
        return Ok(value.clone());
    }
    if let Some(value) = object
        .get("enum")
        .and_then(Value::as_array)
        .and_then(|values| values.first())
    {
        return Ok(value.clone());
    }
    if let Some(reference) = object.get("$ref").and_then(Value::as_str) {
        let pointer = reference
            .strip_prefix('#')
            .ok_or(HookLifecycleError::Sample)?;
        let referred = root.pointer(pointer).ok_or(HookLifecycleError::Sample)?;
        return synthesize_schema(root, referred, depth + 1);
    }
    for keyword in ["oneOf", "anyOf"] {
        if let Some(first) = object
            .get(keyword)
            .and_then(Value::as_array)
            .and_then(|values| values.first())
        {
            return synthesize_schema(root, first, depth + 1);
        }
    }
    let schema_type = match object.get("type") {
        Some(Value::String(value)) => value.as_str(),
        Some(Value::Array(values)) => values
            .iter()
            .filter_map(Value::as_str)
            .find(|value| *value != "null")
            .unwrap_or("null"),
        None if object.contains_key("properties") => "object",
        None => return Ok(Value::Object(Map::new())),
        _ => return Err(HookLifecycleError::Sample),
    };
    match schema_type {
        "null" => Ok(Value::Null),
        "boolean" => Ok(Value::Bool(true)),
        "integer" => Ok(object
            .get("minimum")
            .and_then(Value::as_i64)
            .map_or_else(|| json!(1), Value::from)),
        "number" => Ok(object.get("minimum").cloned().unwrap_or_else(|| json!(1))),
        "string" => {
            let value = match object.get("format").and_then(Value::as_str) {
                Some("date") => "2026-01-01".to_owned(),
                Some("date-time") => SAMPLE_TIME.to_owned(),
                Some("uuid") => SAMPLE_RECORD_ID.to_owned(),
                _ => {
                    let length = object
                        .get("minLength")
                        .and_then(Value::as_u64)
                        .unwrap_or(1)
                        .max(1);
                    "x".repeat(usize::try_from(length).map_err(|_| HookLifecycleError::Sample)?)
                }
            };
            Ok(Value::String(value))
        }
        "array" => {
            let minimum = object.get("minItems").and_then(Value::as_u64).unwrap_or(0);
            let prefixes = object.get("prefixItems").and_then(Value::as_array);
            let item_schema = object.get("items");
            let mut result = Vec::new();
            for index in 0..minimum {
                let schema = prefixes
                    .and_then(|values| {
                        usize::try_from(index)
                            .ok()
                            .and_then(|index| values.get(index))
                    })
                    .or(item_schema)
                    .ok_or(HookLifecycleError::Sample)?;
                result.push(synthesize_schema(root, schema, depth + 1)?);
            }
            Ok(Value::Array(result))
        }
        "object" => {
            let properties = object.get("properties").and_then(Value::as_object);
            let required = object
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten();
            let mut result = Map::new();
            for field in required {
                let field = field.as_str().ok_or(HookLifecycleError::Sample)?;
                let field_schema = properties
                    .and_then(|properties| properties.get(field))
                    .ok_or(HookLifecycleError::Sample)?;
                result.insert(
                    field.to_owned(),
                    synthesize_schema(root, field_schema, depth + 1)?,
                );
            }
            Ok(Value::Object(result))
        }
        _ => Err(HookLifecycleError::Sample),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use registry_breg::hooks::HookDeliveryFailureReason;

    #[test]
    fn polygon_sample_is_closed_bounded_and_counted() {
        let field_type = FieldTypeSource::Crs84Polygon {
            precision: 6,
            bbox: Some(Crs84BboxSource {
                west: "100.000000".to_owned(),
                south: "10.000000".to_owned(),
                east: "101.000000".to_owned(),
                north: "11.000000".to_owned(),
            }),
            max_positions: 4,
        };
        let value = synthetic_field_value(&field_type).expect("polygon sample synthesizes");
        assert!(registry_breg::contract::valid_crs84_polygon(
            &value,
            6,
            match &field_type {
                FieldTypeSource::Crs84Polygon { bbox, .. } => bbox.as_ref(),
                _ => unreachable!(),
            },
            4,
        ));
        assert_eq!(value["type"], "Polygon");
        assert_eq!(value["coordinates"][0].as_array().unwrap().len(), 4);
    }

    #[test]
    fn polygon_sample_refuses_bounds_without_one_precision_step() {
        for bbox in [
            Crs84BboxSource {
                west: "100.000000".to_owned(),
                south: "10.000000".to_owned(),
                east: "100.000000".to_owned(),
                north: "11.000000".to_owned(),
            },
            Crs84BboxSource {
                west: "100.000000".to_owned(),
                south: "10.000000".to_owned(),
                east: "101.000000".to_owned(),
                north: "10.000000".to_owned(),
            },
        ] {
            let field_type = FieldTypeSource::Crs84Polygon {
                precision: 6,
                bbox: Some(bbox),
                max_positions: 4,
            };
            assert_eq!(
                synthetic_field_value(&field_type),
                Err(HookLifecycleError::Sample)
            );
        }
    }

    #[test]
    fn polygon_sample_emits_plain_numbers_at_precision_zero() {
        let field_type = FieldTypeSource::Crs84Polygon {
            precision: 0,
            bbox: Some(Crs84BboxSource {
                west: "100".to_owned(),
                south: "10".to_owned(),
                east: "101".to_owned(),
                north: "11".to_owned(),
            }),
            max_positions: 4,
        };
        let value = synthetic_field_value(&field_type).expect("integer polygon synthesizes");
        let rendered = serde_json::to_string(&value).expect("polygon serializes");
        assert!(!rendered.contains("100.0"), "{rendered}");
        assert!(registry_breg::contract::valid_crs84_polygon(
            &value,
            0,
            match &field_type {
                FieldTypeSource::Crs84Polygon { bbox, .. } => bbox.as_ref(),
                _ => unreachable!(),
            },
            4,
        ));
    }

    #[test]
    fn polygon_sample_supports_fine_scale_precision_nine_coordinates() {
        let field_type = FieldTypeSource::Crs84Polygon {
            precision: 9,
            bbox: Some(Crs84BboxSource {
                west: "0.000000001".to_owned(),
                south: "0.000000001".to_owned(),
                east: "0.000000002".to_owned(),
                north: "0.000000002".to_owned(),
            }),
            max_positions: 4,
        };
        let value = synthetic_field_value(&field_type).expect("fine-scale polygon synthesizes");
        assert!(registry_breg::contract::valid_crs84_polygon(
            &value,
            9,
            match &field_type {
                FieldTypeSource::Crs84Polygon { bbox, .. } => bbox.as_ref(),
                _ => unreachable!(),
            },
            4,
        ));
    }

    #[test]
    fn structured_sample_synthesis_is_deterministic_and_uses_required_typed_properties() {
        let schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "active": {"type": "boolean"},
                "code": {"type": "string", "minLength": 3},
                "ignored": {"type": "string"}
            },
            "required": ["active", "code"]
        });

        assert_eq!(
            synthesize_schema(&schema, &schema, 0).expect("sample synthesizes"),
            json!({"active": true, "code": "xxx"})
        );
    }

    #[test]
    fn sample_placeholders_never_claim_a_deployed_target_or_secret() {
        assert!(SAMPLE_REQUEST_TARGET.starts_with('<'));
        assert_eq!(SAMPLE_SIGNATURE, "v1,<computed-at-delivery>");
        assert!(!SAMPLE_SIGNATURE.contains("secret"));
    }

    #[test]
    fn operator_list_delegates_bounded_arguments_and_returns_only_value_free_status() {
        let called = Cell::new(false);
        let event_id = Uuid::parse_str(SAMPLE_EVENT_ID).expect("sample event UUID parses");
        let outcome = list_with(
            Path::new("/operator/runtime.yaml"),
            17,
            |runtime_config, limit| {
                called.set(true);
                assert_eq!(runtime_config, Path::new("/operator/runtime.yaml"));
                assert_eq!(limit, 17);
                Ok::<_, HookLifecycleError>(vec![HookDeliveryStatus {
                    event_id,
                    compiled_delivery_id: "record.record-created-v1.webhook".to_owned(),
                    generation: 2,
                    state: HookDeliveryStatusKind::DeadLettered,
                    attempt: 3,
                    payload_available: true,
                    payload_expires_at: "2026-01-02T00:00:00Z".to_owned(),
                    dead_letter_reason: Some(HookDeliveryFailureReason::AlwaysDeniedAddress),
                    blocked_reason: None,
                    last_failure_reason: None,
                    binding_active: true,
                    discard_eligible: true,
                    replay_eligible: true,
                    proposal_code: None,
                    proposal_summary: None,
                }])
            },
        )
        .expect("delegated list succeeds");

        assert!(called.get());
        assert_eq!(outcome.deliveries.len(), 1);
        assert_eq!(outcome.deliveries[0].state, "dead-lettered");
        assert!(outcome.deliveries[0].replay_eligible);
        assert!(outcome.deliveries[0].discard_eligible);
        assert_eq!(
            outcome.deliveries[0].dead_letter_reason,
            Some("always-denied-address")
        );
    }

    #[test]
    fn operator_list_exposes_activation_refusal_but_omits_other_summaries() {
        let mut status = HookDeliveryStatus {
            event_id: Uuid::parse_str(SAMPLE_EVENT_ID).unwrap(),
            compiled_delivery_id: "record.created".to_owned(),
            generation: 1,
            state: HookDeliveryStatusKind::DeadLettered,
            attempt: 1,
            payload_available: true,
            payload_expires_at: "2026-01-02T00:00:00Z".to_owned(),
            dead_letter_reason: None,
            blocked_reason: None,
            last_failure_reason: None,
            binding_active: true,
            discard_eligible: true,
            replay_eligible: false,
            proposal_code: Some("hook.proposal.package-unavailable".to_owned()),
            proposal_summary: Some(
                "Captured activation A, replaced by active activation B.".to_owned(),
            ),
        };
        let item = list_item(status.clone());
        assert!(!item.replay_eligible);
        assert!(item.discard_eligible);
        assert_eq!(item.proposal_summary, status.proposal_summary);
        assert_eq!(item.blocked_reason, None);
        status.state = HookDeliveryStatusKind::Pending;
        status.binding_active = false;
        status.blocked_reason = Some(HookDeliveryFailureReason::DestinationBindingRefused);
        assert_eq!(
            serde_json::to_value(list_item(status.clone())).unwrap()["blockedReason"],
            "destination-binding-refused"
        );
        status.proposal_code = Some("hook.proposal.document-refused".to_owned());
        status.proposal_summary = Some("handler-authored-value-canary".to_owned());
        let encoded = serde_json::to_string(&list_item(status)).unwrap();
        assert!(!encoded.contains("handler-authored-value-canary"));
    }

    #[test]
    fn operator_list_says_why_a_waiting_delivery_last_failed() {
        let item = list_item(HookDeliveryStatus {
            event_id: Uuid::parse_str(SAMPLE_EVENT_ID).unwrap(),
            compiled_delivery_id: "record.created".to_owned(),
            generation: 1,
            state: HookDeliveryStatusKind::Pending,
            attempt: 12,
            payload_available: true,
            payload_expires_at: "2026-01-02T00:00:00Z".to_owned(),
            dead_letter_reason: None,
            blocked_reason: None,
            last_failure_reason: Some(HookDeliveryFailureReason::HttpNonSuccess),
            binding_active: true,
            discard_eligible: true,
            replay_eligible: false,
            proposal_code: None,
            proposal_summary: None,
        });
        let encoded = serde_json::to_value(&item).unwrap();
        assert_eq!(encoded["lastFailureReason"], "http-non-success");
        assert!(encoded.get("deadLetterReason").is_none());
    }

    #[test]
    fn operator_replay_delegates_the_exact_optimistic_identity() {
        let called = Cell::new(false);
        let outcome = replay_with(
            Path::new("/operator/runtime.yaml"),
            SAMPLE_EVENT_ID,
            "record.record-created-v1.webhook",
            7,
            |runtime_config, event_id, delivery_id, expected_generation| {
                called.set(true);
                assert_eq!(runtime_config, Path::new("/operator/runtime.yaml"));
                assert_eq!(event_id.to_string(), SAMPLE_EVENT_ID);
                assert_eq!(delivery_id, "record.record-created-v1.webhook");
                assert_eq!(expected_generation, 7);
                Ok::<_, HookLifecycleError>(8)
            },
        )
        .expect("delegated replay succeeds");

        assert!(called.get());
        assert_eq!(outcome.generation, 8);
    }

    #[test]
    fn operator_discard_delegates_the_exact_optimistic_identity() {
        let called = Cell::new(false);
        let outcome = discard_with(
            Path::new("/operator/runtime.yaml"),
            SAMPLE_EVENT_ID,
            "record.record-created-v1.webhook",
            7,
            |runtime_config, event_id, delivery_id, expected_generation| {
                called.set(true);
                assert_eq!(runtime_config, Path::new("/operator/runtime.yaml"));
                assert_eq!(event_id.to_string(), SAMPLE_EVENT_ID);
                assert_eq!(delivery_id, "record.record-created-v1.webhook");
                assert_eq!(expected_generation, 7);
                Ok::<_, HookLifecycleError>(8)
            },
        )
        .expect("delegated discard succeeds");

        assert!(called.get());
        assert_eq!(outcome.generation, 8);
        assert_eq!(outcome.state, "discarded");
    }

    #[test]
    fn operator_discard_refuses_unbounded_or_stale_identity_before_io() {
        for (runtime_config, event_id, delivery_id, generation) in [
            (
                Path::new("relative-runtime.yaml"),
                SAMPLE_EVENT_ID,
                "record.record-created-v1.webhook",
                1,
            ),
            (
                Path::new("/operator/runtime.yaml"),
                "not-an-event-id",
                "record.record-created-v1.webhook",
                1,
            ),
            (Path::new("/operator/runtime.yaml"), SAMPLE_EVENT_ID, "", 1),
            (
                Path::new("/operator/runtime.yaml"),
                SAMPLE_EVENT_ID,
                "record.record-created-v1.webhook",
                0,
            ),
        ] {
            let called = Cell::new(false);
            assert_eq!(
                discard_with(
                    runtime_config,
                    event_id,
                    delivery_id,
                    generation,
                    |_, _, _, _| {
                        called.set(true);
                        Ok::<_, HookLifecycleError>(2)
                    },
                ),
                Err(HookLifecycleError::Operator)
            );
            assert!(!called.get());
        }

        let oversized = "d".repeat(257);
        let called = Cell::new(false);
        assert_eq!(
            discard_with(
                Path::new("/operator/runtime.yaml"),
                SAMPLE_EVENT_ID,
                &oversized,
                1,
                |_, _, _, _| {
                    called.set(true);
                    Ok::<_, HookLifecycleError>(2)
                },
            ),
            Err(HookLifecycleError::Operator)
        );
        assert!(!called.get());
    }
}

// SPDX-License-Identifier: Apache-2.0
//! Synchronous Python binding for the canonical Base Registry Engine client.

#![deny(unsafe_code)]

use std::{sync::Arc, time::Duration};

use breg_client_sdk::{
    event_record_view_from_json, verify_hook_delivery as verify_core_hook_delivery,
    BRegAccessReason, BRegActionAvailabilityRequest, BRegActionBinding,
    BRegActionInvocationRequest, BRegActionTargetConditions, BRegActionTargetConditionsRequest,
    BRegAsOfContinuation, BRegAsOfContinuationProjection, BRegAsOfListRequest, BRegBatchBinding,
    BRegBatchBuilder, BRegBoundingBox, BRegChangeContext, BRegComplete, BRegContinuation,
    BRegContinuationProjection, BRegCreateBinding, BRegCreateRequest, BRegCurrentContinuation,
    BRegCurrentContinuationProjection, BRegCurrentListRequest, BRegDirectWrite, BRegEtag,
    BRegEventRecordError, BRegGeoJsonContinuation, BRegGeoJsonContinuationProjection,
    BRegGeoJsonListRequest, BRegGeoJsonOptions, BRegHookDelivery as CoreHookDelivery,
    BRegHookFreshness, BRegHookVerificationError, BRegIdempotencyKey,
    BRegIngestionChunk as CoreIngestionChunk, BRegIngestionError,
    BRegIngestionPrefixDigest as CoreIngestionPrefixDigest, BRegIngestionRunListQuery,
    BRegIngestionRunRequest, BRegListRequest, BRegLookupRequest, BRegMetadata as CoreMetadata,
    BRegMetadataSelectionError, BRegMetadataSelectionErrorKind, BRegPage, BRegPatchBinding,
    BRegPatchRequest, BRegPreparedAction as CorePreparedAction,
    BRegPreparedCreate as CorePreparedCreate, BRegProtocolFailure, BRegRawDocument,
    BRegRecordFormat, BRegRecordOptions, BRegRelationshipContinuation,
    BRegRelationshipContinuationProjection, BRegRelationshipListRequest, BRegReleaseSelection,
    BRegReleaseStatus, BRegSnapshotContinuation, BRegSnapshotContinuationProjection,
    BRegSnapshotListRequest, BRegStatisticsFormat, BRegTombstoneBinding, BRegWithdrawalReason,
    BaseRegistryClient as RustClient, BaseRegistryClientError as RustClientError, TokenError,
};
use pyo3::{
    exceptions::{PyException, PyRuntimeError},
    prelude::*,
    types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple},
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

mod convert;

use convert::{
    authorization_from_python, config_from_parts, json_to_python, python_to_json,
    serialize_to_python, ConfigError, ConversionError,
};

pyo3::create_exception!(
    registry_breg_client,
    BaseRegistryClientError,
    PyException,
    "A stable, value-free Base Registry Engine client failure."
);

#[derive(Default)]
struct MappedError {
    kind: &'static str,
    message: String,
    code: Option<String>,
    problem_type: Option<String>,
    refusal_code: Option<String>,
    reason_code: Option<String>,
    guard_reason: Option<String>,
    field_path: Option<String>,
    constraint: Option<Box<breg_client_sdk::BRegConstraintViolation>>,
    rule: Option<String>,
    field_rule_constraint: Option<Box<breg_client_sdk::BRegFieldRuleConstraint>>,
    status: Option<u16>,
    trace_id: Option<String>,
    transport_kind: Option<&'static str>,
    token_kind: Option<&'static str>,
    outcome_unknown: bool,
}

impl MappedError {
    fn binding(kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            ..Self::default()
        }
    }
}

fn to_py_err(py: Python<'_>, mapped: MappedError) -> PyErr {
    let error = BaseRegistryClientError::new_err(mapped.message);
    let instance = error.value(py);
    instance
        .setattr("kind", mapped.kind)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("code", mapped.code)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("problem_type", mapped.problem_type)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("refusal_code", mapped.refusal_code)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("reason_code", mapped.reason_code)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("guard_reason", mapped.guard_reason)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("field_path", mapped.field_path)
        .expect("fresh exception accepts attributes");
    instance
        .setattr(
            "constraint",
            serialize_to_python(py, &mapped.constraint)
                .expect("bounded constraint identifiers convert to Python"),
        )
        .expect("fresh exception accepts attributes");
    instance
        .setattr("rule", mapped.rule)
        .expect("fresh exception accepts attributes");
    instance
        .setattr(
            "field_rule_constraint",
            serialize_to_python(py, &mapped.field_rule_constraint)
                .expect("bounded field-rule constraint identifiers convert to Python"),
        )
        .expect("fresh exception accepts attributes");
    instance
        .setattr("status", mapped.status)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("trace_id", mapped.trace_id)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("transport_kind", mapped.transport_kind)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("token_kind", mapped.token_kind)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("outcome_unknown", mapped.outcome_unknown)
        .expect("fresh exception accepts attributes");
    error
}

fn conversion_error(py: Python<'_>, kind: &'static str, error: ConversionError) -> PyErr {
    to_py_err(py, MappedError::binding(kind, error.message()))
}

fn config_error(py: Python<'_>, error: ConfigError) -> PyErr {
    match error {
        ConfigError::Shape(error) => conversion_error(py, "configuration", error),
        ConfigError::Token(error) => token_error(py, error),
    }
}

fn token_error(py: Python<'_>, error: TokenError) -> PyErr {
    let mut mapped = MappedError::binding("token", error.to_string());
    mapped.token_kind = Some(error.kind());
    match error {
        TokenError::Transport { kind } => mapped.transport_kind = Some(kind.kind()),
        TokenError::Refused { code } => mapped.code = Some(code.as_str().to_owned()),
        TokenError::Protocol { status } => mapped.status = Some(status),
        _ => {}
    }
    to_py_err(py, mapped)
}

fn sdk_error(py: Python<'_>, error: RustClientError) -> PyErr {
    let outcome_unknown = error.is_outcome_unknown();
    let mut mapped = MappedError::binding(error.kind(), error.to_string());
    mapped.status = error.status();
    mapped.code = error.problem_code_str().map(str::to_owned);
    mapped.problem_type = error.problem_type().map(str::to_owned);
    mapped.refusal_code = error.refusal_code().map(|value| value.as_str().to_owned());
    mapped.reason_code = error.reason_code().map(str::to_owned);
    mapped.guard_reason = error.guard_reason().map(str::to_owned);
    mapped.field_path = error.field_path().map(|value| value.as_str().to_owned());
    mapped.constraint = error.constraint().cloned().map(Box::new);
    mapped.rule = error.rule().map(str::to_owned);
    mapped.field_rule_constraint = error.field_rule_constraint().cloned().map(Box::new);
    mapped.trace_id = error.trace_id().map(|value| value.as_str().to_owned());
    match error {
        RustClientError::Token(error) => return token_error(py, error),
        RustClientError::Transport { kind } => mapped.transport_kind = Some(kind.kind()),
        RustClientError::Problem { .. } | RustClientError::UnrecognizedProblem { .. } => {}
        RustClientError::Protocol {
            status,
            failure,
            trace_id,
            ..
        } => {
            mapped.status = Some(status);
            mapped.code = Some(
                match failure {
                    BRegProtocolFailure::HeaderBounds => "header-bounds",
                    BRegProtocolFailure::TraceContext => "trace-context",
                    BRegProtocolFailure::MediaType => "media-type",
                    BRegProtocolFailure::Body => "body",
                    BRegProtocolFailure::Problem => "problem",
                    BRegProtocolFailure::EntityTag => "entity-tag",
                    BRegProtocolFailure::ProfileLink => "profile-link",
                    BRegProtocolFailure::Location => "location",
                    BRegProtocolFailure::CachePolicy => "cache-policy",
                    BRegProtocolFailure::RepresentationDigest => "representation-digest",
                    BRegProtocolFailure::Status => "status",
                    _ => "protocol",
                }
                .to_owned(),
            );
            mapped.trace_id = trace_id.map(|value| value.as_str().to_owned());
        }
        _ => {}
    }
    mapped.outcome_unknown = outcome_unknown;
    to_py_err(py, mapped)
}

fn invalid(py: Python<'_>, message: impl Into<String>) -> PyErr {
    to_py_err(py, MappedError::binding("invalid-request", message))
}

/// The retry ceiling as a Python integer. Only an `int` in the `u8` range
/// reaches the client, which refuses one above its own bound; a `bool` is not
/// a count.
fn mutation_retries(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<u8> {
    let invalid = || {
        to_py_err(
            py,
            MappedError::binding(
                "configuration",
                "maximum_mutation_retries must be a whole number from 0 to 2",
            ),
        )
    };
    if value.is_instance_of::<PyBool>() {
        return Err(invalid());
    }
    value.extract::<u8>().map_err(|_| invalid())
}

fn configuration_error(py: Python<'_>, message: &'static str) -> PyErr {
    to_py_err(py, MappedError::binding("configuration", message))
}

fn timeout_duration(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<Duration> {
    if value.is_exact_instance_of::<PyFloat>() {
        return value
            .extract::<f64>()
            .ok()
            .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
            .ok_or_else(|| {
                configuration_error(py, "client timeouts must be finite non-negative seconds")
            });
    }
    if value.is_exact_instance_of::<PyInt>() {
        return value
            .extract::<u64>()
            .map(Duration::from_secs)
            .map_err(|_| {
                configuration_error(py, "client timeouts must be finite non-negative seconds")
            });
    }
    Err(configuration_error(
        py,
        "client timeouts must be finite non-negative seconds",
    ))
}

fn parse_maximum_response_bytes(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<u64> {
    if !value.is_exact_instance_of::<PyInt>() {
        return Err(configuration_error(
            py,
            "maximum_response_bytes must be a non-negative integer",
        ));
    }
    value.extract::<u64>().map_err(|_| {
        configuration_error(py, "maximum_response_bytes must be a non-negative integer")
    })
}

fn record_format(py: Python<'_>, value: &str) -> PyResult<BRegRecordFormat> {
    match value {
        "json" => Ok(BRegRecordFormat::Json),
        "json-ld" => Ok(BRegRecordFormat::JsonLd),
        _ => Err(invalid(py, "format must be json or json-ld")),
    }
}

fn statistics_format(py: Python<'_>, value: &str) -> PyResult<BRegStatisticsFormat> {
    match value {
        "json" => Ok(BRegStatisticsFormat::Json),
        "csv" => Ok(BRegStatisticsFormat::Csv),
        _ => Err(invalid(py, "statistics format must be json or csv")),
    }
}

fn release_selection(py: Python<'_>, value: &str) -> PyResult<BRegReleaseSelection> {
    match value {
        "any" => Ok(BRegReleaseSelection::Any),
        "final" => Ok(BRegReleaseSelection::Final),
        _ => Err(invalid(
            py,
            "statistics release selection must be any or final",
        )),
    }
}

fn release_status(py: Python<'_>, value: &str) -> PyResult<BRegReleaseStatus> {
    match value {
        "provisional" => Ok(BRegReleaseStatus::Provisional),
        "final" => Ok(BRegReleaseStatus::Final),
        _ => Err(invalid(
            py,
            "statistics release status must be provisional or final",
        )),
    }
}

fn withdrawal_reason(py: Python<'_>, value: &str) -> PyResult<BRegWithdrawalReason> {
    match value {
        "computation-error" => Ok(BRegWithdrawalReason::ComputationError),
        "source-data-error" => Ok(BRegWithdrawalReason::SourceDataError),
        "disclosure-risk" => Ok(BRegWithdrawalReason::DisclosureRisk),
        _ => Err(invalid(py, "statistics withdrawal reason is invalid")),
    }
}

fn record_options(
    py: Python<'_>,
    select: Option<Vec<String>>,
    access_profile: Option<String>,
    format: &str,
) -> PyResult<BRegRecordOptions> {
    let mut options = BRegRecordOptions::default().format(record_format(py, format)?);
    if let Some(select) = select {
        options = options
            .select(select)
            .map_err(|error| invalid(py, error.to_string()))?;
    }
    if let Some(access_profile) = access_profile {
        options = options
            .access_profile(access_profile)
            .map_err(|error| invalid(py, error.to_string()))?;
    }
    Ok(options)
}

#[allow(clippy::too_many_arguments)]
fn list_request(
    py: Python<'_>,
    limit: Option<u32>,
    select: Option<Vec<String>>,
    access_profile: Option<String>,
    format: &str,
    filter: Option<String>,
    orderby: Option<String>,
    count: Option<bool>,
    bbox: Option<(String, String, String, String)>,
    include_actions: bool,
    actions: Option<Vec<String>>,
) -> PyResult<BRegListRequest> {
    let mut request = BRegListRequest::default().options(
        record_options(py, select, access_profile, format)?.include_actions(include_actions),
    );
    if let Some(value) = actions {
        request = request
            .actions(value)
            .map_err(|error| invalid(py, error.to_string()))?;
    }
    if let Some(value) = limit {
        request = request
            .limit(value)
            .map_err(|error| invalid(py, error.to_string()))?;
    }
    if let Some(value) = filter {
        request = request
            .filter(value)
            .map_err(|error| invalid(py, error.to_string()))?;
    }
    if let Some(value) = orderby {
        request = request
            .orderby(value)
            .map_err(|error| invalid(py, error.to_string()))?;
    }
    if let Some(value) = count {
        request = request.count(value);
    }
    if let Some((west, south, east, north)) = bbox {
        request = request.bbox(
            BRegBoundingBox::new(west, south, east, north)
                .map_err(|error| invalid(py, error.to_string()))?,
        );
    }
    Ok(request)
}

struct ScalarListArguments {
    limit: Option<u32>,
    select: Option<Vec<String>>,
    access_profile: Option<String>,
    format: String,
    filter: Option<String>,
    orderby: Option<String>,
    count: Option<bool>,
}

macro_rules! configure_scalar_list {
    ($py:expr, $request:expr, $arguments:expr) => {{
        let arguments = $arguments;
        let mut request = $request.options(record_options(
            $py,
            arguments.select,
            arguments.access_profile,
            &arguments.format,
        )?);
        if let Some(value) = arguments.limit {
            request = request
                .limit(value)
                .map_err(|error| invalid($py, error.to_string()))?;
        }
        if let Some(value) = arguments.filter {
            request = request
                .filter(value)
                .map_err(|error| invalid($py, error.to_string()))?;
        }
        if let Some(value) = arguments.orderby {
            request = request
                .orderby(value)
                .map_err(|error| invalid($py, error.to_string()))?;
        }
        if let Some(value) = arguments.count {
            request = request.count(value);
        }
        request
    }};
}

fn geojson_list_request(
    py: Python<'_>,
    arguments: ScalarListArguments,
    bbox: Option<(String, String, String, String)>,
) -> PyResult<BRegGeoJsonListRequest> {
    let mut options = BRegGeoJsonOptions::default();
    if let Some(select) = arguments.select.clone() {
        options = options
            .select(select)
            .map_err(|error| invalid(py, error.to_string()))?;
    }
    if let Some(access_profile) = arguments.access_profile.clone() {
        options = options
            .access_profile(access_profile)
            .map_err(|error| invalid(py, error.to_string()))?;
    }
    let mut request = BRegGeoJsonListRequest::default().options(options);
    if let Some(value) = arguments.limit {
        request = request
            .limit(value)
            .map_err(|error| invalid(py, error.to_string()))?;
    }
    if let Some(value) = arguments.filter {
        request = request
            .filter(value)
            .map_err(|error| invalid(py, error.to_string()))?;
    }
    if let Some(value) = arguments.orderby {
        request = request
            .orderby(value)
            .map_err(|error| invalid(py, error.to_string()))?;
    }
    if let Some(value) = arguments.count {
        request = request.count(value);
    }
    if let Some((west, south, east, north)) = bbox {
        request = request.bbox(
            BRegBoundingBox::new(west, south, east, north)
                .map_err(|error| invalid(py, error.to_string()))?,
        );
    }
    Ok(request)
}

fn projected_page_value<'py, T: Serialize, C: Serialize>(
    py: Python<'py>,
    value: &T,
    continuation: Option<&C>,
    metadata: &breg_client_sdk::BRegResponseMetadata,
) -> PyResult<Bound<'py, PyAny>> {
    let result = PyDict::new(py);
    result.set_item("kind", "complete")?;
    result.set_item("value", serialize_to_python(py, value)?)?;
    result.set_item("trace_id", metadata.trace_id().as_str())?;
    result.set_item("etag", metadata.etag().map(BRegEtag::as_str))?;
    result.set_item(
        "continuation",
        match continuation {
            Some(value) => serialize_to_python(py, value)?,
            None => py.None().into_bound(py),
        },
    )?;
    Ok(result.into_any())
}

fn projection_from_python<T: DeserializeOwned>(
    py: Python<'_>,
    value: &Bound<'_, PyAny>,
    what: &str,
) -> PyResult<T> {
    let value =
        python_to_json(value).map_err(|error| conversion_error(py, "invalid-request", error))?;
    serde_json::from_value(value).map_err(|_| invalid(py, format!("{what} is invalid")))
}

fn review_message_document(
    py: Python<'_>,
    context: &Bound<'_, PyAny>,
) -> PyResult<breg_client_sdk::BRegProposalReviewDocument> {
    let bad = || invalid(py, "Expected a Proposal review document");
    let value = python_to_json(context).map_err(|_| bad())?;
    serde_json::from_value(value).map_err(|_| bad())
}

fn review_message_result<'py>(
    py: Python<'py>,
    result: breg_client_sdk::BRegComplete<breg_client_sdk::BRegProposalMessageOutcome>,
) -> PyResult<Bound<'py, PyAny>> {
    // The answer follows the reviewer's profile: the review context, the
    // Proposal document when it also holds Get, or the thread alone while
    // no review context is readable.
    match result.value {
        breg_client_sdk::BRegProposalMessageOutcome::Review(document) => {
            complete_value(py, &*document, &result.metadata)
        }
        breg_client_sdk::BRegProposalMessageOutcome::Proposal(proposal) => {
            complete_value(py, &*proposal, &result.metadata)
        }
        breg_client_sdk::BRegProposalMessageOutcome::Thread(thread) => {
            complete_value(py, &*thread, &result.metadata)
        }
        breg_client_sdk::BRegProposalMessageOutcome::NoContent => {
            complete_value(py, &Value::Null, &result.metadata)
        }
    }
}

fn proposal_message_result(
    py: Python<'_>,
    outcome: breg_client_sdk::BRegProposalMessageOutcome,
    etag: Option<&BRegEtag>,
) -> PyResult<Proposal> {
    let breg_client_sdk::BRegProposalMessageOutcome::Proposal(inner) = outcome else {
        return Err(to_py_err(
            py,
            MappedError {
                outcome_unknown: true,
                ..MappedError::binding("protocol", "Expected a Proposal message response")
            },
        ));
    };
    Ok(Proposal {
        response_etag: etag.map(|etag| etag.as_str().to_owned()),
        inner: *inner,
    })
}

fn complete_value<'py, T: Serialize>(
    py: Python<'py>,
    value: &T,
    metadata: &breg_client_sdk::BRegResponseMetadata,
) -> PyResult<Bound<'py, PyAny>> {
    let result = PyDict::new(py);
    result.set_item("kind", "complete")?;
    result.set_item("value", serialize_to_python(py, value)?)?;
    result.set_item("trace_id", metadata.trace_id().as_str())?;
    result.set_item("etag", metadata.etag().map(BRegEtag::as_str))?;
    result.set_item("location", metadata.location())?;
    Ok(result.into_any())
}

fn raw_value<'py>(
    py: Python<'py>,
    value: &BRegRawDocument,
    metadata: &breg_client_sdk::BRegResponseMetadata,
) -> PyResult<Bound<'py, PyAny>> {
    let result = PyDict::new(py);
    result.set_item("kind", "complete")?;
    result.set_item("body", PyBytes::new(py, value.as_bytes()))?;
    result.set_item("media_type", value.media_type())?;
    result.set_item(
        "repr_digest",
        value.representation_digest().map(|digest| digest.as_str()),
    )?;
    result.set_item("trace_id", metadata.trace_id().as_str())?;
    result.set_item("etag", metadata.etag().map(BRegEtag::as_str))?;
    Ok(result.into_any())
}

fn page_value<'py, T: Serialize>(
    py: Python<'py>,
    value: BRegComplete<BRegPage<T>>,
) -> PyResult<Bound<'py, PyAny>> {
    let result = PyDict::new(py);
    result.set_item("kind", "complete")?;
    result.set_item("value", serialize_to_python(py, &value.value.value)?)?;
    result.set_item("trace_id", value.metadata.trace_id().as_str())?;
    result.set_item("etag", value.metadata.etag().map(BRegEtag::as_str))?;
    result.set_item(
        "continuation",
        match value.value.continuation {
            Some(value) => serialize_to_python(py, &value.projection())?,
            None => py.None().into_bound(py),
        },
    )?;
    Ok(result.into_any())
}

fn patch_request(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<BRegPatchRequest> {
    let value =
        python_to_json(value).map_err(|error| conversion_error(py, "invalid-request", error))?;
    patch_request_from_value(py, value)
}

fn patch_request_from_value(py: Python<'_>, value: Value) -> PyResult<BRegPatchRequest> {
    let operations = value
        .as_array()
        .ok_or_else(|| invalid(py, "patch must be a sequence"))?;
    let mut builder = BRegPatchRequest::builder();
    for operation in operations {
        let object = operation
            .as_object()
            .ok_or_else(|| invalid(py, "every patch operation must be a mapping"))?;
        let op = object
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid(py, "patch op must be a string"))?;
        let field = object
            .get("field")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid(py, "patch field must be a string"))?;
        let allowed = if op == "remove" {
            &["op", "field"][..]
        } else {
            &["op", "field", "value"][..]
        };
        if object.keys().any(|key| !allowed.contains(&key.as_str())) {
            return Err(invalid(py, "patch operation contains an unsupported field"));
        }
        let result = match op {
            "add" => builder.add(
                field,
                object
                    .get("value")
                    .cloned()
                    .ok_or_else(|| invalid(py, "add requires value"))?,
            ),
            "replace" => builder.replace(
                field,
                object
                    .get("value")
                    .cloned()
                    .ok_or_else(|| invalid(py, "replace requires value"))?,
            ),
            "remove" => builder.remove(field),
            "test" => builder.test(
                field,
                object
                    .get("value")
                    .cloned()
                    .ok_or_else(|| invalid(py, "test requires value"))?,
            ),
            _ => return Err(invalid(py, "patch op is unsupported")),
        };
        builder = result.map_err(|error| invalid(py, error.to_string()))?;
    }
    builder
        .build()
        .map_err(|error| invalid(py, error.to_string()))
}

fn json_object(
    py: Python<'_>,
    value: &Bound<'_, PyAny>,
    what: &str,
) -> PyResult<serde_json::Map<String, Value>> {
    let value =
        python_to_json(value).map_err(|error| conversion_error(py, "invalid-request", error))?;
    let Value::Object(value) = value else {
        return Err(invalid(py, format!("{what} must be a mapping")));
    };
    Ok(value)
}

fn change_context_from_value(py: Python<'_>, value: Value) -> PyResult<BRegChangeContext> {
    let Value::Object(mut value) = value else {
        return Err(invalid(py, "change_context must be a mapping"));
    };
    if value.keys().any(|key| {
        !matches!(
            key.as_str(),
            "kind" | "reason_code" | "reason_text" | "source_references"
        )
    }) {
        return Err(invalid(py, "change_context contains an unsupported field"));
    }
    let kind = value
        .remove("kind")
        .and_then(|value| value.as_str().map(str::to_owned))
        .ok_or_else(|| invalid(py, "change_context kind must be a string"))?;
    let reason_code = value.remove("reason_code");
    let mut context = match (kind.as_str(), reason_code) {
        ("change", None) => BRegChangeContext::change(),
        ("correction", Some(Value::String(reason))) => {
            BRegChangeContext::correction(reason).map_err(|error| invalid(py, error.to_string()))?
        }
        ("change", Some(_)) => {
            return Err(invalid(py, "an ordinary change must not have reason_code"));
        }
        ("correction", _) => {
            return Err(invalid(py, "a correction requires reason_code"));
        }
        _ => return Err(invalid(py, "change_context kind is unsupported")),
    };
    if let Some(reason_text) = value.remove("reason_text") {
        let Value::String(reason_text) = reason_text else {
            return Err(invalid(py, "change_context reason_text must be a string"));
        };
        context = context
            .reason_text(reason_text)
            .map_err(|error| invalid(py, error.to_string()))?;
    }
    if let Some(source_references) = value.remove("source_references") {
        let Value::Array(source_references) = source_references else {
            return Err(invalid(
                py,
                "change_context source_references must be a sequence",
            ));
        };
        for source_reference in source_references {
            let Value::String(source_reference) = source_reference else {
                return Err(invalid(
                    py,
                    "every change_context source reference must be a string",
                ));
            };
            context = context
                .source_reference(source_reference)
                .map_err(|error| invalid(py, error.to_string()))?;
        }
    }
    Ok(context)
}

fn batch_request(
    py: Python<'_>,
    binding: &BRegBatchBinding,
    items: &Bound<'_, PyAny>,
    change_context: Option<&Bound<'_, PyAny>>,
) -> PyResult<breg_client_sdk::BRegBatchRequest> {
    let items =
        python_to_json(items).map_err(|error| conversion_error(py, "invalid-request", error))?;
    let Value::Array(items) = items else {
        return Err(invalid(py, "items must be a sequence"));
    };
    let mut builder = BRegBatchBuilder::new(binding);
    for item in items {
        let Value::Object(mut item) = item else {
            return Err(invalid(py, "every batch item must be a mapping"));
        };
        let operation = item
            .remove("operation")
            .and_then(|value| value.as_str().map(str::to_owned))
            .ok_or_else(|| invalid(py, "every batch item operation must be a string"))?;
        match operation.as_str() {
            "create" => {
                if item.keys().any(|key| key != "data") {
                    return Err(invalid(
                        py,
                        "create batch item contains an unsupported field",
                    ));
                }
                let data = item
                    .remove("data")
                    .and_then(|value| value.as_object().cloned())
                    .ok_or_else(|| invalid(py, "create batch item data must be a mapping"))?;
                let request =
                    BRegCreateRequest::new(data).map_err(|error| invalid(py, error.to_string()))?;
                builder = builder
                    .create(&request)
                    .map_err(|error| invalid(py, error.to_string()))?;
            }
            "patch" => {
                if item
                    .keys()
                    .any(|key| !matches!(key.as_str(), "record_id" | "if_match" | "patch"))
                {
                    return Err(invalid(
                        py,
                        "patch batch item contains an unsupported field",
                    ));
                }
                let record_id = item
                    .remove("record_id")
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .and_then(|value| uuid::Uuid::parse_str(&value).ok())
                    .ok_or_else(|| invalid(py, "batch record_id must be a UUID"))?;
                let etag = item
                    .remove("if_match")
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .ok_or_else(|| invalid(py, "batch if_match must be a string"))?;
                let etag = BRegEtag::parse(&etag).map_err(|_| {
                    invalid(
                        py,
                        "batch if_match must be a strong Base Registry Engine entity tag",
                    )
                })?;
                let patch = item
                    .remove("patch")
                    .ok_or_else(|| invalid(py, "patch batch item requires patch"))?;
                let request = patch_request_from_value(py, patch)?;
                builder = builder
                    .patch(record_id, &etag, &request)
                    .map_err(|error| invalid(py, error.to_string()))?;
            }
            _ => return Err(invalid(py, "batch item operation is unsupported")),
        }
    }
    if let Some(change_context) = change_context {
        let change_context = python_to_json(change_context)
            .map_err(|error| conversion_error(py, "invalid-request", error))?;
        builder = builder.change_context(change_context_from_value(py, change_context)?);
    }
    builder
        .build()
        .map_err(|error| invalid(py, error.to_string()))
}

fn parse_access_reason(
    py: Python<'_>,
    value: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<BRegAccessReason>> {
    value
        .map(|value| {
            let invalid_text = || invalid(py, "the access reason must be a valid Unicode string");
            let text = value.cast::<PyString>().map_err(|_| invalid_text())?;
            let reason = text.to_str().map_err(|_| invalid_text())?;
            BRegAccessReason::new(reason).map_err(|error| sdk_error(py, error))
        })
        .transpose()
}

fn ingestion_error(py: Python<'_>, error: BRegIngestionError) -> PyErr {
    invalid(py, error.to_string())
}

fn ingestion_run_field(
    py: Python<'_>,
    value: &mut serde_json::Map<String, Value>,
    field: &str,
) -> PyResult<String> {
    value
        .remove(field)
        .and_then(|value| value.as_str().map(str::to_owned))
        .ok_or_else(|| invalid(py, format!("run request requires {field}")))
}

fn ingestion_run_count(
    py: Python<'_>,
    value: &mut serde_json::Map<String, Value>,
    field: &str,
    message: &'static str,
) -> PyResult<u64> {
    value
        .remove(field)
        .and_then(|value| value.as_u64())
        .ok_or_else(|| invalid(py, message))
}

fn ingestion_run_request(
    py: Python<'_>,
    value: &Bound<'_, PyAny>,
) -> PyResult<BRegIngestionRunRequest> {
    let value =
        python_to_json(value).map_err(|error| conversion_error(py, "invalid-request", error))?;
    let Value::Object(mut value) = value else {
        return Err(invalid(py, "run request must be a mapping"));
    };
    if value.keys().any(|key| {
        !matches!(
            key.as_str(),
            "operation"
                | "profile_id"
                | "package_revision"
                | "schema_fingerprint"
                | "input_digest"
                | "input_length"
                | "item_count"
                | "chunk_count"
                | "chunk_algorithm_version"
        )
    }) {
        return Err(invalid(py, "run request contains an unsupported field"));
    }
    let operation = ingestion_run_field(py, &mut value, "operation")?;
    let operation = match operation.as_str() {
        "create" => breg_client_sdk::BRegBatchOperation::Create,
        "patch" => breg_client_sdk::BRegBatchOperation::Patch,
        _ => return Err(invalid(py, "run request operation must be create or patch")),
    };
    let builder = BRegIngestionRunRequest::builder().operation(operation);
    let builder = builder
        .profile(ingestion_run_field(py, &mut value, "profile_id")?)
        .map_err(|error| ingestion_error(py, error))?;
    let builder = builder
        .package_revision(ingestion_run_field(py, &mut value, "package_revision")?)
        .map_err(|error| ingestion_error(py, error))?;
    let builder = builder
        .schema_fingerprint(ingestion_run_field(py, &mut value, "schema_fingerprint")?)
        .map_err(|error| ingestion_error(py, error))?;
    let builder = builder
        .input_digest(ingestion_run_field(py, &mut value, "input_digest")?)
        .map_err(|error| ingestion_error(py, error))?;
    let builder = builder.input_length(ingestion_run_count(
        py,
        &mut value,
        "input_length",
        "run request input_length must be a non-negative integer",
    )?);
    let builder = builder
        .item_count(ingestion_run_count(
            py,
            &mut value,
            "item_count",
            "run request item_count must be a positive integer",
        )?)
        .map_err(|error| ingestion_error(py, error))?;
    let builder = builder
        .chunk_count(ingestion_run_count(
            py,
            &mut value,
            "chunk_count",
            "run request chunk_count must be a positive integer",
        )?)
        .map_err(|error| ingestion_error(py, error))?;
    let builder = builder
        .chunk_algorithm_version(ingestion_run_field(
            py,
            &mut value,
            "chunk_algorithm_version",
        )?)
        .map_err(|error| ingestion_error(py, error))?;
    builder.build().map_err(|error| ingestion_error(py, error))
}

fn ingestion_run_list_query(
    py: Python<'_>,
    limit: Option<u32>,
    cursor: Option<String>,
    status: Option<String>,
    input_digest: Option<String>,
    access_profile: Option<String>,
) -> PyResult<BRegIngestionRunListQuery> {
    let mut query = BRegIngestionRunListQuery::default();
    if let Some(access_profile) = access_profile {
        query = query
            .access_profile(access_profile)
            .map_err(|error| ingestion_error(py, error))?;
    }
    if let Some(limit) = limit {
        query = query
            .limit(limit)
            .map_err(|error| ingestion_error(py, error))?;
    }
    if let Some(cursor) = cursor {
        query = query
            .cursor(cursor)
            .map_err(|error| ingestion_error(py, error))?;
    }
    if let Some(status) = status {
        let status = match status.as_str() {
            "open" => breg_client_sdk::BRegIngestionRunStatus::Open,
            "complete" => breg_client_sdk::BRegIngestionRunStatus::Complete,
            "cancelled" => breg_client_sdk::BRegIngestionRunStatus::Cancelled,
            "blocked" => breg_client_sdk::BRegIngestionRunStatus::Blocked,
            _ => return Err(invalid(py, "run list query status is unsupported")),
        };
        query = query.status(status);
    }
    if let Some(input_digest) = input_digest {
        query = query
            .input_digest(input_digest)
            .map_err(|error| ingestion_error(py, error))?;
    }
    Ok(query)
}

fn ingestion_run_identifier(py: Python<'_>, run_id: &str) -> PyResult<uuid::Uuid> {
    uuid::Uuid::parse_str(run_id).map_err(|_| invalid(py, "run_id must be a UUID"))
}

/// One bounded, digest-bound chunk of an ingestion run. The chunk digest is
/// derived in Rust from the exact canonical batch body the items hash to.
#[pyclass(name = "BRegIngestionChunk", module = "registry_breg_client", frozen)]
struct IngestionChunk {
    inner: Arc<CoreIngestionChunk>,
}

#[pymethods]
impl IngestionChunk {
    #[getter]
    fn chunk_index(&self) -> u64 {
        self.inner.chunk_index()
    }
    #[getter]
    fn item_count(&self) -> usize {
        self.inner.item_count()
    }
    /// The derived lowercase SHA-256 of the chunk's canonical batch body.
    #[getter]
    fn digest(&self) -> String {
        self.inner.digest().to_owned()
    }
    #[getter]
    fn prefix_digest(&self) -> String {
        self.inner.prefix_digest().to_owned()
    }

    fn __repr__(&self) -> &'static str {
        "BRegIngestionChunk(<redacted>)"
    }
}

/// Encode one ingestion chunk submission: derive its digest in Rust and bind
/// the announced prefix digest into the exact wire body. `items` are the same
/// batch items the entity's atomic batch route executes; `prefix_digest` is the
/// lowercase SHA-256 of the complete raw source input through the end of this
/// chunk, which `BRegIngestionPrefixDigest` accumulates.
#[pyfunction]
fn encode_ingestion_chunk(
    py: Python<'_>,
    chunk_index: u64,
    items: &Bound<'_, PyAny>,
    prefix_digest: String,
) -> PyResult<IngestionChunk> {
    let items =
        python_to_json(items).map_err(|error| conversion_error(py, "invalid-request", error))?;
    let Value::Array(items) = items else {
        return Err(invalid(py, "items must be a sequence"));
    };
    CoreIngestionChunk::new(chunk_index, items, prefix_digest)
        .map(|inner| IngestionChunk {
            inner: Arc::new(inner),
        })
        .map_err(|error| ingestion_error(py, error))
}

fn hook_bytes<'py>(
    py: Python<'py>,
    value: &Bound<'py, PyAny>,
    field: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    value
        .cast::<PyBytes>()
        .cloned()
        .map_err(|_| invalid(py, format!("hook {field} must be bytes")))
}

fn hook_headers(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<Vec<(String, String)>> {
    let refused = || {
        invalid(
            py,
            "hook headers must be an ordered sequence of string pairs",
        )
    };
    if !value.is_instance_of::<PyList>() && !value.is_instance_of::<PyTuple>() {
        return Err(refused());
    }
    let mut result = Vec::new();
    for pair in value.try_iter().map_err(|_| refused())? {
        let pair = pair.map_err(|_| refused())?;
        let pair = pair.cast::<PyTuple>().map_err(|_| refused())?;
        if pair.len() != 2 {
            return Err(refused());
        }
        let name = pair.get_item(0).map_err(|_| refused())?;
        let value = pair.get_item(1).map_err(|_| refused())?;
        let name = name
            .cast::<PyString>()
            .ok()
            .and_then(|text| text.to_str().ok().map(str::to_owned))
            .ok_or_else(refused)?;
        let value = value
            .cast::<PyString>()
            .ok()
            .and_then(|text| text.to_str().ok().map(str::to_owned))
            .ok_or_else(refused)?;
        result.push((name, value));
    }
    Ok(result)
}

fn hook_verification_error(py: Python<'_>, error: BRegHookVerificationError) -> PyErr {
    let mut mapped = MappedError::binding("hook-verification", error.to_string());
    mapped.code = Some(error.code().to_owned());
    to_py_err(py, mapped)
}

fn event_record_error(py: Python<'_>, error: BRegEventRecordError) -> PyErr {
    let mut mapped = MappedError::binding("event-record", error.to_string());
    mapped.code = Some(error.code().to_owned());
    to_py_err(py, mapped)
}

/// Project one record revision into the event record view.
///
/// `arguments` is a mapping with `registryRevision`, `recordType`,
/// `descriptor`, `record` and the optional `creationRevision`,
/// `actionReceipts` and `proposalApplications`. The result is the view
/// document. Refusal raises `BaseRegistryClientError` with kind `event-record`
/// and a value-free `code`.
#[pyfunction]
fn event_record_view<'py>(
    py: Python<'py>,
    arguments: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let arguments = python_to_json(arguments)
        .map_err(|error| conversion_error(py, "invalid-request", error))?;
    let bytes = serde_json::to_vec(&arguments).map_err(|_| {
        to_py_err(
            py,
            MappedError::binding("invalid-request", "arguments are not representable"),
        )
    })?;
    let view =
        event_record_view_from_json(&bytes).map_err(|error| event_record_error(py, error))?;
    json_to_python(py, view.as_value())
}

const HOOK_MAXIMUM_SKEW_SECONDS: u32 = 3600;

/// The freshness window of one hook delivery. A `bool` is not a count.
fn hook_freshness(
    py: Python<'_>,
    max_skew_seconds: Option<&Bound<'_, PyAny>>,
    caller_enforced_freshness: Option<&Bound<'_, PyAny>>,
) -> PyResult<BRegHookFreshness> {
    let invalid = || {
        to_py_err(
            py,
            MappedError::binding(
                "invalid-request",
                "hook freshness options are invalid: max_skew_seconds is a whole number from 1 to 3600, caller_enforced_freshness is a bool, and the two cannot be combined",
            ),
        )
    };
    let caller_enforced_freshness = match caller_enforced_freshness {
        None => false,
        Some(value) if value.is_none() => false,
        Some(value) => match value.cast::<PyBool>() {
            Ok(flag) => flag.is_true(),
            Err(_) => return Err(invalid()),
        },
    };
    let Some(value) = max_skew_seconds.filter(|value| !value.is_none()) else {
        return Ok(if caller_enforced_freshness {
            BRegHookFreshness::CallerEnforced
        } else {
            BRegHookFreshness::DefaultWindow
        });
    };
    if caller_enforced_freshness || value.is_instance_of::<PyBool>() {
        return Err(invalid());
    }
    let seconds = value.extract::<u32>().map_err(|_| invalid())?;
    if !(1..=HOOK_MAXIMUM_SKEW_SECONDS).contains(&seconds) {
        return Err(invalid());
    }
    Ok(BRegHookFreshness::Within {
        skew: Duration::from_secs(u64::from(seconds)),
    })
}

/// Verify one exact Base Registry Engine Standard Webhooks delivery with the
/// shared Rust verifier and return its authenticated attributes and body.
///
/// Pass `headers` as ordered name/value pairs, `body` as exact request bytes,
/// and `key` as the destination's HMAC key. Use `previous_key` during rotation.
/// The signed timestamp must fall within 300 seconds of the receiver clock. Pass
/// `max_skew_seconds` (a whole number from 1 to 3600) for another window, or
/// `caller_enforced_freshness=True` to enforce the window yourself. Choose one
/// freshness option. A timestamp outside the window raises code `stale-delivery`.
/// Deduplicate by `source` and `id` before acting on `body`. Refusal raises
/// `BaseRegistryClientError` with kind `hook-verification` and a value-free
/// `code`; input of the wrong shape raises kind `invalid-request`.
#[pyfunction]
#[pyo3(signature = (*, headers, body, key, previous_key=None, max_skew_seconds=None, caller_enforced_freshness=None))]
#[allow(clippy::too_many_arguments)]
fn verify_hook_delivery<'py>(
    py: Python<'py>,
    headers: &Bound<'py, PyAny>,
    body: &Bound<'py, PyAny>,
    key: &Bound<'py, PyAny>,
    previous_key: Option<&Bound<'py, PyAny>>,
    max_skew_seconds: Option<&Bound<'py, PyAny>>,
    caller_enforced_freshness: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyDict>> {
    let freshness = hook_freshness(py, max_skew_seconds, caller_enforced_freshness)?;
    let headers = hook_headers(py, headers)?;
    let body = hook_bytes(py, body, "body")?;
    let key = hook_bytes(py, key, "key")?;
    let previous_key = previous_key
        .map(|value| hook_bytes(py, value, "previous_key"))
        .transpose()?;
    let verified = verify_core_hook_delivery(CoreHookDelivery {
        headers: &headers,
        body: body.as_bytes(),
        key: key.as_bytes(),
        previous_key: previous_key.as_ref().map(|value| value.as_bytes()),
        freshness,
    })
    .map_err(|error| hook_verification_error(py, error))?;
    let result = PyDict::new(py);
    result.set_item("id", verified.id)?;
    result.set_item("timestamp", verified.timestamp)?;
    result.set_item("source", verified.source)?;
    result.set_item("type", verified.event_type)?;
    result.set_item("time", verified.time)?;
    result.set_item("dataschema", verified.data_schema)?;
    result.set_item("body", PyBytes::new(py, &verified.body))?;
    Ok(result)
}

/// Accumulate the raw source bytes of one ingestion input and derive the
/// prefix digest the run binds: the lowercase SHA-256 of everything absorbed
/// through the end of the current chunk. The digest of an empty accumulation
/// is `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
/// The digest is never a chain over chunk digests: the server stores it as an
/// opaque value and cannot re-derive the raw bytes.
#[pyclass(name = "BRegIngestionPrefixDigest", module = "registry_breg_client")]
struct IngestionPrefixDigest {
    inner: CoreIngestionPrefixDigest,
}

#[pymethods]
impl IngestionPrefixDigest {
    #[new]
    fn new() -> Self {
        Self {
            inner: CoreIngestionPrefixDigest::new(),
        }
    }

    /// Absorb the next raw source bytes, typically one chunk's source extent.
    fn update(&mut self, data: Vec<u8>) {
        self.inner.update(&data);
    }

    /// The lowercase SHA-256 of every raw source byte absorbed so far.
    fn digest(&self) -> String {
        self.inner.digest()
    }

    fn __repr__(&self) -> &'static str {
        "BRegIngestionPrefixDigest(<redacted>)"
    }
}

fn metadata_field_value(value: &breg_client_sdk::BRegMetadataField) -> Value {
    let reference = value.reference().map(|reference| {
        json!({
            "manual_entry": reference.manual_entry(),
            "name":reference.name(),"cardinality":reference.cardinality(),"inverse_name":reference.inverse_name(),
            "target_record_type": reference.target_record_type(),
            "operations": reference.operations().iter().map(|operation| json!({
                "operation_id": operation.operation_identifier(),
                "access_profile": operation.access_profile(),
                "label_fields": operation.label_fields(),
            })).collect::<Vec<_>>(),
        })
    });
    json!({
        "id": value.identifier(),
        "api_name": value.api_name(),
        "label": value.label(),
        "schema": value.schema(),
        "required": value.required(),
        "nullable": value.nullable(),
        "read_only": value.read_only(),
        "removable": value.removable(),
        "reference_target_record_type": value.reference_target_record_type(),
        "reference": reference,
        "code_labels": value.code_labels(),
        "storage_validation": value.storage_validation().map(|validation| json!({
            "kind": validation.kind(),
            "pattern": validation.pattern(),
        })),
    })
}

fn lookup_selector_value(value: &breg_client_sdk::BRegLookupSelectorDescriptor) -> Value {
    json!({
        "id": value.identifier(),
        "label": value.label(),
        "value_origin": value.value_origin(),
        "fields": value.fields().iter().map(|field| json!({
            "id": field.identifier(),
            "api_name": field.api_name(),
            "label": field.label(),
            "schema": field.schema(),
            "required": field.required(),
        })).collect::<Vec<_>>(),
        "request_fields": value.request_fields(),
    })
}

fn metadata_operation_value(value: &breg_client_sdk::BRegMetadataOperation) -> Value {
    let request = value.request();
    json!({
        "id": value.identifier(),
        "method": value.method(),
        "path": value.path(),
        "kind": value.kind().as_str(),
        "source_record_type": value.source_record_type(),
        "response_record_type": value.response_record_type(),
        "access_profile": value.access_profile(),
        "record_type_label": value.record_type_label(),
        "title_fields": value.title_fields(),
        "required_capabilities": value.required_capabilities(),
        "readable_fields": value.readable_fields(),
        "create_writable_fields": value.create_writable_fields(),
        "patch_writable_fields": value.patch_writable_fields(),
        "query": value.query(),
        "selectors": value.selectors().iter().map(lookup_selector_value).collect::<Vec<_>>(),
        "read_path": value.read_path().map(|path| json!({
            "id": path.identifier(),
            "label": path.label(),
        })),
        "fields": value.fields().iter().map(metadata_field_value).collect::<Vec<_>>(),
        "request": {
            "field_names": request.field_names(),
            "query_parameters": request.query_parameters(),
            "body": request.body(),
            "content_type": request.content_type(),
            "schema": request.schema(),
            "idempotency_key_required": request.idempotency_key_required(),
            "if_match_required": request.if_match_required(),
            "mutation_semantics": request.mutation_semantics(),
            "patch_path_prefix": request.patch_path_prefix(),
            "patch_operations": request.patch_operations(),
            "remove_semantics": request.remove_semantics(),
            "maximum_items": request.maximum_items(),
            "maximum_body_bytes": request.maximum_body_bytes(),
            "allow_create": request.allow_create(),
            "allow_patch": request.allow_patch(),
        },
    })
}

fn form_input_value(input: &breg_client_sdk::BRegActionInputDescriptor) -> Value {
    json!({
        "id": input.identifier(),
        "api_name": input.api_name(),
        "label": input.label(),
        "description": input.description(),
        "schema": input.schema(),
        "field_type": input.field_type(),
        "required": input.required(),
        "nullable": input.nullable(),
        "classification": input.classification(),
    })
}

fn action_value(value: &breg_client_sdk::BRegActionDescriptor) -> Value {
    let bounds = value.bounds();
    json!({
        "id": value.identifier(), "api_name": value.api_name(), "revision": value.definition_revision(), "display": value.display(), "mode": value.mode(),
        "review": value.review().map(breg_client_sdk::BRegActionReview::as_str),
        "application": value.application().map(breg_client_sdk::BRegActionApplication::as_str),
        "input_mode": value.input_mode(),
        "maximum_input_string_bytes": value.maximum_input_string_bytes(),
        "attachments": value.attachments().iter().map(|slot| json!({
            "id": slot.identifier(), "required": slot.required(),
            "label": slot.label(), "description": slot.description(),
            "document_types": slot.document_types(),
            "content_types": slot.content_types(), "maximum_bytes": slot.maximum_bytes(),
        })).collect::<Vec<_>>(),
        "submission_schema": value.submission_schema(),
        "inputs": value.inputs().iter().map(form_input_value).collect::<Vec<_>>(),
        "messages": value.maximum_message_count().map(|limit| json!({"maximumCount":limit,"maximumTextBytes":2000})),
        "additional_forms": value.additional_forms().iter().map(|(id, inputs)| {
            (id, inputs.iter().map(form_input_value).collect::<Vec<_>>())
        }).collect::<std::collections::BTreeMap<_,_>>(),
        "reference_inputs": value.reference_inputs().iter().map(|input| json!({
            "input": input.input_identifier(),
            "api_name": input.api_name(),
            "target_record_type": input.target_record_type(),
        })).collect::<Vec<_>>(),
        "required_condition_keys": value.required_condition_keys(),
        "subject_input": value.subject_input(),
        "writable_inputs": value.writable_inputs(),
        "result_effects": value.result_effects().iter().map(|effect| json!({
            "effect": effect.effect_identifier(),
            "record_type": effect.record_type_identifier(),
            "operation": effect.operation().as_str(),
        })).collect::<Vec<_>>(),
        "access_profile": value.access_profile(),
        "invoke_path": value.invoke_path(),
        "target_conditions_path": value.target_conditions_path(),
        "availability_path": value.availability_path(),
        "bounds": {
            "maximum_targets": bounds.maximum_targets(),
            "maximum_field_mutations": bounds.maximum_field_mutations(),
            "maximum_snapshot_bytes": bounds.maximum_snapshot_bytes(),
        },
    })
}

#[pyclass(name = "BRegCreateBinding", module = "registry_breg_client", frozen)]
struct CreateBinding {
    inner: BRegCreateBinding,
}

#[pyclass(name = "BRegPatchBinding", module = "registry_breg_client", frozen)]
struct PatchBinding {
    inner: BRegPatchBinding,
}

#[pyclass(name = "BRegActionBinding", module = "registry_breg_client", frozen)]
struct ActionBinding {
    inner: BRegActionBinding,
}

#[pyclass(name = "BRegTombstoneBinding", module = "registry_breg_client", frozen)]
struct TombstoneBinding {
    inner: BRegTombstoneBinding,
}

#[pyclass(name = "BRegBatchBinding", module = "registry_breg_client", frozen)]
struct BatchBinding {
    inner: BRegBatchBinding,
}

#[pyclass(
    name = "BRegActionTargetConditions",
    module = "registry_breg_client",
    frozen
)]
struct ActionTargetConditions {
    inner: BRegActionTargetConditions,
    trace_id: String,
}

#[pymethods]
impl ActionTargetConditions {
    #[getter]
    fn document<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        serialize_to_python(py, &self.inner)
    }

    #[getter]
    fn trace_id(&self) -> String {
        self.trace_id.clone()
    }

    fn __repr__(&self) -> &'static str {
        "BRegActionTargetConditions(<redacted>)"
    }
}

#[pyclass(name = "BRegPreparedCreate", module = "registry_breg_client", frozen)]
struct PreparedCreate {
    inner: CorePreparedCreate,
}

#[pyclass(name = "BRegPreparedAction", module = "registry_breg_client", frozen)]
struct PreparedAction {
    inner: CorePreparedAction,
}

#[pyclass(name = "BRegProposal", module = "registry_breg_client", frozen)]
struct Proposal {
    inner: breg_client_sdk::BRegProposal,
    response_etag: Option<String>,
}

#[pyclass(
    name = "BRegProposalCollection",
    module = "registry_breg_client",
    frozen
)]
struct ProposalCollection {
    inner: breg_client_sdk::BRegProposalCollection,
}
#[pyclass(
    name = "BRegProposalGetBinding",
    module = "registry_breg_client",
    frozen
)]
struct ProposalGetBinding {
    inner: breg_client_sdk::BRegProposalGetBinding,
}

#[pyclass(
    name = "BRegProposalReviewBinding",
    module = "registry_breg_client",
    frozen
)]
struct ProposalReviewBinding {
    inner: breg_client_sdk::BRegProposalReviewBinding,
}

#[pyclass(name = "BRegProposalPage", module = "registry_breg_client", frozen)]
struct ProposalPage {
    inner: breg_client_sdk::BRegProposalPage,
}

#[pymethods]
impl ProposalPage {
    #[getter]
    fn items(&self) -> Vec<Proposal> {
        self.inner
            .items
            .iter()
            .cloned()
            .map(|inner| Proposal {
                inner,
                response_etag: None,
            })
            .collect()
    }
    #[getter]
    fn next_cursor(&self) -> Option<&str> {
        self.inner.next_cursor.as_deref()
    }
    #[getter]
    fn not_found(&self) -> Option<Vec<String>> {
        self.inner.not_found.clone()
    }
}

#[pymethods]
impl Proposal {
    /// The observed individual response ETag, or None when unavailable or
    /// unobserved. It never supplies or replaces a promoted condition.
    #[getter]
    fn response_etag(&self) -> Option<String> {
        self.response_etag.clone()
    }
    #[getter]
    fn targets<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        self.inner
            .targets()
            .map(|targets| serialize_to_python(py, &targets))
            .transpose()
    }
    #[getter]
    fn input<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        self.inner
            .input()
            .map(|value| serialize_to_python(py, value))
            .transpose()
    }
    #[getter]
    fn identifier(&self) -> &str {
        self.inner.id()
    }
    #[getter]
    fn action_identifier(&self) -> &str {
        self.inner.action_id()
    }
    #[getter]
    fn document<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        serialize_to_python(py, &self.inner)
    }
    fn __repr__(&self) -> &'static str {
        "BRegProposal(<redacted>)"
    }
}

#[pyclass(name = "BRegPreparedProposal", module = "registry_breg_client", frozen)]
struct PreparedProposal {
    inner: breg_client_sdk::BRegPreparedProposal,
}

#[pymethods]
impl PreparedProposal {
    #[staticmethod]
    fn from_bytes(py: Python<'_>, bytes: Vec<u8>) -> PyResult<Self> {
        breg_client_sdk::BRegPreparedProposal::from_slice(&bytes)
            .map(|inner| Self { inner })
            .map_err(|error| sdk_error(py, error))
    }
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.as_bytes())
    }
    fn __repr__(&self) -> &'static str {
        "BRegPreparedProposal(<redacted>)"
    }
}

#[pyclass(name = "BRegRecoveredCreate", module = "registry_breg_client", frozen)]
struct RecoveredCreate {
    request: Arc<BRegCreateRequest>,
    key: BRegIdempotencyKey,
    format: BRegRecordFormat,
}

#[pyclass(name = "BRegRecoveredAction", module = "registry_breg_client", frozen)]
struct RecoveredAction {
    request: Arc<BRegActionInvocationRequest>,
    key: BRegIdempotencyKey,
}

#[pymethods]
impl PreparedCreate {
    #[staticmethod]
    fn from_bytes(py: Python<'_>, bytes: Vec<u8>) -> PyResult<Self> {
        CorePreparedCreate::from_slice(&bytes)
            .map(|inner| Self { inner })
            .map_err(|error| sdk_error(py, error))
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.as_bytes())
    }

    fn __repr__(&self) -> &'static str {
        "BRegPreparedCreate(<redacted>)"
    }
}

#[pymethods]
impl PreparedAction {
    #[staticmethod]
    fn from_bytes(py: Python<'_>, bytes: Vec<u8>) -> PyResult<Self> {
        CorePreparedAction::from_slice(&bytes)
            .map(|inner| Self { inner })
            .map_err(|error| sdk_error(py, error))
    }

    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.as_bytes())
    }

    fn __repr__(&self) -> &'static str {
        "BRegPreparedAction(<redacted>)"
    }
}

#[pymethods]
impl RecoveredCreate {
    fn __repr__(&self) -> &'static str {
        "BRegRecoveredCreate(<redacted>)"
    }
}

#[pymethods]
impl RecoveredAction {
    fn __repr__(&self) -> &'static str {
        "BRegRecoveredAction(<redacted>)"
    }
}

#[pyclass(name = "BRegMetadata", module = "registry_breg_client", frozen)]
struct Metadata {
    inner: CoreMetadata,
    trace_id: String,
    etag: Option<String>,
}

#[pymethods]
impl Metadata {
    /// The event record descriptor declared for one record type.
    fn event_record_descriptor<'py>(
        &self,
        py: Python<'py>,
        record_type: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let descriptor = self
            .inner
            .event_record(record_type)
            .map_err(|error| event_record_error(py, error))?;
        json_to_python(py, &descriptor.to_value())
    }

    /// Read-only capability inventory for each exact Action/profile pair.
    #[getter]
    fn proposal_actions<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        json_to_python(py, &Value::Array(self.inner.proposal_actions().iter().map(|entry| json!({
            "action_id": entry.action_identifier(), "access_profile": entry.access_profile(),
            "party": entry.party(),
            "operations": entry.operations(), "readable_inputs": entry.readable_inputs(),
            "writable_inputs": entry.writable_inputs(),
            "readable_context_fields": entry.readable_context_fields(),
        })).collect()))
    }

    fn select_proposals(&self, py: Python<'_>, profile: &str) -> PyResult<ProposalCollection> {
        self.inner
            .select_proposals(profile)
            .map(|inner| ProposalCollection { inner })
            .map_err(|error| selection_error(py, error))
    }
    fn select_proposal_get(&self, py: Python<'_>, profile: &str) -> PyResult<ProposalGetBinding> {
        self.inner
            .select_proposal_get(profile)
            .map(|inner| ProposalGetBinding { inner })
            .map_err(|error| selection_error(py, error))
    }

    fn select_proposal_review_context(
        &self,
        py: Python<'_>,
        profile: &str,
        action: &str,
    ) -> PyResult<ProposalReviewBinding> {
        self.inner
            .select_proposal_review_context(profile, action)
            .map(|inner| ProposalReviewBinding { inner })
            .map_err(|error| selection_error(py, error))
    }

    fn select_proposal_review_status(
        &self,
        py: Python<'_>,
        profile: &str,
        action: &str,
    ) -> PyResult<ProposalReviewBinding> {
        self.inner
            .select_proposal_review_status(profile, action)
            .map(|inner| ProposalReviewBinding { inner })
            .map_err(|error| selection_error(py, error))
    }

    #[getter]
    fn operations<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        json_to_python(
            py,
            &Value::Array(
                self.inner
                    .operations()
                    .iter()
                    .map(metadata_operation_value)
                    .collect(),
            ),
        )
    }

    #[getter]
    fn action_metadata<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        self.inner
            .action_metadata()
            .map(|value| json_to_python(py, value))
            .transpose()
    }

    /// Validated caller-filtered statistical dataset descriptions, without entity authority.
    #[getter]
    fn statistical_datasets<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        self.inner
            .statistical_datasets()
            .map(|value| json_to_python(py, value))
            .transpose()
    }

    #[getter]
    fn actions<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        json_to_python(
            py,
            &Value::Array(self.inner.actions().iter().map(action_value).collect()),
        )
    }

    #[getter]
    fn registry_identifier(&self) -> String {
        self.inner.registry_identifier().to_owned()
    }
    #[getter]
    fn registry_version(&self) -> String {
        self.inner.registry_version().to_owned()
    }
    #[getter]
    fn registry_revision(&self) -> String {
        self.inner.registry_revision().to_owned()
    }
    #[getter]
    fn trace_id(&self) -> String {
        self.trace_id.clone()
    }
    #[getter]
    fn etag(&self) -> Option<String> {
        self.etag.clone()
    }

    fn select_create(
        &self,
        py: Python<'_>,
        operation_identifier: &str,
        expected_profile: &str,
    ) -> PyResult<CreateBinding> {
        match self
            .inner
            .select_direct_write(operation_identifier, expected_profile)
            .map_err(|error| selection_error(py, error))?
        {
            BRegDirectWrite::Create(inner) => Ok(CreateBinding { inner }),
            BRegDirectWrite::Patch(_) => Err(invalid(py, "operation is not a create")),
        }
    }

    fn select_patch(
        &self,
        py: Python<'_>,
        operation_identifier: &str,
        expected_profile: &str,
    ) -> PyResult<PatchBinding> {
        match self
            .inner
            .select_direct_write(operation_identifier, expected_profile)
            .map_err(|error| selection_error(py, error))?
        {
            BRegDirectWrite::Patch(inner) => Ok(PatchBinding { inner }),
            BRegDirectWrite::Create(_) => Err(invalid(py, "operation is not a patch")),
        }
    }

    fn select_action(
        &self,
        py: Python<'_>,
        action_identifier: &str,
        expected_profile: &str,
    ) -> PyResult<ActionBinding> {
        self.inner
            .select_action(action_identifier, expected_profile)
            .map(|inner| ActionBinding { inner })
            .map_err(|error| selection_error(py, error))
    }

    fn select_tombstone(
        &self,
        py: Python<'_>,
        record_type_identifier: &str,
        expected_profile: &str,
    ) -> PyResult<TombstoneBinding> {
        self.inner
            .select_tombstone(record_type_identifier, expected_profile)
            .map(|inner| TombstoneBinding { inner })
            .map_err(|error| selection_error(py, error))
    }

    fn select_batch(
        &self,
        py: Python<'_>,
        record_type_identifier: &str,
        expected_profile: &str,
    ) -> PyResult<BatchBinding> {
        self.inner
            .select_batch(record_type_identifier, expected_profile)
            .map(|inner| BatchBinding { inner })
            .map_err(|error| selection_error(py, error))
    }
}

fn selection_error(py: Python<'_>, error: BRegMetadataSelectionError) -> PyErr {
    let mut mapped = MappedError::binding("metadata-selection", error.to_string());
    mapped.code = Some(
        match error.kind() {
            BRegMetadataSelectionErrorKind::NotFound => "not-found",
            BRegMetadataSelectionErrorKind::UnboundSource => "unbound-source",
            BRegMetadataSelectionErrorKind::ProfileMismatch => "profile-mismatch",
            BRegMetadataSelectionErrorKind::UnsupportedOperation => "unsupported-operation",
            BRegMetadataSelectionErrorKind::RequiredCapability => "required-capability",
            BRegMetadataSelectionErrorKind::ContractMismatch => "contract-mismatch",
        }
        .to_owned(),
    );
    to_py_err(py, mapped)
}

#[pyclass(name = "BaseRegistryClient", module = "registry_breg_client")]
struct BaseRegistryClient {
    inner: RustClient,
    runtime: tokio::runtime::Runtime,
}

#[pymethods]
impl BaseRegistryClient {
    #[new]
    #[pyo3(signature = (base_url, authorization=None, attempt_timeout_seconds=None, connect_timeout_seconds=None, user_agent=None, maximum_response_bytes=None, trusted_root_certificates=None, maximum_mutation_retries=None, refuse_development_peer=false))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        py: Python<'_>,
        base_url: &str,
        authorization: Option<&Bound<'_, PyAny>>,
        attempt_timeout_seconds: Option<&Bound<'_, PyAny>>,
        connect_timeout_seconds: Option<&Bound<'_, PyAny>>,
        user_agent: Option<String>,
        maximum_response_bytes: Option<&Bound<'_, PyAny>>,
        trusted_root_certificates: Option<Vec<u8>>,
        maximum_mutation_retries: Option<&Bound<'_, PyAny>>,
        refuse_development_peer: bool,
    ) -> PyResult<Self> {
        let (authorization, private_roots) = authorization_from_python(authorization)
            .map_err(|error| conversion_error(py, "configuration", error))?;
        let peer_policy = if refuse_development_peer {
            breg_client_sdk::PeerPolicy::RefuseDevelopmentPeer
        } else {
            breg_client_sdk::PeerPolicy::AcceptDevelopmentPeer
        };
        let config = config_from_parts(
            base_url,
            &authorization,
            private_roots,
            attempt_timeout_seconds
                .map(|value| timeout_duration(py, value))
                .transpose()?,
            connect_timeout_seconds
                .map(|value| timeout_duration(py, value))
                .transpose()?,
            user_agent,
            maximum_response_bytes
                .map(|value| parse_maximum_response_bytes(py, value))
                .transpose()?,
            trusted_root_certificates,
            peer_policy,
        )
        .map_err(|error| config_error(py, error))?;
        let config = match maximum_mutation_retries {
            Some(value) => config.with_maximum_mutation_retries(mutation_retries(py, value)?),
            None => config,
        };
        let inner = py
            .detach(|| RustClient::new(config))
            .map_err(|error| sdk_error(py, error))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| {
                PyRuntimeError::new_err("the client's internal runtime could not start")
            })?;
        Ok(Self { inner, runtime })
    }

    fn health<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let value = py
            .detach(|| self.runtime.block_on(self.inner.health()))
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    fn ready<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let value = py
            .detach(|| self.runtime.block_on(self.inner.ready()))
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (access_profile=None))]
    fn openapi<'py>(
        &self,
        py: Python<'py>,
        access_profile: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let value = py
            .detach(|| self.runtime.block_on(self.inner.openapi(access_profile)))
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (access_profile=None))]
    fn registry_metadata<'py>(
        &self,
        py: Python<'py>,
        access_profile: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.registry_metadata(access_profile))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    /// The first revision of one record as
    /// `{recordType, recordId, revision, createdAt}`, or `None` when the caller
    /// may not read it.
    #[pyo3(signature = (record_route, record_id, *, access_profile=None))]
    fn event_record_creation_revision<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        record_id: &str,
        access_profile: Option<&str>,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        let revision = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.event_record_creation_revision(
                        record_route,
                        record_id,
                        access_profile,
                    ))
            })
            .map_err(|error| sdk_error(py, error))?;
        revision
            .map(|revision| serialize_to_python(py, &revision))
            .transpose()
    }

    #[pyo3(signature = (dataset, *, from_period=None, to_period=None, access_profile=None, format="json"))]
    fn statistics_live<'py>(
        &self,
        py: Python<'py>,
        dataset: &str,
        from_period: Option<&str>,
        to_period: Option<&str>,
        access_profile: Option<&str>,
        format: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let format = statistics_format(py, format)?;
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.statistics_live(
                    dataset,
                    from_period,
                    to_period,
                    access_profile,
                    format,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (dataset, from_period, to_period, *, access_profile=None, format="json"))]
    fn statistics_exact<'py>(
        &self,
        py: Python<'py>,
        dataset: &str,
        from_period: &str,
        to_period: &str,
        access_profile: Option<&str>,
        format: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let format = statistics_format(py, format)?;
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.statistics_exact(
                    dataset,
                    from_period,
                    to_period,
                    access_profile,
                    format,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (dataset, *, limit=None, cursor=None, access_profile=None, definition_digest=None))]
    fn statistics_releases<'py>(
        &self,
        py: Python<'py>,
        dataset: &str,
        limit: Option<u16>,
        cursor: Option<&str>,
        access_profile: Option<&str>,
        definition_digest: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.statistics_releases(
                    dataset,
                    limit,
                    cursor,
                    access_profile,
                    definition_digest,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (dataset, *, access_profile=None))]
    fn statistics_release_definitions<'py>(
        &self,
        py: Python<'py>,
        dataset: &str,
        access_profile: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let value = py
            .detach(|| {
                self.runtime.block_on(
                    self.inner
                        .statistics_release_definitions(dataset, access_profile),
                )
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (dataset, period, selection, *, access_profile=None, format="json"))]
    fn statistics_latest_release<'py>(
        &self,
        py: Python<'py>,
        dataset: &str,
        period: &str,
        selection: &str,
        access_profile: Option<&str>,
        format: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let selection = release_selection(py, selection)?;
        let format = statistics_format(py, format)?;
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.statistics_latest_release(
                    dataset,
                    period,
                    selection,
                    access_profile,
                    format,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (dataset, period, version, *, access_profile=None, format="json"))]
    fn statistics_release_version<'py>(
        &self,
        py: Python<'py>,
        dataset: &str,
        period: &str,
        version: u64,
        access_profile: Option<&str>,
        format: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let format = statistics_format(py, format)?;
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.statistics_release_version(
                    dataset,
                    period,
                    version,
                    access_profile,
                    format,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (dataset, from_period, to_period, selection, *, access_profile=None, format="json"))]
    #[allow(clippy::too_many_arguments)]
    fn statistics_release_series<'py>(
        &self,
        py: Python<'py>,
        dataset: &str,
        from_period: &str,
        to_period: &str,
        selection: &str,
        access_profile: Option<&str>,
        format: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let selection = release_selection(py, selection)?;
        let format = statistics_format(py, format)?;
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.statistics_release_series(
                    dataset,
                    from_period,
                    to_period,
                    selection,
                    access_profile,
                    format,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    /// Read one statistics document, keeping only the cells the read selects.
    /// `read` is a dict shaped as a batch item.
    #[pyo3(signature = (read, *, format="json"))]
    fn statistics_read<'py>(
        &self,
        py: Python<'py>,
        read: &Bound<'_, PyAny>,
        format: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let read: breg_client_sdk::BRegStatisticsRead =
            projection_from_python(py, read, "statistics read")?;
        let format = statistics_format(py, format)?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.statistics_read(&read, format))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    /// Run 1 to 10 statistics reads in one request, each a dict shaped as a
    /// batch item.
    fn statistics_batch_read<'py>(
        &self,
        py: Python<'py>,
        reads: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let reads: Vec<breg_client_sdk::BRegStatisticsRead> =
            projection_from_python(py, reads, "statistics batch")?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.statistics_batch_read(&reads))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    fn statistics_publish<'py>(
        &self,
        py: Python<'py>,
        dataset: &str,
        period: &str,
        status: &str,
        access_profile: &str,
        idempotency_key: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let status = release_status(py, status)?;
        let key = BRegIdempotencyKey::parse(idempotency_key)
            .map_err(|error| invalid(py, error.to_string()))?;
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.statistics_publish(
                    dataset,
                    period,
                    status,
                    access_profile,
                    &key,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    fn statistics_release_dry_run<'py>(
        &self,
        py: Python<'py>,
        dataset: &str,
        period: &str,
        status: &str,
        access_profile: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let status = release_status(py, status)?;
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.statistics_release_dry_run(
                    dataset,
                    period,
                    status,
                    access_profile,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    #[allow(clippy::too_many_arguments)]
    fn statistics_withdraw<'py>(
        &self,
        py: Python<'py>,
        dataset: &str,
        period: &str,
        version: u64,
        reason: &str,
        access_profile: &str,
        idempotency_key: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let reason = withdrawal_reason(py, reason)?;
        let key = BRegIdempotencyKey::parse(idempotency_key)
            .map_err(|error| invalid(py, error.to_string()))?;
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.statistics_withdraw(
                    dataset,
                    period,
                    version,
                    reason,
                    access_profile,
                    &key,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (access_profile=None))]
    fn registry_contract(
        &self,
        py: Python<'_>,
        access_profile: Option<&str>,
    ) -> PyResult<Metadata> {
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.registry_contract(access_profile))
            })
            .map_err(|error| sdk_error(py, error))?;
        Ok(Metadata {
            inner: value.value,
            trace_id: value.metadata.trace_id().as_str().to_owned(),
            etag: value.metadata.etag().map(|value| value.as_str().to_owned()),
        })
    }

    #[pyo3(signature = (record_type_identifier, access_profile=None))]
    fn record_schema<'py>(
        &self,
        py: Python<'py>,
        record_type_identifier: &str,
        access_profile: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let value = py
            .detach(|| {
                self.runtime.block_on(
                    self.inner
                        .record_schema(record_type_identifier, access_profile),
                )
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (record_route, record_id, *, select=None, access_profile=None, format="json", include_actions=false))]
    #[allow(clippy::too_many_arguments)]
    fn get_record<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        record_id: &str,
        select: Option<Vec<String>>,
        access_profile: Option<String>,
        format: &str,
        include_actions: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options =
            record_options(py, select, access_profile, format)?.include_actions(include_actions);
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.get_record(record_route, record_id, &options))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (record_route, record_ids, *, access_profile=None, access_reason=None))]
    fn get_records<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        record_ids: Vec<String>,
        access_profile: Option<&str>,
        access_reason: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let reason = parse_access_reason(py, access_reason)?;
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.get_records(
                    record_route,
                    &record_ids,
                    access_profile,
                    reason.as_ref(),
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (record_route, record_id, *, select=None, access_profile=None))]
    fn get_geojson_record<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        record_id: &str,
        select: Option<Vec<String>>,
        access_profile: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let mut options = BRegGeoJsonOptions::default();
        if let Some(select) = select {
            options = options
                .select(select)
                .map_err(|error| invalid(py, error.to_string()))?;
        }
        if let Some(access_profile) = access_profile {
            options = options
                .access_profile(access_profile)
                .map_err(|error| invalid(py, error.to_string()))?;
        }
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.get_geojson_record(
                    record_route,
                    record_id,
                    &options,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (record_route, *, limit=None, select=None, access_profile=None, filter=None, orderby=None, count=None, bbox=None))]
    #[allow(clippy::too_many_arguments)]
    fn list_geojson_records<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        limit: Option<u32>,
        select: Option<Vec<String>>,
        access_profile: Option<String>,
        filter: Option<String>,
        orderby: Option<String>,
        count: Option<bool>,
        bbox: Option<(String, String, String, String)>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let request = geojson_list_request(
            py,
            ScalarListArguments {
                limit,
                select,
                access_profile,
                format: "json".to_owned(),
                filter,
                orderby,
                count,
            },
            bbox,
        )?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.list_geojson_records(record_route, &request))
            })
            .map_err(|error| sdk_error(py, error))?;
        projected_page_value(
            py,
            &value.value.value,
            value.value.continuation.as_ref(),
            &value.metadata,
        )
    }

    fn continue_geojson_list<'py>(
        &self,
        py: Python<'py>,
        continuation: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let projection: BRegGeoJsonContinuationProjection =
            projection_from_python(py, continuation, "GeoJSON continuation")?;
        let continuation = BRegGeoJsonContinuation::try_from_projection(projection)
            .map_err(|error| invalid(py, error.to_string()))?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.continue_geojson_list(&continuation))
            })
            .map_err(|error| sdk_error(py, error))?;
        projected_page_value(
            py,
            &value.value.value,
            value.value.continuation.as_ref(),
            &value.metadata,
        )
    }

    #[pyo3(signature = (record_route, record_id, access_profile=None))]
    fn record_revisions<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        record_id: &str,
        access_profile: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.record_revisions(
                    record_route,
                    record_id,
                    access_profile,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    /// Download the file in one record attachment slot. The bytes are
    /// returned only when they match the service's `Repr-Digest`.
    #[pyo3(signature = (record_route, record_id, slot, access_profile=None))]
    fn download_record_attachment<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        record_id: &str,
        slot: &str,
        access_profile: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.download_record_attachment(
                    record_route,
                    record_id,
                    slot,
                    access_profile,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (record_route, record_id, revision, *, select=None, access_profile=None, format="json"))]
    #[allow(clippy::too_many_arguments)]
    fn get_record_revision<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        record_id: &str,
        revision: u64,
        select: Option<Vec<String>>,
        access_profile: Option<String>,
        format: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let options = record_options(py, select, access_profile, format)?;
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.get_record_revision(
                    record_route,
                    record_id,
                    revision,
                    &options,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (record_route, *, limit=None, select=None, access_profile=None, format="json", filter=None, orderby=None, count=None, bbox=None, include_actions=false, actions=None))]
    #[allow(clippy::too_many_arguments)]
    fn list_records<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        limit: Option<u32>,
        select: Option<Vec<String>>,
        access_profile: Option<String>,
        format: &str,
        filter: Option<String>,
        orderby: Option<String>,
        count: Option<bool>,
        bbox: Option<(String, String, String, String)>,
        include_actions: bool,
        actions: Option<Vec<String>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let request = list_request(
            py,
            limit,
            select,
            access_profile,
            format,
            filter,
            orderby,
            count,
            bbox,
            include_actions,
            actions,
        )?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.list_records(record_route, &request))
            })
            .map_err(|error| sdk_error(py, error))?;
        page_value(py, value)
    }

    #[pyo3(signature = (record_route, *, limit=None, select=None, access_profile=None, format="json", filter=None, orderby=None, count=None))]
    #[allow(clippy::too_many_arguments)]
    fn list_current_records<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        limit: Option<u32>,
        select: Option<Vec<String>>,
        access_profile: Option<String>,
        format: &str,
        filter: Option<String>,
        orderby: Option<String>,
        count: Option<bool>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let request = configure_scalar_list!(
            py,
            BRegCurrentListRequest::default(),
            ScalarListArguments {
                limit,
                select,
                access_profile,
                format: format.to_owned(),
                filter,
                orderby,
                count,
            }
        );
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.list_current_records(record_route, &request))
            })
            .map_err(|error| sdk_error(py, error))?;
        projected_page_value(
            py,
            &value.value.value,
            value.value.continuation.as_ref(),
            &value.metadata,
        )
    }

    fn continue_current_list<'py>(
        &self,
        py: Python<'py>,
        continuation: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let projection: BRegCurrentContinuationProjection =
            projection_from_python(py, continuation, "current-list continuation")?;
        let continuation = BRegCurrentContinuation::try_from_projection(projection)
            .map_err(|error| invalid(py, error.to_string()))?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.continue_current_list(&continuation))
            })
            .map_err(|error| sdk_error(py, error))?;
        projected_page_value(
            py,
            &value.value.value,
            value.value.continuation.as_ref(),
            &value.metadata,
        )
    }

    #[pyo3(signature = (record_route, as_of, *, limit=None, select=None, access_profile=None, format="json", filter=None, orderby=None, count=None))]
    #[allow(clippy::too_many_arguments)]
    fn list_records_as_of<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        as_of: &str,
        limit: Option<u32>,
        select: Option<Vec<String>>,
        access_profile: Option<String>,
        format: &str,
        filter: Option<String>,
        orderby: Option<String>,
        count: Option<bool>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let request =
            BRegAsOfListRequest::new(as_of).map_err(|error| invalid(py, error.to_string()))?;
        let request = configure_scalar_list!(
            py,
            request,
            ScalarListArguments {
                limit,
                select,
                access_profile,
                format: format.to_owned(),
                filter,
                orderby,
                count,
            }
        );
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.list_records_as_of(record_route, &request))
            })
            .map_err(|error| sdk_error(py, error))?;
        projected_page_value(
            py,
            &value.value.value,
            value.value.continuation.as_ref(),
            &value.metadata,
        )
    }

    fn continue_as_of_list<'py>(
        &self,
        py: Python<'py>,
        continuation: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let projection: BRegAsOfContinuationProjection =
            projection_from_python(py, continuation, "as-of continuation")?;
        let continuation = BRegAsOfContinuation::try_from_projection(projection)
            .map_err(|error| invalid(py, error.to_string()))?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.continue_as_of_list(&continuation))
            })
            .map_err(|error| sdk_error(py, error))?;
        projected_page_value(
            py,
            &value.value.value,
            value.value.continuation.as_ref(),
            &value.metadata,
        )
    }

    #[pyo3(signature = (record_route, *, snapshot=None, valid_at=None, limit=None, select=None, access_profile=None, format="json", filter=None, orderby=None, count=None))]
    #[allow(clippy::too_many_arguments)]
    fn list_snapshot_records<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        snapshot: Option<String>,
        valid_at: Option<String>,
        limit: Option<u32>,
        select: Option<Vec<String>>,
        access_profile: Option<String>,
        format: &str,
        filter: Option<String>,
        orderby: Option<String>,
        count: Option<bool>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let mut request = configure_scalar_list!(
            py,
            BRegSnapshotListRequest::default(),
            ScalarListArguments {
                limit,
                select,
                access_profile,
                format: format.to_owned(),
                filter,
                orderby,
                count,
            }
        );
        if let Some(snapshot) = snapshot {
            request = request
                .snapshot(snapshot)
                .map_err(|error| invalid(py, error.to_string()))?;
        }
        if let Some(valid_at) = valid_at {
            request = request
                .valid_at(valid_at)
                .map_err(|error| invalid(py, error.to_string()))?;
        }
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.list_snapshot_records(record_route, &request))
            })
            .map_err(|error| sdk_error(py, error))?;
        let result = projected_page_value(
            py,
            &value.value.value,
            value.value.continuation.as_ref(),
            &value.metadata,
        )?;
        result
            .cast::<PyDict>()?
            .set_item("snapshot", &value.value.snapshot)?;
        if let Some(valid_at) = &value.value.valid_at {
            result.cast::<PyDict>()?.set_item("valid_at", valid_at)?;
        }
        Ok(result)
    }

    fn continue_snapshot_list<'py>(
        &self,
        py: Python<'py>,
        continuation: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let projection: BRegSnapshotContinuationProjection =
            projection_from_python(py, continuation, "snapshot continuation")?;
        let continuation = BRegSnapshotContinuation::try_from_projection(projection)
            .map_err(|error| invalid(py, error.to_string()))?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.continue_snapshot_list(&continuation))
            })
            .map_err(|error| sdk_error(py, error))?;
        let result = projected_page_value(
            py,
            &value.value.value,
            value.value.continuation.as_ref(),
            &value.metadata,
        )?;
        result
            .cast::<PyDict>()?
            .set_item("snapshot", &value.value.snapshot)?;
        if let Some(valid_at) = &value.value.valid_at {
            result.cast::<PyDict>()?.set_item("valid_at", valid_at)?;
        }
        Ok(result)
    }

    #[pyo3(signature = (record_route, record_id, path_route, *, limit=None, select=None, access_profile=None, format="json", filter=None, orderby=None, count=None))]
    #[allow(clippy::too_many_arguments)]
    fn list_relationship_records<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        record_id: &str,
        path_route: &str,
        limit: Option<u32>,
        select: Option<Vec<String>>,
        access_profile: Option<String>,
        format: &str,
        filter: Option<String>,
        orderby: Option<String>,
        count: Option<bool>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let request = configure_scalar_list!(
            py,
            BRegRelationshipListRequest::default(),
            ScalarListArguments {
                limit,
                select,
                access_profile,
                format: format.to_owned(),
                filter,
                orderby,
                count,
            }
        );
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.list_relationship_records(
                    record_route,
                    record_id,
                    path_route,
                    &request,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        projected_page_value(
            py,
            &value.value.value,
            value.value.continuation.as_ref(),
            &value.metadata,
        )
    }

    fn continue_relationship_list<'py>(
        &self,
        py: Python<'py>,
        continuation: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let projection: BRegRelationshipContinuationProjection =
            projection_from_python(py, continuation, "relationship continuation")?;
        let continuation = BRegRelationshipContinuation::try_from_projection(projection)
            .map_err(|error| invalid(py, error.to_string()))?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.continue_relationship_list(&continuation))
            })
            .map_err(|error| sdk_error(py, error))?;
        projected_page_value(
            py,
            &value.value.value,
            value.value.continuation.as_ref(),
            &value.metadata,
        )
    }

    fn continue_list<'py>(
        &self,
        py: Python<'py>,
        continuation: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let value = python_to_json(continuation)
            .map_err(|error| conversion_error(py, "invalid-request", error))?;
        let projection: BRegContinuationProjection =
            serde_json::from_value(value).map_err(|_| invalid(py, "continuation is invalid"))?;
        let continuation = BRegContinuation::try_from_projection(projection)
            .map_err(|error| invalid(py, error.to_string()))?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.continue_list(&continuation))
            })
            .map_err(|error| sdk_error(py, error))?;
        page_value(py, value)
    }

    #[pyo3(signature = (record_route, selector, values=None, *, select=None, access_profile=None, format="json"))]
    #[allow(clippy::too_many_arguments)]
    fn lookup_record<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        selector: &str,
        values: Option<&Bound<'_, PyAny>>,
        select: Option<Vec<String>>,
        access_profile: Option<String>,
        format: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let mut request = BRegLookupRequest::new(selector)
            .map_err(|error| invalid(py, error.to_string()))?
            .options(record_options(py, select, access_profile, format)?);
        if let Some(values) = values {
            let values = python_to_json(values)
                .map_err(|error| conversion_error(py, "invalid-request", error))?;
            let Value::Object(values) = values else {
                return Err(invalid(py, "values must be a mapping"));
            };
            for (name, value) in values {
                request = request
                    .value(name, value)
                    .map_err(|error| invalid(py, error.to_string()))?;
            }
        }
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.lookup_record(record_route, &request))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (binding, data, idempotency_key, *, format="json"))]
    fn create_record<'py>(
        &self,
        py: Python<'py>,
        binding: PyRef<'_, CreateBinding>,
        data: &Bound<'_, PyAny>,
        idempotency_key: &str,
        format: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let data =
            python_to_json(data).map_err(|error| conversion_error(py, "invalid-request", error))?;
        let Value::Object(data) = data else {
            return Err(invalid(py, "data must be a mapping"));
        };
        let request =
            BRegCreateRequest::new(data).map_err(|error| invalid(py, error.to_string()))?;
        let key = breg_client_sdk::BRegIdempotencyKey::parse(idempotency_key)
            .map_err(|error| invalid(py, error.to_string()))?;
        let operation = binding.inner.clone();
        let format = record_format(py, format)?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.create_record(&operation, &request, &key, format))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (binding, data, idempotency_key, *, format="json"))]
    fn prepare_create(
        &self,
        py: Python<'_>,
        binding: PyRef<'_, CreateBinding>,
        data: &Bound<'_, PyAny>,
        idempotency_key: &str,
        format: &str,
    ) -> PyResult<PreparedCreate> {
        let data =
            python_to_json(data).map_err(|error| conversion_error(py, "invalid-request", error))?;
        let Value::Object(data) = data else {
            return Err(invalid(py, "data must be a mapping"));
        };
        let request =
            BRegCreateRequest::new(data).map_err(|error| invalid(py, error.to_string()))?;
        let key = BRegIdempotencyKey::parse(idempotency_key)
            .map_err(|error| invalid(py, error.to_string()))?;
        let format = record_format(py, format)?;
        self.inner
            .prepare_create(&binding.inner, &request, &key, format)
            .map(|inner| PreparedCreate { inner })
            .map_err(|error| sdk_error(py, error))
    }

    fn recover_create(
        &self,
        py: Python<'_>,
        binding: PyRef<'_, CreateBinding>,
        prepared: PyRef<'_, PreparedCreate>,
    ) -> PyResult<RecoveredCreate> {
        self.inner
            .recover_create(&binding.inner, &prepared.inner)
            .map(|(request, key, format)| RecoveredCreate {
                request: Arc::new(request),
                key,
                format,
            })
            .map_err(|error| sdk_error(py, error))
    }

    fn execute_recovered_create<'py>(
        &self,
        py: Python<'py>,
        binding: PyRef<'_, CreateBinding>,
        recovered: PyRef<'_, RecoveredCreate>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let binding = binding.inner.clone();
        let request = Arc::clone(&recovered.request);
        let key = recovered.key.clone();
        let format = recovered.format;
        let value = py
            .detach(|| {
                self.runtime.block_on(self.inner.create_record(
                    &binding,
                    request.as_ref(),
                    &key,
                    format,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (binding, record_id, etag, operations, idempotency_key, *, format="json"))]
    #[allow(clippy::too_many_arguments)]
    fn patch_record<'py>(
        &self,
        py: Python<'py>,
        binding: PyRef<'_, PatchBinding>,
        record_id: &str,
        etag: &str,
        operations: &Bound<'_, PyAny>,
        idempotency_key: &str,
        format: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let record_id = uuid::Uuid::parse_str(record_id)
            .map_err(|_| invalid(py, "record_id must be a UUID"))?;
        let etag = BRegEtag::parse(etag)
            .map_err(|_| invalid(py, "etag must be a strong Base Registry Engine entity tag"))?;
        let request = patch_request(py, operations)?;
        let key = breg_client_sdk::BRegIdempotencyKey::parse(idempotency_key)
            .map_err(|error| invalid(py, error.to_string()))?;
        let operation = binding.inner.clone();
        let format = record_format(py, format)?;
        let value = py
            .detach(|| {
                self.runtime.block_on(
                    self.inner
                        .patch_record(&operation, record_id, &etag, &request, &key, format),
                )
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    fn start_proposal(
        &self,
        py: Python<'_>,
        binding: PyRef<'_, ActionBinding>,
        inputs: &Bound<'_, PyAny>,
        key: &str,
    ) -> PyResult<Proposal> {
        let inputs = json_object(py, inputs, "inputs")?;
        let request = BRegActionInvocationRequest::new(&binding.inner, inputs, None)
            .map_err(|error| invalid(py, error.to_string()))?;
        let key = BRegIdempotencyKey::parse(key).map_err(|error| invalid(py, error.to_string()))?;
        let binding = binding.inner.clone();
        let response = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.start_proposal(&binding, &request, &key))
            })
            .map_err(|error| sdk_error(py, error))?;
        Ok(Proposal {
            response_etag: response
                .metadata
                .etag()
                .map(|etag| etag.as_str().to_owned()),
            inner: response.value,
        })
    }
    fn read_proposal(&self, py: Python<'_>, proposal: PyRef<'_, Proposal>) -> PyResult<Proposal> {
        let current = proposal.inner.clone();
        let response = py
            .detach(|| self.runtime.block_on(self.inner.read_proposal(&current)))
            .map_err(|error| sdk_error(py, error))?;
        Ok(Proposal {
            response_etag: response
                .metadata
                .etag()
                .map(|etag| etag.as_str().to_owned()),
            inner: response.value,
        })
    }
    fn get_proposal(
        &self,
        py: Python<'_>,
        binding: PyRef<'_, ProposalGetBinding>,
        id: &str,
    ) -> PyResult<Proposal> {
        let binding = binding.inner.clone();
        let response = py
            .detach(|| self.runtime.block_on(self.inner.get_proposal(&binding, id)))
            .map_err(|error| sdk_error(py, error))?;
        Ok(Proposal {
            response_etag: response
                .metadata
                .etag()
                .map(|etag| etag.as_str().to_owned()),
            inner: response.value,
        })
    }
    fn download_proposal_attachment<'py>(
        &self,
        py: Python<'py>,
        proposal: PyRef<'_, Proposal>,
        slot: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let proposal = proposal.inner.clone();
        let response = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.download_proposal_attachment(&proposal, slot))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &response.value, &response.metadata)
    }
    fn read_proposal_review_by_id<'py>(
        &self,
        py: Python<'py>,
        binding: PyRef<'_, ProposalReviewBinding>,
        id: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let binding = binding.inner.clone();
        let response = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.read_proposal_review_by_id(&binding, id))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &response.value, &response.metadata)
    }

    fn download_proposal_review_document<'py>(
        &self,
        py: Python<'py>,
        binding: PyRef<'_, ProposalReviewBinding>,
        context: &Bound<'_, PyAny>,
        field: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let binding = binding.inner.clone();
        let context = projection_from_python(py, context, "Proposal review context")?;
        let response = py
            .detach(|| {
                self.runtime.block_on(
                    self.inner
                        .download_proposal_review_document(&binding, &context, field),
                )
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &response.value, &response.metadata)
    }

    fn read_proposal_submission<'py>(
        &self,
        py: Python<'py>,
        proposal: PyRef<'_, Proposal>,
        version: u32,
    ) -> PyResult<Bound<'py, PyAny>> {
        let proposal = proposal.inner.clone();
        let response = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.read_proposal_submission(&proposal, version))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &response.value, &response.metadata)
    }

    fn read_proposal_review_status<'py>(
        &self,
        py: Python<'py>,
        proposal: PyRef<'_, Proposal>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let proposal = proposal.inner.clone();
        let response = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.read_proposal_review_status(&proposal))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &response.value, &response.metadata)
    }
    fn read_proposal_review_status_with_progress<'py>(
        &self,
        py: Python<'py>,
        proposal: PyRef<'_, Proposal>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let proposal = proposal.inner.clone();
        let response = py
            .detach(|| {
                self.runtime.block_on(
                    self.inner
                        .read_proposal_review_status_with_progress(&proposal),
                )
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &response.value, &response.metadata)
    }
    fn read_proposal_review_context<'py>(
        &self,
        py: Python<'py>,
        proposal: PyRef<'_, Proposal>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let proposal = proposal.inner.clone();
        let response = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.read_proposal_review_context(&proposal))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &response.value, &response.metadata)
    }
    fn read_proposal_review_context_batch<'py>(
        &self,
        py: Python<'py>,
        binding: PyRef<'_, ProposalReviewBinding>,
        ids: Vec<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let binding = binding.inner.clone();
        let response = py
            .detach(|| {
                let ids = ids.iter().map(String::as_str).collect::<Vec<_>>();
                self.runtime.block_on(
                    self.inner
                        .read_proposal_review_context_batch(&binding, &ids),
                )
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &response.value, &response.metadata)
    }
    fn answer_proposal_ask(
        &self,
        py: Python<'_>,
        proposal: PyRef<'_, Proposal>,
        ask_id: &str,
        body: &Bound<'_, PyAny>,
        key: &str,
    ) -> PyResult<Proposal> {
        let proposal = proposal.inner.clone();
        let value =
            python_to_json(body).map_err(|_| invalid(py, "Proposal answer must be exact JSON"))?;
        let body: breg_client_sdk::BRegProposalAnswerRequest = serde_json::from_value(value)
            .map_err(|_| invalid(py, "Proposal answer must be exact JSON"))?;
        let key = BRegIdempotencyKey::parse(key).map_err(|error| invalid(py, error.to_string()))?;
        let response = py
            .detach(|| {
                self.runtime.block_on(
                    self.inner
                        .answer_proposal_ask(&proposal, ask_id, &body, &key),
                )
            })
            .map_err(|error| sdk_error(py, error))?;
        Ok(Proposal {
            response_etag: response
                .metadata
                .etag()
                .map(|etag| etag.as_str().to_owned()),
            inner: response.value,
        })
    }

    fn send_proposal_message(
        &self,
        py: Python<'_>,
        proposal: PyRef<'_, Proposal>,
        text: &str,
        key: &str,
    ) -> PyResult<Proposal> {
        let proposal = proposal.inner.clone();
        let key = BRegIdempotencyKey::parse(key).map_err(|error| invalid(py, error.to_string()))?;
        let result = py
            .detach(|| {
                self.runtime.block_on(self.inner.send_proposal_message(
                    breg_client_sdk::BRegProposalMessageTarget::Proposal(&proposal),
                    text,
                    &key,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        proposal_message_result(py, result.value, result.metadata.etag())
    }

    #[pyo3(signature = (proposal, cursor=None, limit=20))]
    fn list_proposal_messages<'py>(
        &self,
        py: Python<'py>,
        proposal: PyRef<'_, Proposal>,
        cursor: Option<&str>,
        limit: u8,
    ) -> PyResult<Bound<'py, PyAny>> {
        let proposal = proposal.inner.clone();
        let result = py
            .detach(|| {
                self.runtime.block_on(self.inner.list_proposal_messages(
                    breg_client_sdk::BRegProposalMessageTarget::Proposal(&proposal),
                    cursor,
                    limit,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &result.value, &result.metadata)
    }

    fn mark_proposal_messages_read(
        &self,
        py: Python<'_>,
        proposal: PyRef<'_, Proposal>,
        through: &str,
    ) -> PyResult<Option<Proposal>> {
        let proposal = proposal.inner.clone();
        let result = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.mark_proposal_messages_read(
                        breg_client_sdk::BRegProposalMessageTarget::Proposal(&proposal),
                        through,
                    ))
            })
            .map_err(|error| sdk_error(py, error))?;
        if matches!(
            result.value,
            breg_client_sdk::BRegProposalMessageOutcome::NoContent
        ) {
            return Ok(None);
        }
        proposal_message_result(py, result.value, result.metadata.etag()).map(Some)
    }

    fn send_proposal_message_from_review<'py>(
        &self,
        py: Python<'py>,
        binding: PyRef<'_, ProposalReviewBinding>,
        context: &Bound<'_, PyAny>,
        text: &str,
        key: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let document = review_message_document(py, context)?;
        let binding = binding.inner.clone();
        let key = BRegIdempotencyKey::parse(key).map_err(|error| invalid(py, error.to_string()))?;
        let target = breg_client_sdk::BRegProposalMessageTarget::Review {
            binding: &binding,
            document: &document,
        };
        let result = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.send_proposal_message(target, text, &key))
            })
            .map_err(|error| sdk_error(py, error))?;
        review_message_result(py, result)
    }

    #[pyo3(signature = (binding, context, cursor=None, limit=20))]
    fn list_proposal_messages_from_review<'py>(
        &self,
        py: Python<'py>,
        binding: PyRef<'_, ProposalReviewBinding>,
        context: &Bound<'_, PyAny>,
        cursor: Option<&str>,
        limit: u8,
    ) -> PyResult<Bound<'py, PyAny>> {
        let document = review_message_document(py, context)?;
        let binding = binding.inner.clone();
        let target = breg_client_sdk::BRegProposalMessageTarget::Review {
            binding: &binding,
            document: &document,
        };
        let result = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.list_proposal_messages(target, cursor, limit))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &result.value, &result.metadata)
    }

    fn mark_proposal_messages_read_from_review<'py>(
        &self,
        py: Python<'py>,
        binding: PyRef<'_, ProposalReviewBinding>,
        context: &Bound<'_, PyAny>,
        through: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let document = review_message_document(py, context)?;
        let binding = binding.inner.clone();
        let target = breg_client_sdk::BRegProposalMessageTarget::Review {
            binding: &binding,
            document: &document,
        };
        let result = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.mark_proposal_messages_read(target, through))
            })
            .map_err(|error| sdk_error(py, error))?;
        review_message_result(py, result)
    }

    fn add_proposal_form_entry(
        &self,
        py: Python<'_>,
        proposal: PyRef<'_, Proposal>,
        form_id: &str,
        input: &Bound<'_, PyAny>,
        key: &str,
    ) -> PyResult<Proposal> {
        let proposal = proposal.inner.clone();
        let value = python_to_json(input)
            .map_err(|_| invalid(py, "Proposal form input must be exact JSON"))?;
        let input = value
            .as_object()
            .ok_or_else(|| invalid(py, "Proposal form input must be an object"))?;
        let key = BRegIdempotencyKey::parse(key).map_err(|error| invalid(py, error.to_string()))?;
        let response = py
            .detach(|| {
                self.runtime.block_on(
                    self.inner
                        .add_proposal_form_entry(&proposal, form_id, input, &key),
                )
            })
            .map_err(|error| sdk_error(py, error))?;
        Ok(Proposal {
            response_etag: response
                .metadata
                .etag()
                .map(|etag| etag.as_str().to_owned()),
            inner: response.value,
        })
    }

    fn add_proposal_addition(
        &self,
        py: Python<'_>,
        proposal: PyRef<'_, Proposal>,
        slot: &str,
        content_type: &str,
        bytes: &[u8],
        key: &str,
    ) -> PyResult<Proposal> {
        let proposal = proposal.inner.clone();
        let bytes = bytes.to_vec();
        let key = BRegIdempotencyKey::parse(key).map_err(|error| invalid(py, error.to_string()))?;
        let response = py
            .detach(|| {
                self.runtime.block_on(self.inner.add_proposal_addition(
                    &proposal,
                    slot,
                    content_type,
                    &bytes,
                    &key,
                ))
            })
            .map_err(|error| sdk_error(py, error))?;
        Ok(Proposal {
            response_etag: response
                .metadata
                .etag()
                .map(|etag| etag.as_str().to_owned()),
            inner: response.value,
        })
    }

    fn download_proposal_addition<'py>(
        &self,
        py: Python<'py>,
        proposal: PyRef<'_, Proposal>,
        addition: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let proposal = proposal.inner.clone();
        let response = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.download_proposal_addition(&proposal, addition))
            })
            .map_err(|error| sdk_error(py, error))?;
        raw_value(py, &response.value, &response.metadata)
    }

    #[pyo3(signature = (proposal, slot, content_type, bytes, key, *, document_type=None))]
    #[allow(clippy::too_many_arguments)]
    fn upload_proposal_attachment(
        &self,
        py: Python<'_>,
        proposal: PyRef<'_, Proposal>,
        slot: &str,
        content_type: &str,
        bytes: &[u8],
        key: &str,
        document_type: Option<&str>,
    ) -> PyResult<Proposal> {
        let proposal = proposal.inner.clone();
        let bytes = bytes.to_vec();
        let key = BRegIdempotencyKey::parse(key).map_err(|error| invalid(py, error.to_string()))?;
        let response = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.upload_typed_proposal_attachment(
                        &proposal,
                        slot,
                        document_type,
                        content_type,
                        &bytes,
                        &key,
                    ))
            })
            .map_err(|error| sdk_error(py, error))?;
        Ok(Proposal {
            response_etag: response
                .metadata
                .etag()
                .map(|etag| etag.as_str().to_owned()),
            inner: response.value,
        })
    }
    fn delete_proposal_attachment(
        &self,
        py: Python<'_>,
        proposal: PyRef<'_, Proposal>,
        slot: &str,
        key: &str,
    ) -> PyResult<Proposal> {
        let proposal = proposal.inner.clone();
        let key = BRegIdempotencyKey::parse(key).map_err(|error| invalid(py, error.to_string()))?;
        let response = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.delete_proposal_attachment(&proposal, slot, &key))
            })
            .map_err(|error| sdk_error(py, error))?;
        Ok(Proposal {
            response_etag: response
                .metadata
                .etag()
                .map(|etag| etag.as_str().to_owned()),
            inner: response.value,
        })
    }
    fn list_proposals(
        &self,
        py: Python<'_>,
        collection: PyRef<'_, ProposalCollection>,
        query: &Bound<'_, PyAny>,
    ) -> PyResult<ProposalPage> {
        let query =
            python_to_json(query).map_err(|_| invalid(py, "Proposal query must be exact JSON"))?;
        let query = serde_json::from_value(query)
            .map_err(|_| invalid(py, "Proposal query does not conform"))?;
        let collection = collection.inner.clone();
        let response = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.list_proposals(&collection, &query))
            })
            .map_err(|error| sdk_error(py, error))?;
        Ok(ProposalPage {
            inner: response.value,
        })
    }
    fn prepare_proposal(
        &self,
        py: Python<'_>,
        proposal: PyRef<'_, Proposal>,
        operation: &str,
        body: &Bound<'_, PyAny>,
        key: &str,
    ) -> PyResult<PreparedProposal> {
        let key = BRegIdempotencyKey::parse(key).map_err(|error| invalid(py, error.to_string()))?;
        let body =
            python_to_json(body).map_err(|_| invalid(py, "Proposal body must be exact JSON"))?;
        self.inner
            .prepare_proposal(&proposal.inner, operation, body, &key)
            .map(|inner| PreparedProposal { inner })
            .map_err(|error| sdk_error(py, error))
    }
    fn recover_proposal(
        &self,
        py: Python<'_>,
        proposal: PyRef<'_, Proposal>,
        attempt: PyRef<'_, PreparedProposal>,
    ) -> PyResult<PreparedProposal> {
        self.inner
            .recover_proposal(&proposal.inner, &attempt.inner)
            .map(|inner| PreparedProposal { inner })
            .map_err(|error| sdk_error(py, error))
    }
    fn execute_proposal(
        &self,
        py: Python<'_>,
        attempt: PyRef<'_, PreparedProposal>,
    ) -> PyResult<Proposal> {
        let attempt = attempt.inner.clone();
        let response = py
            .detach(|| self.runtime.block_on(self.inner.execute_proposal(&attempt)))
            .map_err(|error| sdk_error(py, error))?;
        Ok(Proposal {
            response_etag: response
                .metadata
                .etag()
                .map(|etag| etag.as_str().to_owned()),
            inner: response.value,
        })
    }

    #[pyo3(signature = (binding, inputs))]
    fn action_target_conditions(
        &self,
        py: Python<'_>,
        binding: PyRef<'_, ActionBinding>,
        inputs: &Bound<'_, PyAny>,
    ) -> PyResult<ActionTargetConditions> {
        let inputs = json_object(py, inputs, "inputs")?;
        let request = BRegActionTargetConditionsRequest::new(&binding.inner, inputs)
            .map_err(|error| invalid(py, error.to_string()))?;
        let binding = binding.inner.clone();
        let request = Arc::new(request);
        let value = py
            .detach(|| {
                self.runtime.block_on(
                    self.inner
                        .action_target_conditions(&binding, request.as_ref()),
                )
            })
            .map_err(|error| sdk_error(py, error))?;
        Ok(ActionTargetConditions {
            inner: value.value,
            trace_id: value.metadata.trace_id().as_str().to_owned(),
        })
    }

    #[pyo3(signature = (binding, target_input, inputs))]
    fn action_availability<'py>(
        &self,
        py: Python<'py>,
        binding: PyRef<'_, ActionBinding>,
        target_input: &str,
        inputs: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let request = BRegActionAvailabilityRequest::new(
            &binding.inner,
            target_input,
            json_object(py, inputs, "inputs")?,
        )
        .map_err(|error| invalid(py, error.to_string()))?;
        let binding = binding.inner.clone();
        let request = Arc::new(request);
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.action_availability(&binding, request.as_ref()))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (binding, inputs, idempotency_key, conditions=None))]
    fn invoke_action<'py>(
        &self,
        py: Python<'py>,
        binding: PyRef<'_, ActionBinding>,
        inputs: &Bound<'_, PyAny>,
        idempotency_key: &str,
        conditions: Option<PyRef<'_, ActionTargetConditions>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let inputs = json_object(py, inputs, "inputs")?;
        let request = BRegActionInvocationRequest::new(
            &binding.inner,
            inputs,
            conditions.as_ref().map(|value| &value.inner),
        )
        .map_err(|error| invalid(py, error.to_string()))?;
        let key = BRegIdempotencyKey::parse(idempotency_key)
            .map_err(|error| invalid(py, error.to_string()))?;
        let binding = binding.inner.clone();
        let request = Arc::new(request);
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.invoke_action(&binding, request.as_ref(), &key))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    #[pyo3(signature = (binding, inputs, idempotency_key, conditions=None))]
    fn prepare_action(
        &self,
        py: Python<'_>,
        binding: PyRef<'_, ActionBinding>,
        inputs: &Bound<'_, PyAny>,
        idempotency_key: &str,
        conditions: Option<PyRef<'_, ActionTargetConditions>>,
    ) -> PyResult<PreparedAction> {
        let inputs = json_object(py, inputs, "inputs")?;
        let request = BRegActionInvocationRequest::new(
            &binding.inner,
            inputs,
            conditions.as_ref().map(|value| &value.inner),
        )
        .map_err(|error| invalid(py, error.to_string()))?;
        let key = BRegIdempotencyKey::parse(idempotency_key)
            .map_err(|error| invalid(py, error.to_string()))?;
        self.inner
            .prepare_action(&binding.inner, &request, &key)
            .map(|inner| PreparedAction { inner })
            .map_err(|error| sdk_error(py, error))
    }

    fn recover_action(
        &self,
        py: Python<'_>,
        binding: PyRef<'_, ActionBinding>,
        prepared: PyRef<'_, PreparedAction>,
        inputs: &Bound<'_, PyAny>,
        idempotency_key: &str,
    ) -> PyResult<RecoveredAction> {
        let inputs = json_object(py, inputs, "inputs")?;
        let key = BRegIdempotencyKey::parse(idempotency_key)
            .map_err(|error| invalid(py, error.to_string()))?;
        self.inner
            .recover_action(&binding.inner, &prepared.inner, &inputs, &key)
            .map(|request| RecoveredAction {
                request: Arc::new(request),
                key,
            })
            .map_err(|error| sdk_error(py, error))
    }

    fn execute_recovered_action<'py>(
        &self,
        py: Python<'py>,
        binding: PyRef<'_, ActionBinding>,
        recovered: PyRef<'_, RecoveredAction>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let binding = binding.inner.clone();
        let request = Arc::clone(&recovered.request);
        let key = recovered.key.clone();
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.invoke_action(&binding, request.as_ref(), &key))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    fn execute_recovered_proposal_start(
        &self,
        py: Python<'_>,
        binding: PyRef<'_, ActionBinding>,
        recovered: PyRef<'_, RecoveredAction>,
    ) -> PyResult<Proposal> {
        let binding = binding.inner.clone();
        let request = Arc::clone(&recovered.request);
        let key = recovered.key.clone();
        let response = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.start_proposal(&binding, request.as_ref(), &key))
            })
            .map_err(|error| sdk_error(py, error))?;
        Ok(Proposal {
            response_etag: response
                .metadata
                .etag()
                .map(|etag| etag.as_str().to_owned()),
            inner: response.value,
        })
    }

    #[pyo3(signature = (binding, record_id, etag, idempotency_key, *, format="json"))]
    fn tombstone_record<'py>(
        &self,
        py: Python<'py>,
        binding: PyRef<'_, TombstoneBinding>,
        record_id: &str,
        etag: &str,
        idempotency_key: &str,
        format: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let record_id = uuid::Uuid::parse_str(record_id)
            .map_err(|_| invalid(py, "record_id must be a UUID"))?;
        let etag = BRegEtag::parse(etag)
            .map_err(|_| invalid(py, "etag must be a strong Base Registry Engine entity tag"))?;
        let key = BRegIdempotencyKey::parse(idempotency_key)
            .map_err(|error| invalid(py, error.to_string()))?;
        let binding = binding.inner.clone();
        let format = record_format(py, format)?;
        let value = py
            .detach(|| {
                self.runtime.block_on(
                    self.inner
                        .tombstone_record(&binding, record_id, &etag, &key, format),
                )
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    /// Return the snapshot and ordered results in the complete outcome's value.
    /// Each result has an operation, a record (recordId, revisionId as a decimal
    /// string, and domainData), and a sibling etag.
    #[pyo3(signature = (binding, items, idempotency_key, *, change_context=None, access_reason=None))]
    #[allow(clippy::too_many_arguments)]
    fn batch_records<'py>(
        &self,
        py: Python<'py>,
        binding: PyRef<'_, BatchBinding>,
        items: &Bound<'_, PyAny>,
        idempotency_key: &str,
        change_context: Option<&Bound<'_, PyAny>>,
        access_reason: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let access_reason = parse_access_reason(py, access_reason)?;
        let request = batch_request(py, &binding.inner, items, change_context)?;
        let key = BRegIdempotencyKey::parse(idempotency_key)
            .map_err(|error| invalid(py, error.to_string()))?;
        let binding = binding.inner.clone();
        let request = Arc::new(request);
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.batch_records_with_access_reason(
                        &binding,
                        request.as_ref(),
                        &key,
                        access_reason.as_ref(),
                    ))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    /// Announce one whole input and open a durable ingestion run for it. The
    /// run request names the access profile, which the client selects for the
    /// exchange.
    #[pyo3(signature = (record_route, request, *, access_reason=None))]
    fn create_ingestion_run<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        request: &Bound<'_, PyAny>,
        access_reason: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let access_reason = parse_access_reason(py, access_reason)?;
        let request = Arc::new(ingestion_run_request(py, request)?);
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.create_ingestion_run_with_access_reason(
                        record_route,
                        request.as_ref(),
                        access_reason.as_ref(),
                    ))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    /// Read one bounded page of ingestion runs for one record route.
    #[pyo3(signature = (record_route, *, limit=None, cursor=None, status=None, input_digest=None, access_profile=None, access_reason=None))]
    #[allow(clippy::too_many_arguments)]
    fn list_ingestion_runs<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        limit: Option<u32>,
        cursor: Option<String>,
        status: Option<String>,
        input_digest: Option<String>,
        access_profile: Option<String>,
        access_reason: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let access_reason = parse_access_reason(py, access_reason)?;
        let query =
            ingestion_run_list_query(py, limit, cursor, status, input_digest, access_profile)?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.list_ingestion_runs_with_access_reason(
                        record_route,
                        &query,
                        access_reason.as_ref(),
                    ))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    /// Read the current durable state of one ingestion run.
    #[pyo3(signature = (record_route, run_id, access_profile=None, *, access_reason=None))]
    fn read_ingestion_run<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        run_id: &str,
        access_profile: Option<&str>,
        access_reason: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let access_reason = parse_access_reason(py, access_reason)?;
        let run_id = ingestion_run_identifier(py, run_id)?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.read_ingestion_run_with_access_reason(
                        record_route,
                        run_id,
                        access_profile,
                        access_reason.as_ref(),
                    ))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    /// Submit one bounded chunk of an open ingestion run under the run's
    /// access profile. A resubmitted chunk replays its retained receipt
    /// instead of executing twice. The outcome's value contains both run and
    /// receipt, with batch results in receipt.batch.results.
    #[pyo3(signature = (record_route, run_id, chunk, profile_id, *, access_reason=None))]
    #[allow(clippy::too_many_arguments)]
    fn submit_ingestion_chunk<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        run_id: &str,
        chunk: PyRef<'_, IngestionChunk>,
        profile_id: &str,
        access_reason: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let access_reason = parse_access_reason(py, access_reason)?;
        let run_id = ingestion_run_identifier(py, run_id)?;
        let chunk = Arc::clone(&chunk.inner);
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.submit_ingestion_chunk_with_access_reason(
                        record_route,
                        run_id,
                        chunk.as_ref(),
                        profile_id,
                        access_reason.as_ref(),
                    ))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    /// Cancel an open ingestion run. Committed chunks stay committed.
    #[pyo3(signature = (record_route, run_id, access_profile=None, *, access_reason=None))]
    fn cancel_ingestion_run<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        run_id: &str,
        access_profile: Option<&str>,
        access_reason: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let access_reason = parse_access_reason(py, access_reason)?;
        let run_id = ingestion_run_identifier(py, run_id)?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.cancel_ingestion_run_with_access_reason(
                        record_route,
                        run_id,
                        access_profile,
                        access_reason.as_ref(),
                    ))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }

    /// Read the retained receipt of one committed chunk under the run's
    /// access profile. The outcome's value is the receipt itself, with batch
    /// results in batch.results. An erased receipt answers with the
    /// `ingestion.receipt-erased` problem instead.
    #[pyo3(signature = (record_route, run_id, chunk_index, profile_id, *, access_reason=None))]
    #[allow(clippy::too_many_arguments)]
    fn ingestion_chunk_receipt<'py>(
        &self,
        py: Python<'py>,
        record_route: &str,
        run_id: &str,
        chunk_index: u64,
        profile_id: &str,
        access_reason: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let access_reason = parse_access_reason(py, access_reason)?;
        let run_id = ingestion_run_identifier(py, run_id)?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.ingestion_chunk_receipt_with_access_reason(
                        record_route,
                        run_id,
                        chunk_index,
                        profile_id,
                        access_reason.as_ref(),
                    ))
            })
            .map_err(|error| sdk_error(py, error))?;
        complete_value(py, &value.value, &value.metadata)
    }
}

/// Synchronous wrapper over the canonical shared OAuth provider.
#[pyclass(name = "PrivateKeyJwt", module = "registry_breg_client")]
struct PrivateKeyJwtBinding {
    inner: breg_client_sdk::PrivateKeyJwt,
    runtime: tokio::runtime::Runtime,
}

#[pymethods]
impl PrivateKeyJwtBinding {
    #[new]
    fn new(py: Python<'_>, config: &Bound<'_, PyAny>) -> PyResult<Self> {
        let outer = PyDict::new(py);
        outer.set_item("private_key_jwt", config)?;
        let (value, roots) = authorization_from_python(Some(outer.as_any()))
            .map_err(|error| conversion_error(py, "configuration", error))?;
        let inner = convert::private_key_jwt(&value["private_key_jwt"], roots)
            .map_err(|error| config_error(py, error))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| PyRuntimeError::new_err("the token runtime could not be created"))?;
        Ok(Self { inner, runtime })
    }

    fn exchange(&self, py: Python<'_>, subject_token: &str) -> PyResult<String> {
        let token = py
            .detach(|| self.runtime.block_on(self.inner.exchange(subject_token)))
            .map_err(|error| token_error(py, error))?;
        Self::bearer_value(token)
    }

    fn bearer_token(&self, py: Python<'_>) -> PyResult<String> {
        use breg_client_sdk::TokenProvider;
        let token = py
            .detach(|| self.runtime.block_on(self.inner.bearer_token()))
            .map_err(|error| token_error(py, error))?;
        Self::bearer_value(token)
    }
}

impl PrivateKeyJwtBinding {
    fn bearer_value(token: breg_client_sdk::BearerToken) -> PyResult<String> {
        let header = token.authorization_header_value();
        header
            .to_str()
            .ok()
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(str::to_owned)
            .ok_or_else(|| PyRuntimeError::new_err("the issued credential is invalid"))
    }
}

#[pymodule]
fn registry_breg_client(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<BaseRegistryClient>()?;
    module.add_class::<PrivateKeyJwtBinding>()?;
    module.add_class::<Metadata>()?;
    module.add_class::<CreateBinding>()?;
    module.add_class::<PatchBinding>()?;
    module.add_class::<ActionBinding>()?;
    module.add_class::<IngestionChunk>()?;
    module.add_class::<IngestionPrefixDigest>()?;
    module.add_class::<TombstoneBinding>()?;
    module.add_class::<BatchBinding>()?;
    module.add_class::<ActionTargetConditions>()?;
    module.add_class::<PreparedCreate>()?;
    module.add_class::<PreparedAction>()?;
    module.add_class::<Proposal>()?;
    module.add_class::<PreparedProposal>()?;
    module.add_class::<ProposalCollection>()?;
    module.add_class::<ProposalGetBinding>()?;
    module.add_class::<ProposalReviewBinding>()?;
    module.add_class::<ProposalPage>()?;
    module.add_class::<RecoveredCreate>()?;
    module.add_class::<RecoveredAction>()?;
    module.add(
        "BaseRegistryClientError",
        module.py().get_type::<BaseRegistryClientError>(),
    )?;
    module.add_function(pyo3::wrap_pyfunction!(encode_ingestion_chunk, module)?)?;
    module.add_function(pyo3::wrap_pyfunction!(verify_hook_delivery, module)?)?;
    module.add_function(pyo3::wrap_pyfunction!(event_record_view, module)?)?;
    module.add(
        "STATISTICS_TOTAL_TABLE",
        breg_client_sdk::STATISTICS_TOTAL_TABLE,
    )?;
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unexpected_proposal_message_outcome_is_a_protocol_error() {
        Python::attach(|py| {
            let Err(error) = proposal_message_result(
                py,
                breg_client_sdk::BRegProposalMessageOutcome::NoContent,
                None,
            ) else {
                panic!("a Proposal-only conversion must reject NoContent");
            };
            assert!(error.is_instance_of::<BaseRegistryClientError>(py));
            let kind: String = error.value(py).getattr("kind").unwrap().extract().unwrap();
            assert_eq!(kind, "protocol");
            let outcome_unknown: bool = error
                .value(py)
                .getattr("outcome_unknown")
                .unwrap()
                .extract()
                .unwrap();
            assert!(outcome_unknown);
        });
    }
}

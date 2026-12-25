// SPDX-License-Identifier: Apache-2.0
//! Synchronous Python binding for the canonical Registry Coordinator client.

#![deny(unsafe_code)]

use std::time::Duration;

use coordinator_client_sdk::{
    BearerToken, CoordinatorClient as RustClient, CoordinatorClientConfig,
    CoordinatorClientError as RustClientError, CoordinatorComplete, CoordinatorProtocolFailure,
    CoordinatorReason, DateTime, ExpectedCancel, ExpectedRetry, OperatorReference, ProposalTurn,
    RanOut, RunCountQuery, RunListOrder, RunListQuery, RunListState, StartRunRequest, Utc, Uuid,
};
use pyo3::{
    exceptions::{PyException, PyRuntimeError},
    prelude::*,
    types::{PyBool, PyDict},
};
use serde::{de::DeserializeOwned, Serialize};
use url::Url;

mod convert;

use convert::{python_to_json, serialize_to_python};

pyo3::create_exception!(
    registry_coordinator_client,
    CoordinatorClientError,
    PyException,
    "A stable, value-free Registry Coordinator client failure."
);

#[derive(Default)]
struct MappedError {
    kind: &'static str,
    message: &'static str,
    code: Option<String>,
    status: Option<u16>,
    transport_kind: Option<String>,
    protocol_failure: Option<&'static str>,
    outcome_unknown: bool,
}

fn to_py_err(py: Python<'_>, mapped: MappedError) -> PyErr {
    let error = CoordinatorClientError::new_err(mapped.message);
    let instance = error.value(py);
    instance
        .setattr("kind", mapped.kind)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("code", mapped.code)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("status", mapped.status)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("transport_kind", mapped.transport_kind)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("protocol_failure", mapped.protocol_failure)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("outcome_unknown", mapped.outcome_unknown)
        .expect("fresh exception accepts attributes");
    error
}

fn binding_error(py: Python<'_>, kind: &'static str, message: &'static str) -> PyErr {
    to_py_err(
        py,
        MappedError {
            kind,
            message,
            ..MappedError::default()
        },
    )
}

fn client_error(py: Python<'_>, error: RustClientError) -> PyErr {
    let outcome_unknown = error.is_outcome_unknown();
    let mut mapped = match error {
        RustClientError::Configuration { .. } => MappedError {
            kind: "configuration",
            message: "Coordinator client configuration is invalid",
            ..MappedError::default()
        },
        RustClientError::InvalidRequest { .. } => MappedError {
            kind: "invalid-request",
            message: "Coordinator client arguments are invalid",
            ..MappedError::default()
        },
        RustClientError::Transport { kind } => MappedError {
            kind: "transport",
            message: "Registry Coordinator exchange did not complete",
            transport_kind: Some(kind.kind().to_owned()),
            ..MappedError::default()
        },
        RustClientError::Problem { status, code } => MappedError {
            kind: "problem",
            message: "Registry Coordinator refused the request",
            code: Some(code),
            status: Some(status),
            ..MappedError::default()
        },
        RustClientError::DevelopmentPeer => MappedError {
            kind: "development-peer",
            message: "the peer declared the development posture; a production runtime refuses its responses",
            ..MappedError::default()
        },
        RustClientError::Protocol { status, failure } => MappedError {
            kind: "protocol",
            message: failure.message(),
            status: Some(status),
            protocol_failure: Some(protocol_failure(failure)),
            ..MappedError::default()
        },
        _ => MappedError {
            kind: "protocol",
            message: "Registry Coordinator client failed",
            ..MappedError::default()
        },
    };
    mapped.outcome_unknown = outcome_unknown;
    to_py_err(py, mapped)
}

fn protocol_failure(failure: CoordinatorProtocolFailure) -> &'static str {
    match failure {
        CoordinatorProtocolFailure::HeaderBounds => "header-bounds",
        CoordinatorProtocolFailure::MediaType => "media-type",
        CoordinatorProtocolFailure::Body => "body",
        CoordinatorProtocolFailure::Problem => "problem",
        CoordinatorProtocolFailure::Status => "status",
        CoordinatorProtocolFailure::CaseReferenceUnanswered => "case-reference-unanswered",
        _ => "protocol",
    }
}

fn invalid_arguments(py: Python<'_>) -> PyErr {
    binding_error(
        py,
        "invalid-request",
        "Coordinator client arguments are invalid",
    )
}

fn input<T: DeserializeOwned>(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<T> {
    let value = python_to_json(value).map_err(|error| {
        let _ = error.message();
        invalid_arguments(py)
    })?;
    serde_json::from_value(value).map_err(|_| invalid_arguments(py))
}

fn bearer(py: Python<'_>, value: &str) -> PyResult<BearerToken> {
    BearerToken::new(value.to_owned())
        .map_err(|_| binding_error(py, "invalid-request", "the bearer token is invalid"))
}

/// Accept the UUID text forms supported by the runtime and the Rust client.
fn parse_run_id(py: Python<'_>, value: &str) -> PyResult<Uuid> {
    Uuid::parse_str(value)
        .map_err(|_| binding_error(py, "invalid-request", "the run identifier is invalid"))
}

fn invalid_configuration(py: Python<'_>) -> PyErr {
    binding_error(
        py,
        "configuration",
        "Coordinator client configuration is invalid",
    )
}

/// The retry ceiling as a Python integer. Only an `int` in the `u8` range
/// reaches the client, which refuses one above its own bound; a `bool` is not
/// a count.
fn mutation_retries(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<u8> {
    if value.is_instance_of::<PyBool>() {
        return Err(invalid_configuration(py));
    }
    value.extract::<u8>().map_err(|_| invalid_configuration(py))
}

/// The list limit as a Python integer. Only an `int` in the `u32` range
/// reaches the client, which refuses one outside `1..=100`; a `bool` is not a
/// count.
fn list_limit(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<u32> {
    if value.is_instance_of::<PyBool>() {
        return Err(invalid_arguments(py));
    }
    value.extract::<u32>().map_err(|_| invalid_arguments(py))
}

/// A reminder visit as a Python integer. Only an `int` in the `u16` range
/// reaches the client, which refuses one outside `1..=256`; a `bool` is not a
/// count.
fn reminder_visit(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<u16> {
    if value.is_instance_of::<PyBool>() {
        return Err(invalid_arguments(py));
    }
    value.extract::<u16>().map_err(|_| invalid_arguments(py))
}

/// An office's reference in the operator reference syntax, refused before a
/// request is sent when it is outside that syntax.
fn reference(py: Python<'_>, value: &str) -> PyResult<OperatorReference> {
    OperatorReference::parse(value).map_err(|_| invalid_arguments(py))
}

/// A list flag as a Python `bool`. Any other type, an `int` included, is
/// refused before a request is sent.
fn exact_bool(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<bool> {
    if value.is_instance_of::<PyBool>() {
        value.extract::<bool>()
    } else {
        Err(invalid_arguments(py))
    }
}

fn list_state(py: Python<'_>, value: &str) -> PyResult<RunListState> {
    match value {
        "running" => Ok(RunListState::Running),
        "finished" => Ok(RunListState::Finished),
        "failed" => Ok(RunListState::Failed),
        "cancelled" => Ok(RunListState::Cancelled),
        "cancelled-after-effect" => Ok(RunListState::CancelledAfterEffect),
        "expired" => Ok(RunListState::Expired),
        "attention" => Ok(RunListState::Attention),
        "cancel-requested" => Ok(RunListState::CancelRequested),
        _ => Err(invalid_arguments(py)),
    }
}

fn list_turn(py: Python<'_>, value: &str) -> PyResult<ProposalTurn> {
    match value {
        "party" => Ok(ProposalTurn::Party),
        "official" => Ok(ProposalTurn::Official),
        "nobody" => Ok(ProposalTurn::Nobody),
        _ => Err(invalid_arguments(py)),
    }
}

fn list_order(py: Python<'_>, value: &str) -> PyResult<RunListOrder> {
    match value {
        "admitted" => Ok(RunListOrder::Admitted),
        "deadline" => Ok(RunListOrder::Deadline),
        _ => Err(invalid_arguments(py)),
    }
}

fn list_ran_out(py: Python<'_>, value: &str) -> PyResult<RanOut> {
    match value {
        "wait" => Ok(RanOut::Wait),
        "case" => Ok(RanOut::Case),
        _ => Err(invalid_arguments(py)),
    }
}

/// A list flag that only narrows. `False` and `None` leave the filter out.
fn list_flag(py: Python<'_>, value: Option<&Bound<'_, PyAny>>) -> PyResult<bool> {
    value.map_or(Ok(false), |value| exact_bool(py, value))
}

/// An RFC 3339 time, refused before a request is sent when it is not one.
fn rfc3339(py: Python<'_>, value: &str) -> PyResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|time| time.with_timezone(&Utc))
        .map_err(|_| invalid_arguments(py))
}

/// A timeout as a Python number of seconds. Only a finite non-negative `int`
/// or `float` reaches the client, which refuses zero; a `bool` is not a
/// duration.
fn duration(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<Duration> {
    let invalid = || {
        binding_error(
            py,
            "configuration",
            "client timeouts must be finite non-negative seconds",
        )
    };
    if value.is_instance_of::<PyBool>() {
        return Err(invalid());
    }
    let seconds = value.extract::<f64>().map_err(|_| invalid())?;
    Duration::try_from_secs_f64(seconds).map_err(|_| invalid())
}

/// The response body bound as a Python integer. Only an `int` in the `u64`
/// range reaches the client, which refuses one outside its own bounds; a
/// `bool` is not a count.
fn response_bytes(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<u64> {
    if value.is_instance_of::<PyBool>() {
        return Err(invalid_configuration(py));
    }
    value
        .extract::<u64>()
        .map_err(|_| invalid_configuration(py))
}

fn complete<'py, T: Serialize>(
    py: Python<'py>,
    result: Result<CoordinatorComplete<T>, RustClientError>,
) -> PyResult<Bound<'py, PyAny>> {
    let complete = result.map_err(|error| client_error(py, error))?;
    // The service has answered, so a mutation may already have taken effect:
    // an answer this binding cannot convert leaves the outcome unknown.
    let converted = serialize_to_python(py, &complete.value).map_err(|_| {
        to_py_err(
            py,
            MappedError {
                kind: "protocol",
                message: "Registry Coordinator client failed",
                outcome_unknown: true,
                ..MappedError::default()
            },
        )
    })?;
    let value = PyDict::new(py);
    value.set_item("kind", "complete")?;
    value.set_item("value", converted)?;
    Ok(value.into_any())
}

#[pyclass(name = "CoordinatorClient", module = "registry_coordinator_client")]
struct CoordinatorClient {
    inner: RustClient,
    runtime: tokio::runtime::Runtime,
}

#[pymethods]
impl CoordinatorClient {
    #[new]
    #[pyo3(signature = (base_url, attempt_timeout_seconds=None, connect_timeout_seconds=None, maximum_response_bytes=None, user_agent=None, trusted_root_certificates=None, maximum_mutation_retries=None, refuse_development_peer=false))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        py: Python<'_>,
        base_url: &str,
        attempt_timeout_seconds: Option<&Bound<'_, PyAny>>,
        connect_timeout_seconds: Option<&Bound<'_, PyAny>>,
        maximum_response_bytes: Option<&Bound<'_, PyAny>>,
        user_agent: Option<String>,
        trusted_root_certificates: Option<Vec<u8>>,
        maximum_mutation_retries: Option<&Bound<'_, PyAny>>,
        refuse_development_peer: bool,
    ) -> PyResult<Self> {
        let base_url = Url::parse(base_url).map_err(|_| invalid_configuration(py))?;
        let peer_policy = if refuse_development_peer {
            coordinator_client_sdk::PeerPolicy::RefuseDevelopmentPeer
        } else {
            coordinator_client_sdk::PeerPolicy::AcceptDevelopmentPeer
        };
        let mut config = CoordinatorClientConfig::new(base_url, peer_policy);
        if let Some(value) = attempt_timeout_seconds {
            config = config.with_attempt_timeout(duration(py, value)?);
        }
        if let Some(value) = connect_timeout_seconds {
            config = config.with_connect_timeout(duration(py, value)?);
        }
        if let Some(value) = maximum_response_bytes {
            config = config.with_maximum_response_bytes(response_bytes(py, value)?);
        }
        if let Some(value) = user_agent {
            config = config.with_user_agent(value);
        }
        if let Some(value) = trusted_root_certificates {
            config = config.with_trusted_root_certificates(value);
        }
        if let Some(value) = maximum_mutation_retries {
            config = config.with_maximum_mutation_retries(mutation_retries(py, value)?);
        }
        let inner = py
            .detach(|| RustClient::new(config))
            .map_err(|error| client_error(py, error))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| {
                PyRuntimeError::new_err("the client's internal runtime could not start")
            })?;
        Ok(Self { inner, runtime })
    }

    fn start<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        idempotency_key: &str,
        request: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let request: StartRunRequest = input(py, request)?;
        complete(
            py,
            py.detach(|| {
                self.runtime
                    .block_on(self.inner.start(&token, idempotency_key, &request))
            }),
        )
    }

    fn workflow<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        workflow: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        complete(
            py,
            py.detach(|| self.runtime.block_on(self.inner.workflow(&token, workflow))),
        )
    }

    fn status<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        run_id: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let run = parse_run_id(py, run_id)?;
        complete(
            py,
            py.detach(|| self.runtime.block_on(self.inner.status(&token, run))),
        )
    }

    fn inspect<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        run_id: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let run = parse_run_id(py, run_id)?;
        complete(
            py,
            py.detach(|| self.runtime.block_on(self.inner.inspect(&token, run))),
        )
    }

    #[pyo3(signature = (token, run_id, limit, cursor=None))]
    fn history<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        run_id: &str,
        limit: &Bound<'_, PyAny>,
        cursor: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let run = parse_run_id(py, run_id)?;
        let limit = list_limit(py, limit)?;
        complete(
            py,
            py.detach(|| {
                self.runtime
                    .block_on(self.inner.history(&token, run, limit, cursor))
            }),
        )
    }

    fn reconcile<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        run_id: &str,
        reason: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let run = parse_run_id(py, run_id)?;
        let reason: CoordinatorReason = input(py, reason)?;
        complete(
            py,
            py.detach(|| {
                self.runtime
                    .block_on(self.inner.reconcile(&token, run, &reason))
            }),
        )
    }

    #[pyo3(signature = (token, workflow=None, deadline_before=None, wait_ends_before=None, ran_out_after=None, ran_out_before=None))]
    #[allow(clippy::too_many_arguments)]
    fn counts<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        workflow: Option<&str>,
        deadline_before: Option<&str>,
        wait_ends_before: Option<&str>,
        ran_out_after: Option<&str>,
        ran_out_before: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let mut query = RunCountQuery::new();
        // The client checks the name before sending.
        query.workflow = workflow.map(str::to_owned);
        query.deadline_before = deadline_before
            .map(|value| rfc3339(py, value))
            .transpose()?;
        query.wait_ends_before = wait_ends_before
            .map(|value| rfc3339(py, value))
            .transpose()?;
        query.ran_out_after = ran_out_after.map(|value| rfc3339(py, value)).transpose()?;
        query.ran_out_before = ran_out_before.map(|value| rfc3339(py, value)).transpose()?;
        complete(
            py,
            py.detach(|| self.runtime.block_on(self.inner.counts(&token, &query))),
        )
    }

    #[pyo3(signature = (token, limit, cursor=None, state=None, attention=None, proposal=None, turn=None, outcome=None, office=None, unknown_reminders=None, workflow=None, workflow_revision=None, step=None, failure_code=None, uncertain=None, current=None, waiting=None, deadline_before=None, wait_ends_before=None, open_work=None, order=None, ran_out=None, ran_out_step=None, ran_out_after=None, ran_out_before=None, rejected_reminders=None, retry_reminders=None, case_reference=None))]
    #[allow(clippy::too_many_arguments)]
    fn list<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        limit: &Bound<'_, PyAny>,
        cursor: Option<&str>,
        state: Option<&str>,
        attention: Option<&Bound<'_, PyAny>>,
        proposal: Option<&str>,
        turn: Option<&str>,
        outcome: Option<&str>,
        office: Option<&str>,
        unknown_reminders: Option<&Bound<'_, PyAny>>,
        workflow: Option<&str>,
        workflow_revision: Option<&str>,
        step: Option<&str>,
        failure_code: Option<&str>,
        uncertain: Option<&Bound<'_, PyAny>>,
        current: Option<&Bound<'_, PyAny>>,
        waiting: Option<&Bound<'_, PyAny>>,
        deadline_before: Option<&str>,
        wait_ends_before: Option<&str>,
        open_work: Option<&Bound<'_, PyAny>>,
        order: Option<&str>,
        ran_out: Option<&str>,
        ran_out_step: Option<&str>,
        ran_out_after: Option<&str>,
        ran_out_before: Option<&str>,
        rejected_reminders: Option<&Bound<'_, PyAny>>,
        retry_reminders: Option<&Bound<'_, PyAny>>,
        case_reference: Option<&str>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let limit = list_limit(py, limit)?;
        let mut query = RunListQuery::new(limit);
        query.cursor = cursor.map(str::to_owned);
        query.state = state.map(|value| list_state(py, value)).transpose()?;
        query.attention = attention.map(|value| exact_bool(py, value)).transpose()?;
        query.proposal = proposal
            .map(|value| Uuid::parse_str(value).map_err(|_| invalid_arguments(py)))
            .transpose()?;
        query.turn = turn.map(|value| list_turn(py, value)).transpose()?;
        // The client checks names and the revision before sending.
        query.outcome = outcome.map(str::to_owned);
        query.office = office.map(str::to_owned);
        query.unknown_reminders = list_flag(py, unknown_reminders)?;
        query.rejected_reminders = list_flag(py, rejected_reminders)?;
        query.retry_reminders = list_flag(py, retry_reminders)?;
        query.workflow = workflow.map(str::to_owned);
        query.case_reference = case_reference.map(Into::into);
        query.workflow_revision = workflow_revision.map(str::to_owned);
        query.step = step.map(str::to_owned);
        query.failure_code = failure_code.map(str::to_owned);
        query.uncertain = uncertain.map(|value| exact_bool(py, value)).transpose()?;
        query.current = list_flag(py, current)?;
        query.waiting = list_flag(py, waiting)?;
        query.deadline_before = deadline_before
            .map(|value| rfc3339(py, value))
            .transpose()?;
        query.wait_ends_before = wait_ends_before
            .map(|value| rfc3339(py, value))
            .transpose()?;
        query.ran_out_after = ran_out_after.map(|value| rfc3339(py, value)).transpose()?;
        query.ran_out_before = ran_out_before.map(|value| rfc3339(py, value)).transpose()?;
        query.ran_out = ran_out.map(|value| list_ran_out(py, value)).transpose()?;
        query.ran_out_step = ran_out_step.map(str::to_owned);
        query.open_work = list_flag(py, open_work)?;
        query.order = order
            .map(|value| list_order(py, value))
            .transpose()?
            .unwrap_or_default();
        complete(
            py,
            py.detach(|| self.runtime.block_on(self.inner.list_page(&token, &query))),
        )
    }

    fn retry_same<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        run_id: &str,
        reason: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let run = parse_run_id(py, run_id)?;
        let reason: CoordinatorReason = input(py, reason)?;
        complete(
            py,
            py.detach(|| {
                self.runtime
                    .block_on(self.inner.retry_same(&token, run, &reason))
            }),
        )
    }

    fn retry_same_if<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        run_id: &str,
        reason: &Bound<'_, PyAny>,
        expected: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let run = parse_run_id(py, run_id)?;
        let reason: CoordinatorReason = input(py, reason)?;
        let expected: ExpectedRetry = input(py, expected)?;
        complete(
            py,
            py.detach(|| {
                self.runtime
                    .block_on(self.inner.retry_same_if(&token, run, &reason, &expected))
            }),
        )
    }

    fn cancel<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        run_id: &str,
        reason: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let run = parse_run_id(py, run_id)?;
        let reason: CoordinatorReason = input(py, reason)?;
        complete(
            py,
            py.detach(|| {
                self.runtime
                    .block_on(self.inner.cancel(&token, run, &reason))
            }),
        )
    }

    fn cancel_if<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        run_id: &str,
        reason: &Bound<'_, PyAny>,
        expected: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let run = parse_run_id(py, run_id)?;
        let reason: CoordinatorReason = input(py, reason)?;
        let expected: ExpectedCancel = input(py, expected)?;
        complete(
            py,
            py.detach(|| {
                self.runtime
                    .block_on(self.inner.cancel_if(&token, run, &reason, &expected))
            }),
        )
    }

    fn reconcile_reminder<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        run_id: &str,
        step: &str,
        visit: &Bound<'_, PyAny>,
        reason: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let run = parse_run_id(py, run_id)?;
        let visit = reminder_visit(py, visit)?;
        let reason: CoordinatorReason = input(py, reason)?;
        complete(
            py,
            py.detach(|| {
                self.runtime.block_on(
                    self.inner
                        .reconcile_reminder(&token, run, step, visit, &reason),
                )
            }),
        )
    }

    fn settle_reminder<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        run_id: &str,
        step: &str,
        visit: &Bound<'_, PyAny>,
        operator_reference: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let run = parse_run_id(py, run_id)?;
        let visit = reminder_visit(py, visit)?;
        let settlement = reference(py, operator_reference)?;
        complete(
            py,
            py.detach(|| {
                self.runtime.block_on(self.inner.settle_reminder(
                    &token,
                    run,
                    step,
                    visit,
                    &settlement,
                ))
            }),
        )
    }

    fn resolve_follow_up<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        run_id: &str,
        operator_reference: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let run = parse_run_id(py, run_id)?;
        let office = reference(py, operator_reference)?;
        complete(
            py,
            py.detach(|| {
                self.runtime
                    .block_on(self.inner.resolve_follow_up(&token, run, &office))
            }),
        )
    }

    fn confirm_follow_up<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        run_id: &str,
        reason_code: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let run = parse_run_id(py, run_id)?;
        let reason = reason_code.parse().map_err(|_| invalid_arguments(py))?;
        complete(
            py,
            py.detach(|| {
                self.runtime
                    .block_on(self.inner.confirm_follow_up(&token, run, reason))
            }),
        )
    }

    fn accept_late_decision<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        run_id: &str,
        operator_reference: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let run = parse_run_id(py, run_id)?;
        let office = reference(py, operator_reference)?;
        complete(
            py,
            py.detach(|| {
                self.runtime
                    .block_on(self.inner.accept_late_decision(&token, run, &office))
            }),
        )
    }

    fn resolve_late_decision<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        run_id: &str,
        outcome_reference: &str,
        notice_reference: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let run = parse_run_id(py, run_id)?;
        let outcome = reference(py, outcome_reference)?;
        let notice = reference(py, notice_reference)?;
        complete(
            py,
            py.detach(|| {
                self.runtime.block_on(
                    self.inner
                        .resolve_late_decision(&token, run, &outcome, &notice),
                )
            }),
        )
    }
}

#[pymodule]
fn registry_coordinator_client(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<CoordinatorClient>()?;
    module.add(
        "CoordinatorClientError",
        module.py().get_type::<CoordinatorClientError>(),
    )?;
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer the binding cannot turn into Python values.
    struct Unconvertible;

    impl Serialize for Unconvertible {
        fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("unconvertible"))
        }
    }

    #[test]
    fn an_answer_the_binding_cannot_convert_is_a_protocol_failure_with_an_unknown_outcome() {
        Python::attach(|py| {
            let error = complete(
                py,
                Ok(CoordinatorComplete {
                    value: Unconvertible,
                }),
            )
            .expect_err("an unconvertible answer is refused");
            assert!(error.is_instance_of::<CoordinatorClientError>(py));
            let error = error.value(py);
            let attribute = |name: &str| error.getattr(name).expect("the attribute is set");
            assert_eq!(attribute("kind").extract::<String>().unwrap(), "protocol");
            assert!(attribute("outcome_unknown").extract::<bool>().unwrap());
            assert_eq!(error.to_string(), "Registry Coordinator client failed");
        });
    }
}

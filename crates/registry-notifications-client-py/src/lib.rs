// SPDX-License-Identifier: Apache-2.0
//! Synchronous Python binding for the canonical Registry Notifications client.

#![deny(unsafe_code)]

use std::time::Duration;

use notifications_client_sdk::{
    BearerToken, NotificationsClient as RustClient, NotificationsClientConfig,
    NotificationsClientError as RustClientError, NotificationsComplete,
    NotificationsProtocolFailure, ProblemCode, SubmitMessageRequest, TemplatePreviewRequest,
};
use pyo3::{
    exceptions::{PyException, PyRuntimeError},
    prelude::*,
    types::{PyBool, PyDict, PyFloat, PyInt},
};
use serde::{de::DeserializeOwned, Serialize};
use url::Url;

mod convert;

use convert::{python_to_json, serialize_to_python};

pyo3::create_exception!(
    registry_notifications_client,
    NotificationsClientError,
    PyException,
    "A stable, value-free Registry Notifications client failure."
);

#[derive(Default)]
struct MappedError {
    kind: &'static str,
    message: String,
    code: Option<&'static str>,
    title: Option<&'static str>,
    detail: Option<&'static str>,
    status: Option<u16>,
    trace_id: Option<String>,
    retry_after_seconds: Option<u64>,
    transport_kind: Option<String>,
    protocol_failure: Option<&'static str>,
    outcome_unknown: bool,
}

fn to_py_err(py: Python<'_>, mapped: MappedError) -> PyErr {
    let error = NotificationsClientError::new_err(mapped.message);
    let instance = error.value(py);
    instance
        .setattr("kind", mapped.kind)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("code", mapped.code)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("title", mapped.title)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("detail", mapped.detail)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("status", mapped.status)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("trace_id", mapped.trace_id)
        .expect("fresh exception accepts attributes");
    instance
        .setattr("retry_after_seconds", mapped.retry_after_seconds)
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
            message: message.to_owned(),
            ..MappedError::default()
        },
    )
}

fn client_error(py: Python<'_>, error: RustClientError) -> PyErr {
    let outcome_unknown = error.is_outcome_unknown();
    let mut mapped = match error {
        RustClientError::Configuration { .. } => MappedError {
            kind: "configuration",
            message: "Notifications client configuration is invalid".to_owned(),
            ..MappedError::default()
        },
        RustClientError::InvalidRequest { .. } => MappedError {
            kind: "invalid-request",
            message: "Notifications client arguments are invalid".to_owned(),
            ..MappedError::default()
        },
        RustClientError::Transport { kind } => MappedError {
            kind: "transport",
            message: "Registry Notifications exchange did not complete".to_owned(),
            transport_kind: Some(kind.kind().to_owned()),
            ..MappedError::default()
        },
        RustClientError::Problem {
            status,
            code,
            trace_id,
            retry_after_seconds,
        } => MappedError {
            kind: "problem",
            message: code.detail().to_owned(),
            code: Some(code.code()),
            title: Some(code.title()),
            detail: Some(code.detail()),
            status: Some(status),
            trace_id,
            retry_after_seconds,
            ..MappedError::default()
        },
        RustClientError::DevelopmentPeer => MappedError {
            kind: "development-peer",
            message: RustClientError::DevelopmentPeer.to_string(),
            ..MappedError::default()
        },
        RustClientError::Protocol {
            status,
            failure,
            trace_id,
        } => MappedError {
            kind: "protocol",
            message: "Registry Notifications returned an invalid response".to_owned(),
            status: Some(status),
            trace_id,
            protocol_failure: Some(protocol_failure(failure)),
            ..MappedError::default()
        },
        _ => MappedError {
            kind: "protocol",
            message: "Registry Notifications client failed".to_owned(),
            ..MappedError::default()
        },
    };
    mapped.outcome_unknown = outcome_unknown;
    to_py_err(py, mapped)
}

fn protocol_failure(failure: NotificationsProtocolFailure) -> &'static str {
    match failure {
        NotificationsProtocolFailure::HeaderBounds => "header-bounds",
        NotificationsProtocolFailure::TraceContext => "trace-context",
        NotificationsProtocolFailure::MediaType => "media-type",
        NotificationsProtocolFailure::Body => "body",
        NotificationsProtocolFailure::Problem => "problem",
        NotificationsProtocolFailure::Status => "status",
        _ => "protocol",
    }
}

fn input<T: DeserializeOwned>(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<T> {
    let value = python_to_json(value).map_err(|error| {
        let _ = error.message();
        binding_error(
            py,
            "invalid-request",
            "Notifications client arguments are invalid",
        )
    })?;
    serde_json::from_value(value).map_err(|_may_quote_input| {
        binding_error(
            py,
            "invalid-request",
            "Notifications client arguments are invalid",
        )
    })
}

fn bearer(py: Python<'_>, value: &str) -> PyResult<BearerToken> {
    BearerToken::new(value.to_owned())
        .map_err(|_| binding_error(py, "invalid-request", "the bearer token is invalid"))
}

/// The retry ceiling as a Python integer. Only an `int` in the `u8` range
/// reaches the client, which refuses one above its own bound; a `bool` is not
/// a count.
fn mutation_retries(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<u8> {
    let invalid = || {
        binding_error(
            py,
            "configuration",
            "Notifications client configuration is invalid",
        )
    };
    if value.is_instance_of::<PyBool>() {
        return Err(invalid());
    }
    value.extract::<u8>().map_err(|_| invalid())
}

/// A timeout as a Python number of seconds. Only a finite non-negative `int`
/// or `float` reaches the client, which refuses zero; a `bool` is not a
/// duration.
fn duration(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<Duration> {
    if value.is_exact_instance_of::<PyFloat>() {
        let seconds = value.extract::<f64>().map_err(|_| {
            binding_error(
                py,
                "configuration",
                "Notifications client configuration is invalid",
            )
        })?;
        Duration::try_from_secs_f64(seconds).map_err(|_| {
            binding_error(
                py,
                "configuration",
                "client timeouts must be finite non-negative seconds",
            )
        })
    } else if value.is_exact_instance_of::<PyInt>() {
        value
            .extract::<u64>()
            .map(Duration::from_secs)
            .map_err(|_| {
                binding_error(
                    py,
                    "configuration",
                    "Notifications client configuration is invalid",
                )
            })
    } else {
        Err(binding_error(
            py,
            "configuration",
            "Notifications client configuration is invalid",
        ))
    }
}

/// The response body bound as a Python integer. Only an `int` in the `u64`
/// range reaches the client, which refuses one outside its own bounds; a
/// `bool` is not a count.
fn response_bytes(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<u64> {
    let invalid = || {
        binding_error(
            py,
            "configuration",
            "Notifications client configuration is invalid",
        )
    };
    if !value.is_exact_instance_of::<PyInt>() {
        return Err(invalid());
    }
    value.extract::<u64>().map_err(|_| invalid())
}

fn complete<'py, T: Serialize>(
    py: Python<'py>,
    result: Result<NotificationsComplete<T>, RustClientError>,
) -> PyResult<Bound<'py, PyAny>> {
    let complete = result.map_err(|error| client_error(py, error))?;
    // The service has answered, so a mutation may already have taken effect:
    // an answer this binding cannot convert leaves the outcome unknown.
    let converted = serialize_to_python(py, &complete.value).map_err(|_| {
        to_py_err(
            py,
            MappedError {
                kind: "protocol",
                message: "Registry Notifications client failed".to_owned(),
                trace_id: Some(complete.trace_id.clone()),
                outcome_unknown: true,
                ..MappedError::default()
            },
        )
    })?;
    let value = PyDict::new(py);
    value.set_item("kind", "complete")?;
    value.set_item("value", converted)?;
    value.set_item("trace_id", complete.trace_id)?;
    Ok(value.into_any())
}

#[pyclass(name = "NotificationsClient", module = "registry_notifications_client")]
struct NotificationsClient {
    inner: RustClient,
    runtime: tokio::runtime::Runtime,
}

#[pymethods]
impl NotificationsClient {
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
        let base_url = Url::parse(base_url).map_err(|_| {
            binding_error(
                py,
                "configuration",
                "Notifications client configuration is invalid",
            )
        })?;
        let peer_policy = if refuse_development_peer {
            notifications_client_sdk::PeerPolicy::RefuseDevelopmentPeer
        } else {
            notifications_client_sdk::PeerPolicy::AcceptDevelopmentPeer
        };
        let mut config = NotificationsClientConfig::new(base_url, peer_policy);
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
            .map_err(|_runtime_details| {
                PyRuntimeError::new_err("the client's internal runtime could not start")
            })?;
        Ok(Self { inner, runtime })
    }

    fn health<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        complete(py, py.detach(|| self.runtime.block_on(self.inner.health())))
    }

    fn ready<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        complete(py, py.detach(|| self.runtime.block_on(self.inner.ready())))
    }

    fn submit<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        idempotency_key: &str,
        request: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let request: SubmitMessageRequest = input(py, request)?;
        complete(
            py,
            py.detach(|| {
                self.runtime
                    .block_on(self.inner.submit(&token, idempotency_key, &request))
            }),
        )
    }

    fn message_receipt<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        idempotency_key: &str,
        request: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let request: SubmitMessageRequest = input(py, request)?;
        complete(
            py,
            py.detach(|| {
                self.runtime.block_on(
                    self.inner
                        .message_receipt(&token, idempotency_key, &request),
                )
            }),
        )
    }

    fn message<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        message_id: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        complete(
            py,
            py.detach(|| {
                self.runtime
                    .block_on(self.inner.message(&token, message_id))
            }),
        )
    }

    fn cancel<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        message_id: &str,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        complete(
            py,
            py.detach(|| self.runtime.block_on(self.inner.cancel(&token, message_id))),
        )
    }

    fn preview<'py>(
        &self,
        py: Python<'py>,
        token: &str,
        template_id: &str,
        version: &str,
        request: &Bound<'_, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let token = bearer(py, token)?;
        let request: TemplatePreviewRequest = input(py, request)?;
        complete(
            py,
            py.detach(|| {
                self.runtime
                    .block_on(self.inner.preview(&token, template_id, version, &request))
            }),
        )
    }
}

#[pymodule]
fn registry_notifications_client(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<NotificationsClient>()?;
    module.add(
        "NotificationsClientError",
        module.py().get_type::<NotificationsClientError>(),
    )?;
    // The closed catalogue a caller can match on, read from the Rust client
    // so the typing stub is checked against one list, not a copy.
    module.add(
        "PROBLEM_CODES",
        ProblemCode::ALL
            .iter()
            .map(|code| code.code())
            .collect::<Vec<_>>(),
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
                Ok(NotificationsComplete {
                    value: Unconvertible,
                    trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_owned(),
                }),
            )
            .expect_err("an unconvertible answer is refused");
            assert!(error.is_instance_of::<NotificationsClientError>(py));
            let error = error.value(py);
            let attribute = |name: &str| error.getattr(name).expect("the attribute is set");
            assert_eq!(attribute("kind").extract::<String>().unwrap(), "protocol");
            assert!(attribute("outcome_unknown").extract::<bool>().unwrap());
            assert_eq!(
                attribute("trace_id").extract::<String>().unwrap(),
                "4bf92f3577b34da6a3ce929d0e0e4736"
            );
            assert_eq!(error.to_string(), "Registry Notifications client failed");
        });
    }
}

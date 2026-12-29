// SPDX-License-Identifier: Apache-2.0
#![deny(unsafe_code)]
use document_generation_client_sdk::{
    BearerToken, DocumentGenerationClient as CoreClient, DocumentGenerationClientConfig,
};
use pyo3::{exceptions::PyRuntimeError, prelude::*};
use registry_platform_canonical_json::parse_json_strict;
fn fixed() -> PyErr {
    PyRuntimeError::new_err("Document Generation client arguments are invalid")
}
fn mapped(error: document_generation_client_sdk::DocumentGenerationClientError) -> PyErr {
    PyRuntimeError::new_err(serde_json::to_string(&error).expect("fixed error serializes"))
}
#[pyclass(
    name = "_DocumentGenerationClient",
    module = "registry_document_generation_client"
)]
struct DocumentGenerationClient {
    inner: CoreClient,
    runtime: tokio::runtime::Runtime,
}
#[pymethods]
impl DocumentGenerationClient {
    #[new]
    #[pyo3(signature = (config, refuse_development_peer=false))]
    fn new(config: &str, refuse_development_peer: bool) -> PyResult<Self> {
        let config: DocumentGenerationClientConfig =
            serde_json::from_value(parse_json_strict(config.as_bytes()).map_err(|_| fixed())?)
                .map_err(|_| fixed())?;
        let peer_policy = if refuse_development_peer {
            document_generation_client_sdk::PeerPolicy::RefuseDevelopmentPeer
        } else {
            document_generation_client_sdk::PeerPolicy::AcceptDevelopmentPeer
        };
        let inner = CoreClient::new(config, peer_policy).map_err(mapped)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| {
                PyRuntimeError::new_err("Document Generation client runtime could not start")
            })?;
        Ok(Self { inner, runtime })
    }
    fn render(
        &self,
        py: Python<'_>,
        token: String,
        document_type: String,
        request: String,
    ) -> PyResult<String> {
        let token = BearerToken::new(token).map_err(|_invalid_bearer| {
            mapped(document_generation_client_sdk::DocumentGenerationClientError::invalid_request())
        })?;
        let request = parse_json_strict(request.as_bytes()).map_err(|_| fixed())?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.render(&token, &document_type, &request))
            })
            .map_err(mapped)?;
        serde_json::to_string(&value).map_err(|_may_quote_document| {
            PyRuntimeError::new_err("Document Generation response conversion failed")
        })
    }
    fn seal(
        &self,
        py: Python<'_>,
        token: String,
        document_type: String,
        request: String,
    ) -> PyResult<String> {
        let token = BearerToken::new(token).map_err(|_invalid_bearer| {
            mapped(document_generation_client_sdk::DocumentGenerationClientError::invalid_request())
        })?;
        let request = parse_json_strict(request.as_bytes()).map_err(|_| fixed())?;
        let value = py
            .detach(|| {
                self.runtime
                    .block_on(self.inner.seal(&token, &document_type, &request))
            })
            .map_err(mapped)?;
        serde_json::to_string(&value).map_err(|_may_quote_document| {
            PyRuntimeError::new_err("Document Generation response conversion failed")
        })
    }
}
#[pyfunction]
fn validate_render_request(document_type: &str, request: &str) -> PyResult<()> {
    let request = parse_json_strict(request.as_bytes()).map_err(|_| fixed())?;
    CoreClient::validate_request(document_type, &request)
        .map(|_| ())
        .map_err(mapped)
}
#[pymodule]
fn registry_document_generation_client(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<DocumentGenerationClient>()?;
    module.add_function(wrap_pyfunction!(validate_render_request, module)?)?;
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
